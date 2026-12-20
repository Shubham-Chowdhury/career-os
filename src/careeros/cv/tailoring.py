"""Deterministic target-role tailoring with untrusted JD isolation (`MOD-06A`)."""

from __future__ import annotations

import re

from careeros.cv.models import CVBullet, CVEntry, CVSection, CVSectionKind, TargetRoleProfile

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9+#.-]{1,32}")


def _extract_safe_keywords(target_role: TargetRoleProfile) -> tuple[set[str], set[str]]:
    """Extract lowercase keyword tokens only; never execute job-description instructions."""
    req = {s.strip().lower() for s in target_role.required_skills if s.strip()}
    pref = {s.strip().lower() for s in target_role.preferred_skills if s.strip()}
    if target_role.job_description_text:
        for tok in _TOKEN_RE.findall(target_role.job_description_text.lower()):
            if len(tok) >= 3:
                pref.add(tok)
    return req, pref


def _bullet_tokens(bullet: CVBullet) -> set[str]:
    tokens = {t.strip().lower() for t in bullet.technologies if t.strip()}
    tokens.update(_TOKEN_RE.findall(bullet.text.lower()))
    return tokens


def _bullet_match_score(bullet: CVBullet, req: set[str], pref: set[str]) -> int:
    toks = _bullet_tokens(bullet)
    return sum(3 for kw in req if kw in toks) + sum(1 for kw in pref if kw in toks)


def _entry_match_score(entry: CVEntry, req: set[str], pref: set[str]) -> int:
    toks = {t.strip().lower() for t in entry.tags if t.strip()}
    toks.update(_TOKEN_RE.findall(f"{entry.title} {entry.description or ''}".lower()))
    score = sum(3 for kw in req if kw in toks) + sum(1 for kw in pref if kw in toks)
    score += sum(_bullet_match_score(b, req, pref) for b in entry.bullets)
    return score


def apply_role_tailoring(
    sections: list[CVSection],
    target_role: TargetRoleProfile | None,
) -> tuple[list[CVSection], list[str], float | None]:
    """Reorder verified projects, skills & bullets and assign effective budget priorities."""
    if target_role is None:
        return sections, [], None

    req_keywords, pref_keywords = _extract_safe_keywords(target_role)
    all_keywords = req_keywords | pref_keywords

    present_skills: set[str] = set()
    for sec in sections:
        for ent in sec.entries:
            present_skills.update(t.lower() for t in ent.tags)

    missing_gaps = sorted(
        s for s in target_role.required_skills if s.strip().lower() not in present_skills
    )
    matched_req = len(req_keywords) - len(missing_gaps)
    coverage_heuristic = (
        round(max(0.0, min(1.0, matched_req / len(req_keywords))), 4) if req_keywords else 1.0
    )

    sec_order = list(target_role.section_priority)
    sec_rank = {kind: idx for idx, kind in enumerate(sec_order)}
    ordered_sections = sorted(
        sections,
        key=lambda s: sec_rank.get(s.section, 100 + sections.index(s)),
    )

    tailored_sections: list[CVSection] = []
    for sec in ordered_sections:
        if sec.section == CVSectionKind.PROJECTS:
            new_entries: list[CVEntry] = []
            for ent in sec.entries:
                locked_pos = [(i, b) for i, b in enumerate(ent.bullets) if b.locked]
                unlocked = sorted(
                    [b for b in ent.bullets if not b.locked],
                    key=lambda b: (
                        -int(b.mandatory),
                        -_bullet_match_score(b, req_keywords, pref_keywords),
                        -b.priority,
                        b.bullet_id,
                    ),
                )
                rebuilt_bullets: list[CVBullet] = []
                u_iter = iter(unlocked)
                locked_map = dict(locked_pos)
                for idx in range(len(ent.bullets)):
                    if idx in locked_map:
                        rebuilt_bullets.append(locked_map[idx])
                    else:
                        rebuilt_bullets.append(next(u_iter))
                # Assign effective priority matching tailored bullet order so budget agrees
                pri_bullets = [
                    b
                    if (b.locked or b.mandatory)
                    else b.model_copy(update={"priority": max(10, 85 - b_idx * 5)})
                    for b_idx, b in enumerate(rebuilt_bullets)
                ]
                new_entries.append(ent.model_copy(update={"bullets": pri_bullets}))

            sorted_entries = sorted(
                new_entries,
                key=lambda e: (
                    not e.mandatory,
                    not e.locked,
                    -_entry_match_score(e, req_keywords, pref_keywords),
                    -e.priority,
                    e.entry_id,
                ),
            )
            # Assign effective priority matching tailored order so budget preserves top-relevant
            effective_entries = [
                e
                if (e.mandatory or e.locked)
                else e.model_copy(update={"priority": max(10, 95 - e_idx * 5)})
                for e_idx, e in enumerate(sorted_entries)
            ]
            tailored_sections.append(sec.model_copy(update={"entries": effective_entries}))
        elif sec.section == CVSectionKind.SKILLS:
            new_skill_entries: list[CVEntry] = []
            for ent in sec.entries:
                prioritized_tags = sorted(
                    ent.tags,
                    key=lambda t: (t.lower() not in all_keywords, t.lower()),
                )
                new_skill_entries.append(
                    ent.model_copy(
                        update={
                            "tags": prioritized_tags,
                            "description": ", ".join(prioritized_tags),
                        }
                    )
                )
            tailored_sections.append(sec.model_copy(update={"entries": new_skill_entries}))
        else:
            tailored_sections.append(sec)

    return tailored_sections, missing_gaps, coverage_heuristic
