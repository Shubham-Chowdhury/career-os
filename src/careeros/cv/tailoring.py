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


def _bullet_match_score(bullet: CVBullet, keywords: set[str]) -> int:
    text_lower = bullet.text.lower()
    tag_tokens = {t.lower() for t in bullet.technologies}
    hits = sum(1 for kw in keywords if kw in tag_tokens or kw in text_lower)
    return hits


def _entry_match_score(entry: CVEntry, keywords: set[str]) -> int:
    tag_tokens = {t.lower() for t in entry.tags}
    title_desc = f"{entry.title} {entry.description or ''}".lower()
    hits = sum(1 for kw in keywords if kw in tag_tokens or kw in title_desc)
    hits += sum(_bullet_match_score(b, keywords) for b in entry.bullets)
    return hits


def apply_role_tailoring(
    sections: list[CVSection],
    target_role: TargetRoleProfile | None,
) -> tuple[list[CVSection], list[str], float | None]:
    """Reorder verified projects, skills & bullets for role fit; report missing skill gaps."""
    if target_role is None:
        return sections, [], None

    req_keywords, pref_keywords = _extract_safe_keywords(target_role)
    all_keywords = req_keywords | pref_keywords

    # Collect all verified skills/tags present across composed sections (never fabricate gaps!)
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

    # Reorder sections if target_role specifies section_priority
    sec_order = list(target_role.section_priority)
    sec_rank = {kind: idx for idx, kind in enumerate(sec_order)}
    ordered_sections = sorted(
        sections,
        key=lambda s: (sec_rank.get(s.section, 100 + sections.index(s))),
    )

    tailored_sections: list[CVSection] = []
    for sec in ordered_sections:
        if sec.section == CVSectionKind.PROJECTS:
            # Keep mandatory/locked entries first, then sort by role relevance + priority
            new_entries: list[CVEntry] = []
            for ent in sec.entries:
                # Reorder non-locked bullets by role keyword match + priority
                locked_pos = [(i, b) for i, b in enumerate(ent.bullets) if b.locked]
                unlocked = sorted(
                    [b for b in ent.bullets if not b.locked],
                    key=lambda b: (-_bullet_match_score(b, all_keywords), -b.priority, b.bullet_id),
                )
                rebuilt_bullets: list[CVBullet] = []
                u_iter = iter(unlocked)
                locked_map = dict(locked_pos)
                for idx in range(len(ent.bullets)):
                    if idx in locked_map:
                        rebuilt_bullets.append(locked_map[idx])
                    else:
                        rebuilt_bullets.append(next(u_iter))
                new_entries.append(ent.model_copy(update={"bullets": rebuilt_bullets}))

            sorted_entries = sorted(
                new_entries,
                key=lambda e: (
                    not e.mandatory,
                    not e.locked,
                    -_entry_match_score(e, all_keywords),
                    -e.priority,
                    e.entry_id,
                ),
            )
            tailored_sections.append(sec.model_copy(update={"entries": sorted_entries}))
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
