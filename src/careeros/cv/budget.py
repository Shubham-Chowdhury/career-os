"""Deterministic content-budget planner (distinct from Typst PDF pagination, `MOD-06A`)."""

from __future__ import annotations

import math

from careeros.cv.models import (
    ContentBudgetPolicy,
    CVBullet,
    CVEntry,
    CVSection,
    CVSectionKind,
    TrimmedItemRecord,
)


def estimate_content_lines(sections: list[CVSection]) -> int:
    """Estimate deterministic line count for content-budget planning."""
    lines = 3  # Contact header
    for sec in sections:
        lines += 2
        for ent in sec.entries:
            lines += 2 if ent.description else 1
            for bul in ent.bullets:
                lines += max(1, math.ceil(len(bul.text) / 85))
    return lines


def _counts(sections: list[CVSection]) -> tuple[int, int, int]:
    entries = sum(len(s.entries) for s in sections)
    bullets = sum(len(e.bullets) for s in sections for e in s.entries)
    return estimate_content_lines(sections), entries, bullets


def _is_entry_mandatory(ent: CVEntry) -> bool:
    return ent.mandatory or ent.locked or any(b.mandatory or b.locked for b in ent.bullets)


def _is_section_mandatory(sec: CVSection, policy: ContentBudgetPolicy) -> bool:
    if sec.mandatory or sec.locked or sec.section in policy.mandatory_sections:
        return True
    return any(_is_entry_mandatory(e) for e in sec.entries)


def apply_content_budget(
    sections: list[CVSection],
    policy: ContentBudgetPolicy,
) -> tuple[list[CVSection], list[TrimmedItemRecord], list[str]]:
    """Trim optional items deterministically; block if mandatory/locked content overflows."""
    working = [
        sec.model_copy(
            update={
                "entries": [
                    ent.model_copy(update={"bullets": list(ent.bullets)}) for ent in sec.entries
                ]
            }
        )
        for sec in sections
    ]
    trimmed: list[TrimmedItemRecord] = []
    blockers: list[str] = []

    # 1. Enforce max_bullets_per_entry (never trim mandatory or locked bullets)
    for sec in working:
        for ent in sec.entries:
            while len(ent.bullets) > policy.max_bullets_per_entry:
                opt = [b for b in ent.bullets if not b.mandatory and not b.locked]
                if not opt:
                    blockers.append(f"mandatory_bullets_exceed_entry_limit:{ent.entry_id}")
                    break
                victim = min(opt, key=lambda b: (b.priority, b.bullet_id))
                ent.bullets.remove(victim)
                trimmed.append(
                    TrimmedItemRecord(
                        item_id=victim.bullet_id,
                        item_kind="bullet",
                        section=sec.section,
                        reason="max_bullets_per_entry",
                    )
                )

    # 2. Enforce max_projects (never trim mandatory or locked projects)
    for sec in working:
        if sec.section != CVSectionKind.PROJECTS:
            continue
        while len(sec.entries) > policy.max_projects:
            opt_e = [e for e in sec.entries if not _is_entry_mandatory(e)]
            if not opt_e:
                blockers.append("mandatory_projects_exceed_max_projects")
                break
            victim_e = min(opt_e, key=lambda e: (e.priority, e.entry_id))
            sec.entries.remove(victim_e)
            trimmed.append(
                TrimmedItemRecord(
                    item_id=victim_e.entry_id,
                    item_kind="entry",
                    section=sec.section,
                    reason="max_projects",
                )
            )

    # 3. Enforce overall line, entry, and bullet budgets deterministically
    while True:
        working = [s for s in working if s.entries]
        est_lines, n_entries, n_bullets = _counts(working)
        over_budget = (
            est_lines > policy.max_estimated_lines
            or n_entries > policy.max_total_entries
            or n_bullets > policy.max_total_bullets
        )
        if not over_budget:
            break

        # Step A: lowest-priority optional bullet across entries with > 1 bullet
        cand_bullets: list[tuple[int, str, CVSection, CVEntry, CVBullet]] = []
        for sec in working:
            for ent in sec.entries:
                if len(ent.bullets) <= 1 and sec.section == CVSectionKind.PROJECTS:
                    continue
                for bul in ent.bullets:
                    if not bul.mandatory and not bul.locked:
                        cand_bullets.append((bul.priority, bul.bullet_id, sec, ent, bul))
        if cand_bullets:
            cand_bullets.sort(key=lambda item: (item[0], item[1]))
            _, bid, sec, ent, bul = cand_bullets[0]
            ent.bullets.remove(bul)
            trimmed.append(
                TrimmedItemRecord(
                    item_id=bid,
                    item_kind="bullet",
                    section=sec.section,
                    reason="budget_line_or_bullet_limit",
                )
            )
            continue

        # Step B: lowest-priority optional entry
        cand_entries: list[tuple[int, str, CVSection, CVEntry]] = []
        for sec in working:
            for ent in sec.entries:
                if not _is_entry_mandatory(ent):
                    cand_entries.append((ent.priority, ent.entry_id, sec, ent))
        if cand_entries:
            cand_entries.sort(key=lambda item: (item[0], item[1]))
            _, eid, sec, ent = cand_entries[0]
            sec.entries.remove(ent)
            trimmed.append(
                TrimmedItemRecord(
                    item_id=eid,
                    item_kind="entry",
                    section=sec.section,
                    reason="budget_entry_or_line_limit",
                )
            )
            continue

        # Step C: lowest-priority optional section
        cand_secs = [s for s in working if not _is_section_mandatory(s, policy)]
        if cand_secs:
            victim_s = min(cand_secs, key=lambda s: (s.priority, s.section.value))
            working.remove(victim_s)
            trimmed.append(
                TrimmedItemRecord(
                    item_id=victim_s.section.value,
                    item_kind="section",
                    section=victim_s.section,
                    reason="budget_section_limit",
                )
            )
            continue

        blockers.append("mandatory_content_exceeds_budget")
        break

    working = [s for s in working if s.entries]
    return working, trimmed, sorted(set(blockers))
