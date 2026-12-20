"""Deterministic semantic CV change detection (`MOD-06A`)."""

from __future__ import annotations

from careeros.cv.models import (
    CVChangeItem,
    CVComparisonReport,
    CVContentDocument,
    CVEntry,
    CVSectionKind,
)


def _entries_by_section(
    doc: CVContentDocument, kind: CVSectionKind
) -> dict[str, CVEntry]:
    for sec in doc.sections:
        if sec.section == kind:
            return {e.source_entity_id: e for e in sec.entries}
    return {}


def _ordered_ids(doc: CVContentDocument, kind: CVSectionKind) -> list[str]:
    for sec in doc.sections:
        if sec.section == kind:
            return [e.source_entity_id for e in sec.entries]
    return []


def compare_cv_documents(
    previous: CVContentDocument,
    candidate: CVContentDocument,
) -> CVComparisonReport:
    """Compare two CVContentDocuments semantically, ignoring volatile timestamps."""
    changes: list[CVChangeItem] = []

    if previous.template.template_digest() != candidate.template.template_digest():
        changes.append(
            CVChangeItem(
                category="template_changed",
                entity_id=candidate.template.template_id,
                detail="Template configuration changed.",
            )
        )

    # Projects: added, removed, reordered, bullet/approval changes
    prev_proj = _entries_by_section(previous, CVSectionKind.PROJECTS)
    cand_proj = _entries_by_section(candidate, CVSectionKind.PROJECTS)
    for pid in sorted(set(cand_proj) - set(prev_proj)):
        changes.append(
            CVChangeItem(category="project_added", entity_id=pid, detail="Project added.")
        )
    for pid in sorted(set(prev_proj) - set(cand_proj)):
        changes.append(
            CVChangeItem(category="project_removed", entity_id=pid, detail="Project removed.")
        )
    prev_order = [
        pid for pid in _ordered_ids(previous, CVSectionKind.PROJECTS) if pid in cand_proj
    ]
    cand_order = [
        pid for pid in _ordered_ids(candidate, CVSectionKind.PROJECTS) if pid in prev_proj
    ]
    if prev_order != cand_order:
        changes.append(
            CVChangeItem(
                category="project_reordered",
                entity_id="projects",
                detail="Project display order changed.",
            )
        )

    for pid in sorted(set(prev_proj) & set(cand_proj)):
        pe = prev_proj[pid]
        ce = cand_proj[pid]
        if pe.approval_id != ce.approval_id:
            changes.append(
                CVChangeItem(
                    category="authorization_changed",
                    entity_id=pid,
                    detail="Project approval binding changed.",
                )
            )
        p_bul = {b.bullet_id: (b.text, tuple(b.evidence_ids)) for b in pe.bullets}
        c_bul = {b.bullet_id: (b.text, tuple(b.evidence_ids)) for b in ce.bullets}
        if p_bul != c_bul:
            changes.append(
                CVChangeItem(
                    category="bullet_changed",
                    entity_id=pid,
                    detail="Project verified bullets or evidence changed.",
                )
            )

    # Skills
    prev_skills = {
        t
        for e in _entries_by_section(previous, CVSectionKind.SKILLS).values()
        for t in e.tags
    }
    cand_skills = {
        t
        for e in _entries_by_section(candidate, CVSectionKind.SKILLS).values()
        for t in e.tags
    }
    for sk in sorted(cand_skills - prev_skills):
        changes.append(
            CVChangeItem(category="skill_added", entity_id=sk, detail="Verified skill added.")
        )
    for sk in sorted(prev_skills - cand_skills):
        changes.append(
            CVChangeItem(category="skill_removed", entity_id=sk, detail="Verified skill removed.")
        )

    # Certifications
    prev_certs = _entries_by_section(previous, CVSectionKind.CERTIFICATIONS)
    cand_certs = _entries_by_section(candidate, CVSectionKind.CERTIFICATIONS)
    for cid in sorted(set(cand_certs) - set(prev_certs)):
        changes.append(
            CVChangeItem(
                category="certificate_added", entity_id=cid, detail="Certification added."
            )
        )
    for cid in sorted(set(prev_certs) - set(cand_certs)):
        changes.append(
            CVChangeItem(
                category="certificate_removed", entity_id=cid, detail="Certification removed."
            )
        )
    for cid in sorted(set(prev_certs) & set(cand_certs)):
        if prev_certs[cid].status_badge != cand_certs[cid].status_badge:
            changes.append(
                CVChangeItem(
                    category="certificate_validity_changed",
                    entity_id=cid,
                    detail="Certification validity status changed.",
                )
            )

    # Education & Experience
    if _entries_by_section(previous, CVSectionKind.EDUCATION) != _entries_by_section(
        candidate, CVSectionKind.EDUCATION
    ):
        changes.append(
            CVChangeItem(
                category="education_changed",
                entity_id="education",
                detail="Education entries changed.",
            )
        )
    if _entries_by_section(previous, CVSectionKind.EXPERIENCE) != _entries_by_section(
        candidate, CVSectionKind.EXPERIENCE
    ):
        changes.append(
            CVChangeItem(
                category="experience_changed",
                entity_id="experience",
                detail="Experience entries changed.",
            )
        )

    meaningful = previous.semantic_digest != candidate.semantic_digest or bool(changes)
    public_summary = (
        [f"{c.category}" for c in changes] if meaningful else ["no_meaningful_change"]
    )
    return CVComparisonReport(
        meaningful_change=meaningful,
        regeneration_required=meaningful,
        approval_invalidated=meaningful,
        changes=changes,
        public_summary=sorted(set(public_summary)),
    )
