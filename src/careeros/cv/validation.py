"""Fail-closed CV document validation & renderer-safe projection (`MOD-06A`)."""

from __future__ import annotations

import re

from careeros.cv.budget import estimate_content_lines
from careeros.cv.eligibility import is_safe_https_url, resolve_destination
from careeros.cv.models import (
    CV_SCHEMA_VERSION,
    ContentBudgetPolicy,
    CVAudience,
    CVBullet,
    CVBulletView,
    CVContentDocument,
    CVEntryView,
    CVSectionKind,
    CVSectionView,
    CVValidationReport,
    RendererSafeCVDocument,
)
from careeros.knowledge.entities import Sha256Digest
from careeros.ranking.models import RankingResult

_SECRET_OR_PATH_RE = re.compile(
    r"(AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}"
    r"|sk-[0-9A-Za-z]{20,}|certificates/raw/|C:\\\\|/home/runner/|/tmp/)"
)


def strip_to_renderer_safe(doc: CVContentDocument) -> RendererSafeCVDocument:
    """Create renderer-safe projection containing zero internal IDs or audit fields."""
    section_views = [
        CVSectionView(
            section=sec.section,
            heading=sec.heading,
            entries=[
                CVEntryView(
                    title=ent.title,
                    subtitle=ent.subtitle,
                    date_range=ent.date_range,
                    description=ent.description,
                    url=ent.url,
                    extra_urls=list(ent.extra_urls),
                    tags=list(ent.tags),
                    status_badge=ent.status_badge,
                    bullets=[CVBulletView(text=b.text, locked=b.locked) for b in ent.bullets],
                )
                for ent in sec.entries
            ],
        )
        for sec in doc.sections
    ]
    return RendererSafeCVDocument(
        schema_version=doc.schema_version,
        audience=doc.audience,
        template_id=doc.template.template_id,
        template_version=doc.template.template_version,
        paper_size=doc.template.paper_size,
        contact=doc.contact,
        sections=section_views,
        content_digest=doc.semantic_digest,
    )


def _scan_visible_text(text: str | None, *, label: str, errors: list[str]) -> None:
    if text and _SECRET_OR_PATH_RE.search(text):
        errors.append(f"unsafe_secret_or_path_in_{label}")


def validate_cv_document(
    doc: CVContentDocument,
    *,
    expected_snapshot_digest: Sha256Digest,
    budget: ContentBudgetPolicy,
    ranking_result: RankingResult | None = None,
    locked_bullet_digests: dict[str, Sha256Digest] | None = None,
) -> CVValidationReport:
    """Validate CV schema, bindings, URLs, locks, budgets & every visible string."""
    errors: list[str] = []
    warnings: list[str] = []

    if doc.schema_version != CV_SCHEMA_VERSION:
        errors.append("unsupported_cv_schema_version")
    if doc.snapshot_digest != expected_snapshot_digest:
        errors.append("snapshot_digest_mismatch")
    if doc.destination != resolve_destination(doc.audience):
        errors.append("audience_destination_mismatch")
    if not doc.verify_semantic_digest():
        errors.append("semantic_digest_mismatch")
    if ranking_result is not None:
        if ranking_result.snapshot_digest != expected_snapshot_digest:
            errors.append("stale_ranking_snapshot_digest")
        if ranking_result.conflict_blocked:
            errors.append("ranking_conflict_blocked")

    _scan_visible_text(doc.contact.full_name, label="contact_name", errors=errors)
    _scan_visible_text(doc.contact.headline, label="contact_headline", errors=errors)
    _scan_visible_text(doc.contact.phone, label="contact_phone", errors=errors)
    if doc.audience == CVAudience.PUBLIC and doc.contact.phone is not None:
        errors.append("unauthorized_public_phone")
    for em in doc.contact.emails:
        _scan_visible_text(em, label="contact_email", errors=errors)
    for link_k, link_url in doc.contact.links.items():
        _scan_visible_text(link_k, label="contact_link_key", errors=errors)
        _scan_visible_text(link_url, label="contact_link_url", errors=errors)
        if not is_safe_https_url(link_url):
            errors.append("unsafe_contact_link_url")

    seen_entries: set[str] = set()
    seen_bullets: set[str] = set()
    bullets_by_id: dict[str, CVBullet] = {}
    seen_sections: set[CVSectionKind] = set()
    lock_map = locked_bullet_digests or {}

    for sec in doc.sections:
        if sec.section in seen_sections:
            errors.append(f"duplicate_section:{sec.section.value}")
        seen_sections.add(sec.section)
        _scan_visible_text(sec.heading, label="section_heading", errors=errors)
        if not sec.entries:
            errors.append(f"empty_section:{sec.section.value}")
        for ent in sec.entries:
            if ent.entry_id in seen_entries:
                errors.append(f"duplicate_entry_id:{ent.entry_id}")
            seen_entries.add(ent.entry_id)
            _scan_visible_text(ent.title, label=f"entry_title:{ent.entry_id}", errors=errors)
            _scan_visible_text(ent.subtitle, label=f"entry_subtitle:{ent.entry_id}", errors=errors)
            _scan_visible_text(
                ent.description, label=f"entry_description:{ent.entry_id}", errors=errors
            )
            _scan_visible_text(ent.date_range, label=f"entry_dates:{ent.entry_id}", errors=errors)
            _scan_visible_text(ent.status_badge, label=f"entry_badge:{ent.entry_id}", errors=errors)
            for tag in ent.tags:
                _scan_visible_text(tag, label=f"entry_tag:{ent.entry_id}", errors=errors)
            if ent.url is not None:
                _scan_visible_text(ent.url, label=f"entry_url:{ent.entry_id}", errors=errors)
                if not is_safe_https_url(ent.url):
                    errors.append(f"unsafe_entry_url:{ent.entry_id}")
            for extra in ent.extra_urls:
                _scan_visible_text(extra, label=f"extra_url:{ent.entry_id}", errors=errors)
                if not is_safe_https_url(extra):
                    errors.append(f"unsafe_extra_url:{ent.entry_id}")
            for bul in ent.bullets:
                if bul.bullet_id in seen_bullets:
                    errors.append(f"duplicate_bullet_id:{bul.bullet_id}")
                seen_bullets.add(bul.bullet_id)
                bullets_by_id.setdefault(bul.bullet_id, bul)
                if bul.bullet_id in lock_map:
                    if bul.compute_locked_digest() != lock_map[bul.bullet_id]:
                        errors.append(f"locked_bullet_digest_mismatch:{bul.bullet_id}")
                if sec.section == CVSectionKind.PROJECTS and not bul.evidence_ids:
                    if not bul.claim_ids:
                        errors.append(f"ungrounded_project_bullet:{bul.bullet_id}")
                _scan_visible_text(bul.text, label=f"bullet:{bul.bullet_id}", errors=errors)

    for expected_bid, expected_digest in lock_map.items():
        matched_bul = bullets_by_id.get(expected_bid)
        if matched_bul is None:
            errors.append(f"missing_expected_locked_bullet:{expected_bid}")
        else:
            if not matched_bul.locked:
                errors.append(f"unlocked_expected_locked_bullet:{expected_bid}")
            if matched_bul.compute_locked_digest() != expected_digest:
                errors.append(f"locked_bullet_digest_mismatch:{expected_bid}")

    if estimate_content_lines(doc.sections) > budget.max_estimated_lines:
        errors.append("content_exceeds_estimated_line_budget")
    if sum(len(s.entries) for s in doc.sections) > budget.max_total_entries:
        errors.append("content_exceeds_total_entry_budget")
    if sum(len(e.bullets) for s in doc.sections for e in s.entries) > budget.max_total_bullets:
        errors.append("content_exceeds_total_bullet_budget")

    return CVValidationReport(valid=not errors, errors=sorted(set(errors)), warnings=warnings)
