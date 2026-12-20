"""Tests for CV certificates, semantic comparison, service & CLI demo (G-I)."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from io import StringIO

from careeros.cli import main as cli_main
from careeros.cv.comparison import compare_cv_documents
from careeros.cv.models import (
    CVAudience,
    CVGenerationRequest,
    CVSectionKind,
    CVTemplateConfig,
)
from careeros.cv.service import generate_cv_candidate, generate_dual_cv_candidates
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.entities import ApprovalRecord, CertificationRecord
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.ranking.models import RankingResult


def test_group_g_certificate_lifecycle_and_deduplication() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)

    c_exp = CertificationRecord(
        id="cert_exp01",
        title="Expired Cloud Cert",
        issuer="Academy",
        issue_date=date(2023, 1, 1),
        expiry_date=date(2025, 1, 1),
        verification_state=VerificationState.ISSUER_VERIFIED,
        confidence=0.95,
        evidence_ids=["ev_cvpub01"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=ts,
        updated_at=ts,
    )
    c_rev = c_exp.model_copy(
        update={
            "id": "cert_rev01",
            "title": "Revoked Cert",
            "verification_state": VerificationState.REVOKED,
        }
    )
    c_quar = c_exp.model_copy(
        update={
            "id": "cert_quar01",
            "title": "Quarantined Cert",
            "verification_state": VerificationState.EXTRACTED,
            "confidence": 0.45,
        }
    )
    c_dup = snap.certifications[0].model_copy(
        update={"id": "cert_dup01", "issue_date": date(2025, 6, 1)}
    )
    extra_apprs = [
        ApprovalRecord(
            id=f"appr_{c.id}",
            destination=PublicationDestination.PUBLIC_CV,
            target_id=c.id,
            target_digest=record_content_digest(c),
            decision="approved",
            approved_at=ts,
            approver="owner",
            privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=ts,
            updated_at=ts,
        )
        for c in (c_exp, c_rev, c_quar, c_dup)
    ]
    snap2 = snap.model_copy(
        update={
            "certifications": [*snap.certifications, c_exp, c_rev, c_quar, c_dup],
            "approvals": [*snap.approvals, *extra_apprs],
        }
    )

    # Default: expired excluded
    res_def = generate_cv_candidate(
        snap2, CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    )
    assert res_def.status == "ready" and res_def.document is not None
    cert_sec = next(
        s for s in res_def.document.sections if s.section == CVSectionKind.CERTIFICATIONS
    )
    assert [e.source_entity_id for e in cert_sec.entries] == ["cert_cv01"]
    reasons = res_def.document.quarantined_or_excluded_reasons
    assert "expired_certificate:cert_exp01" in reasons
    assert "revoked_or_disputed_certificate:cert_rev01" in reasons
    assert "quarantined_unconfirmed_certificate:cert_quar01" in reasons
    assert "duplicate_certificate:cert_dup01" in reasons

    # With allow_expired_certifications=True: expired included with status_badge="expired"
    res_exp = generate_cv_candidate(
        snap2,
        CVGenerationRequest(
            audience=CVAudience.PUBLIC, allow_expired_certifications=True, generated_at=ts
        ),
    )
    assert res_exp.status == "ready" and res_exp.document is not None
    cert_sec2 = next(
        s for s in res_exp.document.sections if s.section == CVSectionKind.CERTIFICATIONS
    )
    badges = {e.source_entity_id: e.status_badge for e in cert_sec2.entries}
    assert badges["cert_exp01"] == "expired"
    assert badges["cert_cv01"] == "valid"


def test_group_h_semantic_comparison_and_privacy_safe_summary() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    req1 = CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts)
    res1 = generate_cv_candidate(snap, req1)
    assert res1.document is not None

    # Same content -> no meaningful change
    cmp_same = compare_cv_documents(res1.document, res1.document)
    assert cmp_same.meaningful_change is False
    assert cmp_same.approval_invalidated is False
    assert cmp_same.public_summary == ["no_meaningful_change"]

    # Template change + project archival/removal detected without leaking private text (FIX-004)
    req2 = CVGenerationRequest(
        audience=CVAudience.PRIVATE,
        template=CVTemplateConfig(paper_size="LETTER"),
        generated_at=ts,
    )
    snap_less = snap.model_copy(
        update={
            "projects": [
                snap.projects[0],
                snap.projects[1].model_copy(update={"status": "archived", "archived": True}),
            ]
        }
    )
    res2 = generate_cv_candidate(snap_less, req2)
    assert res2.document is not None
    cmp_diff = compare_cv_documents(res1.document, res2.document)
    assert cmp_diff.meaningful_change is True
    assert cmp_diff.regeneration_required is True
    assert cmp_diff.approval_invalidated is True
    cats = {c.category for c in cmp_diff.changes}
    assert "template_changed" in cats and "project_removed" in cats
    assert "Internal Grading Assistant" not in json.dumps(cmp_diff.public_summary)


def test_group_i_service_guards_and_cli_demo() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    pub_req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    priv_req = CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts)

    dual = generate_dual_cv_candidates(snap, public_request=pub_req, private_request=priv_req)
    assert dual["public"].status == "ready"
    assert dual["private"].status == "ready"

    # Stale ranking decision rejected
    stale_rank = RankingResult(
        snapshot_digest=f"sha256:{'1' * 64}",
        policy_digest=f"sha256:{'2' * 64}",
        destination=PublicationDestination.PUBLIC_CV,
        evaluated_at=ts,
    )
    res_stale = generate_cv_candidate(snap, pub_req, ranking_result=stale_rank)
    assert res_stale.status == "blocked"
    assert "stale_ranking_decision" in res_stale.blockers

    # Invalid snapshot (corrupted cross-reference) blocked safely
    bad_snap = snap.model_copy(
        update={"projects": [snap.projects[0].model_copy(update={"repo_ids": ["repo_missing99"]})]}
    )
    res_bad_snap = generate_cv_candidate(bad_snap, pub_req)
    assert res_bad_snap.status == "blocked"
    assert "invalid_knowledge_snapshot" in res_bad_snap.blockers

    # CLI smoke: careeros cv demo returns sanitized summary without private canary
    out = StringIO()
    rc = cli_main(["cv", "demo"], stdout=out, stderr=StringIO())
    assert rc == 0
    raw = out.getvalue()
    data = json.loads(raw)
    assert data["public_status"] == "ready"
    assert data["private_status"] == "ready"
    assert data["idempotent_no_change"] is True
    assert "private_canary" not in raw
    assert "CANARY" not in raw
