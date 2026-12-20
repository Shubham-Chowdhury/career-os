"""Tests for CV domain contracts, determinism, privacy & destination approvals (A-B)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from careeros.cv.eligibility import is_safe_https_url
from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVBullet,
    CVContentDocument,
    CVGenerationRequest,
    CVTemplateConfig,
)
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
)
from careeros.knowledge.privacy import record_content_digest


def _attempt_frozen_mutation(target: object, field_name: str, value: object) -> None:
    setattr(target, field_name, value)


def test_group_a_models_validation_and_timestamp_independent_digest() -> None:
    ts1 = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)
    ts2 = ts1 + timedelta(hours=6)
    snap = build_synthetic_cv_snapshot()

    with pytest.raises(ValidationError):
        CVTemplateConfig(max_pages=4)
    with pytest.raises(ValidationError):
        CVBullet(
            bullet_id="bad_id",
            text="Valid text",
            source_entity_id="proj_cvpub01",
            selection_reason="test",
        )
    with pytest.raises(ValidationError):
        CVContentDocument.model_validate({"schema_version": "9.9.9"})

    req1 = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=ContactDisclosurePolicy(
            include_public_emails=["public@example.dev"],
            allowed_link_keys=["github"],
        ),
        generated_at=ts1,
    )
    req2 = req1.model_copy(update={"generated_at": ts2})
    res1 = generate_cv_candidate(snap, req1)
    res2 = generate_cv_candidate(snap, req2)

    assert res1.status == "ready" and res2.status == "ready"
    assert res1.semantic_digest is not None
    assert res1.semantic_digest == res2.semantic_digest
    assert res1.document is not None and res1.document.verify_semantic_digest()

    # Frozen model protections & tampering detection via model_copy (FIX-003)
    bad_entry = res1.document.sections[0].entries[0].model_copy(update={"title": "Tampered Title"})
    bad_sec = res1.document.sections[0].model_copy(
        update={"entries": [bad_entry, *res1.document.sections[0].entries[1:]]}
    )
    mutated = res1.document.model_copy(update={"sections": [bad_sec, *res1.document.sections[1:]]})
    assert res1.document.verify_semantic_digest() is True
    assert mutated.verify_semantic_digest() is False
    assert res1.document.sections[0].entries[0].title != "Tampered Title"
    with pytest.raises(ValidationError):
        _attempt_frozen_mutation(res1.document.sections[0].entries[0], "title", "Cannot Mutate")

    # Renderer-safe projection strips internal IDs and audit fields
    assert res1.renderer_safe_document is not None
    raw_safe = json.dumps(res1.renderer_safe_document.model_dump(mode="json"))
    assert "ev_cvpub01" not in raw_safe
    assert "appr_cvpub_p" not in raw_safe
    assert "selection_reason" not in raw_safe

    assert is_safe_https_url("https://example.dev/path") is True
    assert is_safe_https_url("javascript:alert(1)") is False
    assert is_safe_https_url("http://insecure.example") is False


def test_group_b_public_privacy_canary_exclusion_and_destination_isolation() -> None:
    snap = build_synthetic_cv_snapshot()
    ts = datetime(2026, 12, 11, 0, 0, 0, tzinfo=UTC)

    pub_req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=ContactDisclosurePolicy(
            include_public_emails=["public@example.dev"],
            include_phone=False,
            allowed_link_keys=["github", "unsafe"],
        ),
        generated_at=ts,
    )
    owner_pub = ContactDisclosurePolicy(
        include_public_emails=["public@example.dev"],
        include_phone=False,
        allowed_link_keys=["github"],
    )
    res = generate_cv_candidate(snap, pub_req, owner_contact_policy=owner_pub)
    assert res.status == "ready" and res.renderer_safe_document is not None
    dumped = json.dumps(res.renderer_safe_document.model_dump(mode="json"))
    assert "Deterministic Career Pipeline" in dumped
    assert "Internal Grading Assistant" not in dumped
    assert "private_canary@example.invalid" not in dumped
    assert "+1-555-0199-CANARY" not in dumped
    assert "javascript:alert(1)" not in dumped

    # PUBLIC_PORTFOLIO approval must NOT authorize PUBLIC_CV
    port_only_approvals = [
        a.model_copy(update={"destination": PublicationDestination.PUBLIC_PORTFOLIO})
        if a.target_id == "proj_cvpub01"
        else a
        for a in snap.approvals
    ]
    snap_port_only = snap.model_copy(update={"approvals": port_only_approvals})
    res_no_cv_appr = generate_cv_candidate(snap_port_only, pub_req)
    # proj_cvpub01 has a locked claim, so unauthorized locked project blocks candidate
    assert res_no_cv_appr.status == "blocked"
    assert any("unauthorized_locked_project_content" in b for b in res_no_cv_appr.blockers)

    # Repository visibility downgrade (public -> private) removes project from public CV
    downgraded_repos = [
        r.model_copy(
            update={"visibility": "private", "privacy_tier": PrivacyClassification.PRIVATE}
        )
        if r.id == "repo_cvpub01"
        else r
        for r in snap.repositories
    ]
    # Unlock claim so we verify project exclusion cleanly rather than lock block
    unlocked_claims = [c.model_copy(update={"locked": False}) for c in snap.claims]
    snap_downgraded = snap.model_copy(
        update={"repositories": downgraded_repos, "claims": unlocked_claims}
    )
    res_down = generate_cv_candidate(snap_downgraded, pub_req)
    assert res_down.status == "ready"
    assert res_down.document is not None
    assert res_down.renderer_safe_document is not None
    assert "non_public_repository:proj_cvpub01" in res_down.document.quarantined_or_excluded_reasons
    assert "Deterministic Career Pipeline" not in json.dumps(
        res_down.renderer_safe_document.model_dump(mode="json")
    )

    # CONFIDENTIAL project is excluded even in PRIVATE CV
    conf_proj = snap.projects[1].model_copy(
        update={"id": "proj_conf01", "privacy_tier": PrivacyClassification.CONFIDENTIAL}
    )
    conf_appr = ApprovalRecord(
        id="appr_conf01",
        destination=PublicationDestination.PRIVATE_CV,
        target_id="proj_conf01",
        target_digest=record_content_digest(conf_proj),
        decision="approved",
        approved_at=ts,
        approver="owner",
        privacy_tier=PrivacyClassification.CONFIDENTIAL,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    snap_conf = snap.model_copy(
        update={
            "projects": [*snap.projects, conf_proj],
            "approvals": [*snap.approvals, conf_appr],
        }
    )
    priv_req = CVGenerationRequest(audience=CVAudience.PRIVATE, generated_at=ts)
    res_priv = generate_cv_candidate(snap_conf, priv_req)
    assert res_priv.status == "ready" and res_priv.document is not None
    assert "restricted_tier:proj_conf01" in res_priv.document.quarantined_or_excluded_reasons
