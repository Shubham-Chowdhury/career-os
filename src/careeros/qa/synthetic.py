"""Zero-network synthetic QA demonstration for CLI and hosted CI smoke tests (`MOD-07`)."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime

from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVGenerationRequest,
    CVTemplateConfig,
)
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import ProvenanceSource, PublicationDestination
from careeros.knowledge.privacy import record_content_digest
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.qa.models import REQUIRED_BROWSER_GATE_IDS, QACandidateIntent, QAGateStatus
from careeros.qa.portfolio import InventoryCompletenessProof
from careeros.qa.service import QACandidateInput, run_core_qa


def build_synthetic_qa_candidate() -> QACandidateInput:
    """Build a valid synthetic CV + portfolio candidate with complete inventory proof."""
    ts = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    eval_date = date(2026, 12, 21)
    snap = build_synthetic_cv_snapshot()

    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    snap = snap.model_copy(
        update={
            "approvals": [
                *snap.approvals,
                ApprovalRecord(
                    id="appr_qaproj1",
                    target_id=pub_proj.id,
                    target_digest=record_content_digest(pub_proj),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=ts,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=ts,
                    updated_at=ts,
                ),
                ApprovalRecord(
                    id="appr_qaclm1",
                    target_id=pub_claim.id,
                    target_digest=record_content_digest(pub_claim),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=ts,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=ts,
                    updated_at=ts,
                ),
            ]
        }
    )

    cv_req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        contact_policy=ContactDisclosurePolicy(
            include_public_emails=["public@example.dev"],
        ),
        generated_at=ts,
    )
    cv_res = generate_cv_candidate(snap, cv_req, owner_contact_policy=cv_req.contact_policy)
    port_res = compose_public_portfolio_content(snap, evaluation_date=eval_date)
    coll_sha = f"sha256:{hashlib.sha256(b'synth_qa_inventory_001').hexdigest()}"

    return QACandidateInput(
        snapshot=snap,
        evaluation_date=eval_date,
        source_revision="rev_synth_qa_001",
        intent=QACandidateIntent.SEMANTIC_PREVIEW,
        evidence_classification="synthetic",
        cv_document=cv_res.document,
        cv_view=cv_res.renderer_safe_document,
        cv_template=CVTemplateConfig(),
        portfolio_content=port_res.content,
        inventory_proof=InventoryCompletenessProof(
            source_revision="rev_synth_qa_001",
            complete=True,
            status="complete",
            collection_digest=coll_sha,
        ),
        allowed_public_emails={"public@example.dev"},
        restricted_canaries={"private_canary@example.invalid", "+1-555-0199-CANARY"},
    )


def run_synthetic_qa_demo() -> dict[str, object]:
    """Run core QA on synthetic fixtures plus a redacted canary negative probe."""
    ts = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    trusted_policy = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])
    clean = build_synthetic_qa_candidate()
    clean_report = run_core_qa(clean, owner_contact_policy=trusted_policy, evaluated_at=ts)

    probe = clean.model_copy(
        update={
            "extra_public_surfaces": {
                "probe.txt": "leaked ghp_" + ("A" * 24) + " private_canary@example.invalid"
            }
        }
    )
    probe_report = run_core_qa(probe, owner_contact_policy=trusted_policy, evaluated_at=ts)
    priv_probe_gate = next(g for g in probe_report.gates if g.gate_id == "qa_privacy_secret_scan")
    pending_browser = [
        g.gate_id
        for g in clean_report.gates
        if g.gate_id in REQUIRED_BROWSER_GATE_IDS and g.status == QAGateStatus.NOT_RUN
    ]
    return {
        "status": "ok",
        "synthetic_demo": True,
        "preview_only": True,
        "evidence_classification": "synthetic",
        "core_qa_passed": clean_report.core_qa_passed,
        "release_ready": clean_report.release_ready,
        "qa_status": clean_report.status.value,
        "report_digest": clean_report.report_digest,
        "browser_gates_pending": pending_browser,
        "canary_probe_rejected": priv_probe_gate.status == QAGateStatus.FAIL,
        "live_deployment_performed": False,
    }
