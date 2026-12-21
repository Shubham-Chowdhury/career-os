"""Group F tests: QA orchestration, exception safety, CLI demo, and release boundary."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from io import StringIO

import pytest

from careeros.cli import main as cli_main
from careeros.cv.models import ContactDisclosurePolicy
from careeros.qa.models import QAGateStatus, QAStatus, verify_report_binding
from careeros.qa.service import run_core_qa
from careeros.qa.synthetic import build_synthetic_qa_candidate, run_synthetic_qa_demo

_TS = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
_POLICY = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])


def test_core_qa_orchestration_and_browser_gate_blocking() -> None:
    cand = build_synthetic_qa_candidate()
    r1 = run_core_qa(cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    r2 = run_core_qa(cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    assert r1.report_digest == r2.report_digest
    # Semantic preview lacks physical PDF/DOCX artifacts -> INCOMPLETE, never CORE_PASSED
    assert r1.status == QAStatus.INCOMPLETE
    assert r1.core_qa_passed is False
    assert r1.release_ready is False
    art_gate = next(g for g in r1.gates if g.gate_id == "qa_artifact_byte_integrity")
    assert art_gate.status == QAGateStatus.NOT_RUN
    ok, errs = verify_report_binding(r1, r1.bindings)
    assert not ok
    assert "core_qa_not_passed" in errs
    assert "release_qa_incomplete" in errs


def test_core_qa_fails_on_canary_no_candidate_and_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cand = build_synthetic_qa_candidate()
    probe = cand.model_copy(update={"extra_public_surfaces": {"leak.txt": "ghp_" + ("X" * 24)}})
    r_leak = run_core_qa(probe, owner_contact_policy=_POLICY, evaluated_at=_TS)
    assert r_leak.status == QAStatus.FAILED
    assert r_leak.core_qa_passed is False
    assert r_leak.release_ready is False
    priv_probe = next(g for g in r_leak.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_probe.status == QAGateStatus.FAIL
    assert "leak_github_pat_classic" in priv_probe.finding_codes

    empty_cand = cand.model_copy(update={"cv_document": None, "portfolio_content": None})
    r_empty = run_core_qa(empty_cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    assert r_empty.status == QAStatus.FAILED

    import careeros.qa.service as qa_svc

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom sensitive token ghp_should_not_leak")

    monkeypatch.setattr(qa_svc, "run_privacy_secret_gate", _boom)
    r_exc = run_core_qa(cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    priv_gate = next(g for g in r_exc.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_gate.status == QAGateStatus.FAIL
    assert priv_gate.finding_codes == ["gate_execution_exception"]
    assert "ghp_should_not_leak" not in r_exc.model_dump_json()


def test_cli_qa_demo_and_synthetic_helper() -> None:
    demo = run_synthetic_qa_demo()
    assert demo["status"] == "ok"
    assert demo["preview_only"] is True
    assert demo["core_qa_passed"] is False
    assert demo["qa_status"] == "incomplete"
    assert demo["release_ready"] is False
    assert demo["canary_probe_rejected"] is True

    out, err = StringIO(), StringIO()
    assert cli_main(["qa", "demo"], stdout=out, stderr=err) == 0
    payload = json.loads(out.getvalue())
    assert payload["status"] == "ok"
    assert payload["synthetic_demo"] is True
    assert payload["preview_only"] is True
    assert payload["evidence_classification"] == "synthetic"
    assert payload["core_qa_passed"] is False
    assert payload["qa_status"] == "incomplete"
    assert payload["release_ready"] is False
    assert payload["live_deployment_performed"] is False
    assert len(payload["browser_gates_pending"]) == 3


def test_fix002_intent_schema_combinations() -> None:
    from careeros.qa.models import QACandidateIntent

    cand = build_synthetic_qa_candidate()

    # CV_RELEASE missing render_result & template fails closed
    cv_rel = cand.model_copy(
        update={
            "intent": QACandidateIntent.CV_RELEASE,
            "cv_render_result": None,
            "cv_template": None,
        }
    )
    r_cv = run_core_qa(cv_rel, evaluated_at=_TS)
    schema_cv = next(g for g in r_cv.gates if g.gate_id == "qa_schema_integrity")
    assert schema_cv.status == QAGateStatus.FAIL
    assert "cv_render_result_missing_for_release" in schema_cv.finding_codes
    assert "cv_template_missing_for_release" in schema_cv.finding_codes

    # PORTFOLIO_ONLY with missing portfolio_content AND unexpected CV document fails
    po_bad = cand.model_copy(
        update={
            "intent": QACandidateIntent.PORTFOLIO_ONLY,
            "portfolio_content": None,
        }
    )
    r_po = run_core_qa(po_bad, evaluated_at=_TS)
    schema_po = next(g for g in r_po.gates if g.gate_id == "qa_schema_integrity")
    assert schema_po.status == QAGateStatus.FAIL
    assert "portfolio_content_missing" in schema_po.finding_codes
    assert "cv_context_unexpected_for_portfolio_only" in schema_po.finding_codes

    # Valid PORTFOLIO_ONLY (no CV context) passes schema & artifact gates
    po_ok = cand.model_copy(
        update={
            "intent": QACandidateIntent.PORTFOLIO_ONLY,
            "cv_document": None,
            "cv_view": None,
            "cv_template": None,
            "cv_render_result": None,
            "pdf_bytes": None,
            "docx_bytes": None,
        }
    )
    r_po_ok = run_core_qa(po_ok, owner_contact_policy=_POLICY, evaluated_at=_TS)
    schema_ok = next(g for g in r_po_ok.gates if g.gate_id == "qa_schema_integrity")
    art_ok = next(g for g in r_po_ok.gates if g.gate_id == "qa_artifact_byte_integrity")
    port_ok = next(g for g in r_po_ok.gates if g.gate_id == "qa_portfolio_authorization")
    assert schema_ok.status == QAGateStatus.PASS
    assert art_ok.status == QAGateStatus.PASS
    # PORTFOLIO_ONLY without trusted portfolio context MUST fail QA-F08 checks
    assert port_ok.status == QAGateStatus.FAIL
    assert "portfolio_trusted_context_missing" in port_ok.finding_codes

    # PORTFOLIO_ONLY with unexpected cv_template & resource digest fails (FIX-007)
    po_tmpl = po_ok.model_copy(
        update={
            "cv_template": cand.cv_template,
            "expected_template_resource_digest": f"sha256:{'a' * 64}",
        }
    )
    r_po_tmpl = run_core_qa(po_tmpl, owner_contact_policy=_POLICY, evaluated_at=_TS)
    schema_po_tmpl = next(g for g in r_po_tmpl.gates if g.gate_id == "qa_schema_integrity")
    assert "cv_context_unexpected_for_portfolio_only" in schema_po_tmpl.finding_codes

    # CV_RELEASE with conflicting cv_document vs final_document & mismatched template fails
    from careeros.cv.models import CVTemplateConfig
    from careeros.cv.render_models import CVRenderResult
    from careeros.knowledge.enums import PublicationDestination

    assert cand.cv_document is not None and cand.cv_template is not None
    diff_tmpl = CVTemplateConfig(paper_size="LETTER")
    conf_doc = cand.cv_document.model_copy(update={"template": diff_tmpl})
    fake_rr = CVRenderResult(
        status="rendered",
        audience=cand.cv_document.audience,
        destination=PublicationDestination.PUBLIC_CV,
        template_id=cand.cv_template.template_id,
        template_version=cand.cv_template.template_version,
        template_digest=f"sha256:{'b' * 64}",
        final_document=conf_doc,
        rendered_at=_TS,
    )
    cv_conf = cand.model_copy(
        update={"intent": QACandidateIntent.CV_RELEASE, "cv_render_result": fake_rr}
    )
    r_conf = run_core_qa(cv_conf, owner_contact_policy=_POLICY, evaluated_at=_TS)
    schema_conf = next(g for g in r_conf.gates if g.gate_id == "qa_schema_integrity")
    assert "cv_document_handoff_conflict" in schema_conf.finding_codes

    cv_tm_bad = cand.model_copy(
        update={
            "intent": QACandidateIntent.CV_RELEASE,
            "cv_template": diff_tmpl,
            "cv_render_result": fake_rr.model_copy(update={"final_document": None}),
        }
    )
    r_tm_bad = run_core_qa(cv_tm_bad, owner_contact_policy=_POLICY, evaluated_at=_TS)
    schema_tm_bad = next(g for g in r_tm_bad.gates if g.gate_id == "qa_schema_integrity")
    assert "cv_document_template_mismatch" in schema_tm_bad.finding_codes


def test_group_d_and_e_untrusted_allowlist_and_surface_collision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cand = build_synthetic_qa_candidate()

    # Caller allowlist cannot authorize an email without trusted owner_contact_policy
    r_no_pol = run_core_qa(cand, evaluated_at=_TS)
    priv_no_pol = next(g for g in r_no_pol.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_no_pol.status == QAGateStatus.FAIL
    assert "unapproved_email_disclosure" in priv_no_pol.finding_codes

    # Caller attempting to collide with reserved mandatory scan surfaces MUST fail
    for reserved in ("cv.pdf.text", "cv.docx.text", "cv.renderer_safe", "portfolio.content"):
        coll_cand = cand.model_copy(update={"extra_public_surfaces": {reserved: "clean text"}})
        r_coll = run_core_qa(coll_cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
        priv_coll = next(g for g in r_coll.gates if g.gate_id == "qa_privacy_secret_scan")
        assert priv_coll.status == QAGateStatus.FAIL
        assert "scan_surface_collision" in priv_coll.finding_codes
        assert all(
            f.location == "extra_public_surfaces.reserved_collision"
            for f in priv_coll.findings
            if f.code == "scan_surface_collision"
        )
        assert r_coll.core_qa_passed is False
        assert r_coll.release_ready is False

    # Oversized extra_public_surfaces fails closed early before scanning
    many_cand = cand.model_copy(
        update={"extra_public_surfaces": {f"extra_{i:02d}.txt": "ok" for i in range(40)}}
    )
    r_many = run_core_qa(many_cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    priv_many = next(g for g in r_many.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_many.status == QAGateStatus.FAIL
    assert "scan_surface_count_exceeded" in priv_many.finding_codes

    # Public extra surface cannot reuse CV contact allowance without PUBLIC_PORTFOLIO approval
    bleed_cand = cand.model_copy(
        update={"extra_public_surfaces": {"extra.txt": "Contact: public@example.dev"}}
    )
    r_bleed = run_core_qa(bleed_cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    priv_bleed = next(g for g in r_bleed.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_bleed.status == QAGateStatus.FAIL
    assert "unapproved_email_disclosure" in priv_bleed.finding_codes

    # Exception inside derive_authorized_contacts fails closed inside _safe_execute
    import careeros.qa.service as qa_svc

    def _boom_contacts(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("boom sensitive contact leak")

    monkeypatch.setattr(qa_svc, "derive_authorized_contacts", _boom_contacts)
    r_c_exc = run_core_qa(cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    priv_exc = next(g for g in r_c_exc.gates if g.gate_id == "qa_privacy_secret_scan")
    assert priv_exc.status == QAGateStatus.FAIL
    assert priv_exc.finding_codes == ["gate_execution_exception"]
    assert "boom sensitive contact leak" not in r_c_exc.model_dump_json()


def test_qa_a2d_authoritative_storage_and_release_inventory() -> None:
    from datetime import timedelta

    from careeros.change_detection import SyncState
    from careeros.models.checkpoint import SynchronisationCheckpoint
    from careeros.models.run import TriggerType
    from careeros.qa.models import QACandidateIntent
    from careeros.qa.portfolio import AuthoritativeInventoryEvidence, InventoryFreshnessPolicy
    from careeros.vault.models import ExecutionStateRecord, VaultStateBundle
    from careeros.vault.store import InMemoryVaultStorage

    cand = build_synthetic_qa_candidate()
    rel_cand = cand.model_copy(update={"intent": QACandidateIntent.PORTFOLIO_ONLY})

    # Release intent without authoritative storage MUST fail closed (even with candidate proof)
    r_miss = run_core_qa(rel_cand, owner_contact_policy=_POLICY, evaluated_at=_TS)
    inv_miss = next(g for g in r_miss.gates if g.gate_id == "qa_inventory_completeness")
    assert inv_miss.status == QAGateStatus.FAIL
    assert "inventory_authoritative_storage_missing" in inv_miss.finding_codes
    assert r_miss.core_qa_passed is False
    assert r_miss.release_ready is False
    assert r_miss.bindings.public_cv_provenance_verified is None

    # Valid authoritative InMemoryVaultStorage positive control passes inventory gate
    bundle = VaultStateBundle.build_validated(
        knowledge=cand.snapshot,
        sync_state=SyncState(),
        continuation=None,
        checkpoint=SynchronisationCheckpoint(
            last_attempted_execution=_TS,
            last_successful_full_reconciliation=_TS,
        ),
        execution_state=ExecutionStateRecord(
            run_id="run_qa_auth1",
            status="completed",
            last_trigger=TriggerType.SCHEDULE,
            last_collection_completed_at=_TS,
            pending_continuation=False,
            inaccessible_node_ids=(),
            updated_at=_TS,
        ),
        revision=1,
        updated_at=_TS,
    )
    store = InMemoryVaultStorage()
    rev_handle = store.commit_bundle(bundle, expected_revision="0")
    fresh_pol = InventoryFreshnessPolicy(evaluation_time=_TS + timedelta(hours=1), max_age_hours=24)
    r_ok = run_core_qa(
        rel_cand,
        owner_contact_policy=_POLICY,
        authoritative_storage=store,
        freshness_policy=fresh_pol,
        evaluated_at=_TS,
    )
    inv_ok = next(g for g in r_ok.gates if g.gate_id == "qa_inventory_completeness")
    assert inv_ok.status == QAGateStatus.PASS, inv_ok.finding_codes

    # Release intent WITH storage but WITHOUT freshness_policy MUST fail closed
    r_no_fp = run_core_qa(
        rel_cand,
        owner_contact_policy=_POLICY,
        authoritative_storage=store,
        freshness_policy=None,
        evaluated_at=_TS,
    )
    inv_no_fp = next(g for g in r_no_fp.gates if g.gate_id == "qa_inventory_completeness")
    assert inv_no_fp.status == QAGateStatus.FAIL
    assert "inventory_freshness_policy_missing" in inv_no_fp.finding_codes

    # Forged candidate inventory_evidence conflicting with authoritative storage fails closed
    forged_ev = AuthoritativeInventoryEvidence(
        bundle=bundle,
        revision_handle=rev_handle.model_copy(update={"revision_id": "forged_rev_999"}),
    )
    r_forg = run_core_qa(
        rel_cand.model_copy(update={"inventory_evidence": forged_ev}),
        owner_contact_policy=_POLICY,
        authoritative_storage=store,
        freshness_policy=fresh_pol,
        evaluated_at=_TS,
    )
    inv_forg = next(g for g in r_forg.gates if g.gate_id == "qa_inventory_completeness")
    assert inv_forg.status == QAGateStatus.FAIL
    assert "inventory_storage_evidence_mismatch" in inv_forg.finding_codes

    # Conflicting candidate portfolio_current_content vs trusted_portfolio_context fails closed
    from careeros.portfolio.models import PortfolioContent
    from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline
    from careeros.qa.portfolio import TrustedPortfolioContext

    base = build_synthetic_portfolio_baseline()
    t_ctx = TrustedPortfolioContext(
        current_content=PortfolioContent(),
        current_file_digest=f"sha256:{'c' * 64}",
        baseline=base,
        source_revision="rev_trusted_1",
    )
    r_port_conf = run_core_qa(
        rel_cand.model_copy(update={"portfolio_current_content": cand.portfolio_content}),
        owner_contact_policy=_POLICY,
        authoritative_storage=store,
        freshness_policy=fresh_pol,
        trusted_portfolio_context=t_ctx,
        evaluated_at=_TS,
    )
    port_conf = next(g for g in r_port_conf.gates if g.gate_id == "qa_portfolio_authorization")
    assert port_conf.status == QAGateStatus.FAIL
    assert "portfolio_current_content_conflict" in port_conf.finding_codes
