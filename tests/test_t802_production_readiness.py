"""Synthetic regression tests for T-802 CV template, portfolio migration, preview & 240h."""

from __future__ import annotations

import ast
import json
import re
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from careeros.automation import production_runtime
from careeros.automation.candidate import build_synthetic_initial_vault_bundle
from careeros.automation.production_runtime import (
    DEFAULT_GEMINI_PREVIEW_BUDGET,
    ProductionPreviewResult,
    ProductionRuntimePolicy,
    check_240h_schedule_gate_from_env,
    run_production_preview_from_env,
    run_production_preview_pipeline,
    verify_production_publish_authorization,
)
from careeros.cv.models import CVAudience, CVGenerationRequest
from careeros.cv.render_models import (
    DEFAULT_TEMPLATE_RESOURCE,
    OWNER_TEMPLATE_RESOURCE,
)
from careeros.cv.render_pdf import load_packaged_typst_template, render_pdf_bytes
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.cv.validation import strip_to_renderer_safe
from careeros.errors import CVRenderingError, ReleaseError
from careeros.intelligence.disclosure import build_disclosable_inference_request
from careeros.intelligence.models import IntelligenceTaskType
from careeros.intelligence.synthetic import build_synthetic_disclosable_snapshot
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
)
from careeros.knowledge.privacy import record_content_digest
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.run import EvaluationStatus, ReasonCode, RunResult, TriggerType
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.migration import (
    PortfolioMigrationSpec,
    build_portfolio_migration_bundle,
)
from careeros.portfolio.models import AdapterConfig, PortfolioCompositionResult
from careeros.release.approval import ReleaseApprovalSubmission
from careeros.vault.store import FileVaultStorage, InMemoryVaultStorage

_T0 = datetime(2026, 12, 27, 2, 0, tzinfo=UTC)


def test_t802_owner_cv_template_loads_and_renders_with_selection() -> None:
    """Owner ATS Typst template loads cleanly, rejects unknown, and integrates with render."""
    default_src, default_dig = load_packaged_typst_template(DEFAULT_TEMPLATE_RESOURCE)
    owner_src, owner_dig = load_packaged_typst_template(OWNER_TEMPLATE_RESOURCE)
    assert "data.json" in owner_src
    assert default_src != owner_src
    assert default_dig != owner_dig
    assert "Shubham" not in owner_src

    with pytest.raises(CVRenderingError) as exc:
        load_packaged_typst_template("nonexistent_v99.typ")
    assert exc.value.code == "TEMPLATE_NOT_FOUND"

    # Verify render_pdf_bytes passes OWNER_TEMPLATE_RESOURCE to typst compile cleanly
    snap = build_synthetic_cv_snapshot()
    gen_req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        generated_at=_T0,
    )
    gen_res = generate_cv_candidate(snap, gen_req)
    assert gen_res.document is not None
    view = strip_to_renderer_safe(gen_res.document)

    with pytest.raises(CVRenderingError) as exc_bin:
        render_pdf_bytes(
            view,
            gen_req.template,
            typst_bin="nonexistent_typst_binary_for_test",
            template_resource=OWNER_TEMPLATE_RESOURCE,
        )
    assert exc_bin.value.code == "TYPST_VERSION_ERROR"


def test_t802_portfolio_migration_bundle_and_path_safety() -> None:
    """Portfolio migration builds allowlisted JSON/CV files and rejects presentation writes."""
    snap = build_synthetic_cv_snapshot()
    comp = compose_public_portfolio_content(snap, evaluation_date=_T0.date())
    assert comp.status == "ready"
    assert comp.content is not None

    cfg = AdapterConfig(
        content_path="src/data/portfolio-content.json",
        public_cv_path="public/cv/resume.pdf",
    )
    _, tmpl_dig = load_packaged_typst_template(OWNER_TEMPLATE_RESOURCE)
    bundle = build_portfolio_migration_bundle(
        config=cfg,
        content=comp.content,
        generated_at=_T0,
        template_id=OWNER_TEMPLATE_RESOURCE,
        template_digest=tmpl_dig,
        pdf_bytes=b"%PDF-1.4\nsynth\n",
        docx_bytes=b"PK\x03\x04synth",
    )
    assert set(bundle.text_files) == {
        "src/data/portfolio-content.json",
        "public/cv/cv-manifest.json",
    }
    assert set(bundle.binary_files) == {"public/cv/resume.pdf", "public/cv/resume.docx"}
    manifest = json.loads(bundle.text_files["public/cv/cv-manifest.json"])
    assert manifest["template_id"] == OWNER_TEMPLATE_RESOURCE
    assert manifest["template_digest"] == tmpl_dig

    bundle_no_bin = build_portfolio_migration_bundle(
        config=cfg,
        content=comp.content,
        generated_at=_T0,
        template_id=OWNER_TEMPLATE_RESOURCE,
        template_digest=tmpl_dig,
    )
    assert bundle_no_bin.binary_files == {}

    bad_content = comp.content.model_copy()
    object.__setattr__(bad_content, "schema_version", "0.0.1")
    with pytest.raises(ReleaseError) as exc_ver:
        build_portfolio_migration_bundle(
            config=cfg,
            content=bad_content,
            generated_at=_T0,
            template_id=OWNER_TEMPLATE_RESOURCE,
            template_digest=tmpl_dig,
        )
    assert exc_ver.value.code == "PORTFOLIO_SCHEMA_MISMATCH"

    for bad_spec in (
        PortfolioMigrationSpec(content_path="src/App.tsx"),
        PortfolioMigrationSpec(cv_pdf_path="../escape.pdf"),
        PortfolioMigrationSpec(cv_manifest_path="package.json"),
        PortfolioMigrationSpec(content_path="src/data/another.json"),
        PortfolioMigrationSpec(cv_docx_path="public/cv/RESUME.pdf"),
    ):
        with pytest.raises(ReleaseError) as exc_path:
            build_portfolio_migration_bundle(
                config=cfg,
                content=comp.content,
                generated_at=_T0,
                template_id=OWNER_TEMPLATE_RESOURCE,
                template_digest=tmpl_dig,
                spec=bad_spec,
            )
        assert exc_path.value.code == "UNSAFE_PORTFOLIO_PATH"

    for bad_config in (
        AdapterConfig(public_cv_path="public/cv/resume.txt"),
        AdapterConfig(content_path="public/cv/CV-MANIFEST.json"),
        AdapterConfig(content_path="src/data/content.txt"),
        AdapterConfig(presentation_paths=["SRC/DATA/PORTFOLIO-CONTENT.JSON"]),
        AdapterConfig(content_path="../escape.json"),
    ):
        with pytest.raises(ReleaseError) as exc_config:
            build_portfolio_migration_bundle(
                config=bad_config,
                content=comp.content,
                generated_at=_T0,
                template_id=OWNER_TEMPLATE_RESOURCE,
                template_digest=tmpl_dig,
            )
        assert exc_config.value.code == "UNSAFE_PORTFOLIO_PATH"


def test_t802_production_preview_pipeline_and_manual_publish_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Production preview verifies full chain non-destructively and enforces manual approval."""
    assert DEFAULT_GEMINI_PREVIEW_BUDGET.request_timeout_seconds == 60.0
    assert DEFAULT_GEMINI_PREVIEW_BUDGET.overall_deadline_seconds == 75.0
    assert DEFAULT_GEMINI_PREVIEW_BUDGET.max_requests == 1
    assert DEFAULT_GEMINI_PREVIEW_BUDGET.max_retries == 0

    cfg = AdapterConfig()
    empty_storage = InMemoryVaultStorage()
    blocked, blocked_mig = run_production_preview_pipeline(
        run_id="run_t802_uninit",
        now=_T0,
        vault_storage=empty_storage,
        portfolio_config=cfg,
    )
    assert blocked.status == "blocked"
    assert blocked.reason_code == "vault_uninitialized"
    assert blocked_mig is None

    with pytest.raises(ReleaseError) as exc_tmpl:
        run_production_preview_pipeline(
            run_id="run_t802_bad_tmpl",
            now=_T0,
            vault_storage=empty_storage,
            portfolio_config=cfg,
            policy=ProductionRuntimePolicy(template_resource="bad.typ"),
        )
    assert exc_tmpl.value.code == "UNSUPPORTED_CV_TEMPLATE"

    with pytest.raises(ReleaseError) as exc_pub_pol:
        run_production_preview_pipeline(
            run_id="run_t802_bad_pol",
            now=_T0,
            vault_storage=empty_storage,
            portfolio_config=cfg,
            policy=ProductionRuntimePolicy(production_publishing_enabled=True),
        )
    assert exc_pub_pol.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # Seed initialized vault with synthetic disclosable snapshot (public + AI disclosure allowed)
    base_bundle = build_synthetic_initial_vault_bundle(
        now=_T0 - timedelta(days=11),
        run_id="run_t802_seed_001",
    )
    base_disclosable = build_synthetic_disclosable_snapshot(include_disclosable_cert=True)
    claim_approvals = [
        ApprovalRecord(
            id=f"appr_synth_claim_{idx:02d}",
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            target_id=c.id,
            target_digest=record_content_digest(c),
            decision="approved",
            approved_at=_T0,
            approver="synthetic_owner",
            privacy_tier=PrivacyClassification.PRIVATE,
            provenance=ProvenanceSource.OWNER_MANUAL,
            created_at=_T0,
            updated_at=_T0,
        )
        for idx, c in enumerate(base_disclosable.claims)
        if c.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    ]
    seeded_knowledge = base_disclosable.model_copy(
        update={"approvals": [*base_disclosable.approvals, *claim_approvals]}
    )
    req = build_disclosable_inference_request(
        seeded_knowledge,
        task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
    )
    assert len(req.approved_projects) >= 1
    assert len(req.approved_evidence) >= 1
    non_disclosable_proj_ids = {
        p.id
        for p in seeded_knowledge.projects
        if not p.ai_disclosure_allowed or p.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
    }
    non_disclosable_ev_ids = {
        e.id
        for e in seeded_knowledge.evidence
        if not e.ai_disclosure_allowed or e.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
    }
    assert non_disclosable_proj_ids
    assert non_disclosable_ev_ids
    assert all(p.project_id not in non_disclosable_proj_ids for p in req.approved_projects)
    assert all(e.evidence_id not in non_disclosable_ev_ids for e in req.approved_evidence)
    seeded = base_bundle.model_copy(
        update={
            "knowledge": seeded_knowledge,
            "checkpoint": SynchronisationCheckpoint(
                last_successful_full_reconciliation=_T0 - timedelta(hours=250)
            ),
        }
    ).with_updated_manifest(revision=base_bundle.manifest.revision, updated_at=_T0)
    storage = InMemoryVaultStorage(initial_bundle=seeded)

    preview, migration = run_production_preview_pipeline(
        run_id="run_t802_preview_ok",
        now=_T0,
        vault_storage=storage,
        portfolio_config=cfg,
        pdf_bytes=b"%PDF-1.4\nsynth\n",
    )
    assert isinstance(preview, ProductionPreviewResult)
    assert preview.status == "preview_prepared"
    assert preview.cv_artifacts_rendered is False
    assert preview.live_production_modified is False
    assert preview.production_publishing_enabled is False
    assert preview.production_scheduling_enabled is False
    assert preview.reconciliation_due is True
    assert preview.next_due_at == _T0 - timedelta(hours=10)
    assert preview.cv_template_id == OWNER_TEMPLATE_RESOURCE
    assert preview.portfolio_project_count >= 1
    assert preview.validated_claim_count >= 1
    assert migration is not None

    # Scheduled trigger before 240h returns not_due
    recent = base_bundle.model_copy(
        update={
            "knowledge": seeded_knowledge,
            "checkpoint": SynchronisationCheckpoint(
                last_successful_full_reconciliation=_T0 - timedelta(hours=100)
            ),
        }
    ).with_updated_manifest(revision=base_bundle.manifest.revision, updated_at=_T0)
    recent_storage = InMemoryVaultStorage(initial_bundle=recent)
    not_due, not_due_mig = run_production_preview_pipeline(
        run_id="run_t802_not_due",
        now=_T0,
        vault_storage=recent_storage,
        portfolio_config=cfg,
        trigger=TriggerType.SCHEDULE,
    )
    assert not_due.status == "not_due"
    assert not_due.reconciliation_due is False
    assert not_due_mig is None

    # Future checkpoint triggers invalid_checkpoint blocked outcome
    future = base_bundle.model_copy(
        update={
            "knowledge": seeded_knowledge,
            "checkpoint": SynchronisationCheckpoint(
                last_successful_full_reconciliation=_T0 + timedelta(hours=10)
            ),
        }
    ).with_updated_manifest(revision=base_bundle.manifest.revision, updated_at=_T0)
    future_res, _ = run_production_preview_pipeline(
        run_id="run_t802_future",
        now=_T0,
        vault_storage=InMemoryVaultStorage(initial_bundle=future),
        portfolio_config=cfg,
    )
    assert future_res.status == "blocked"
    assert future_res.reason_code == "invalid_checkpoint"

    # None checkpoint covers _compute_next_due_at(None) (line 128)
    none_ckpt_bundle = base_bundle.model_copy(
        update={
            "knowledge": seeded_knowledge,
            "checkpoint": SynchronisationCheckpoint(last_successful_full_reconciliation=None),
        }
    ).with_updated_manifest(revision=base_bundle.manifest.revision, updated_at=_T0)
    none_ckpt_res, _ = run_production_preview_pipeline(
        run_id="run_t802_none_ckpt",
        now=_T0,
        vault_storage=InMemoryVaultStorage(initial_bundle=none_ckpt_bundle),
        portfolio_config=cfg,
    )
    assert none_ckpt_res.status == "preview_prepared"
    assert none_ckpt_res.next_due_at is None

    # Blocked portfolio composition branch (lines 246-261)
    def _blocked_comp(*_args: object, **_kwargs: object) -> PortfolioCompositionResult:
        return PortfolioCompositionResult(
            status="blocked",
            content=None,
            blockers=["missing_verified_content"],
        )

    with monkeypatch.context() as mp:
        mp.setattr(production_runtime, "compose_public_portfolio_content", _blocked_comp)
        comp_blocked, comp_blocked_mig = run_production_preview_pipeline(
            run_id="run_t802_comp_blocked",
            now=_T0,
            vault_storage=storage,
            portfolio_config=cfg,
        )
    assert comp_blocked.status == "blocked"
    assert comp_blocked.reason_code == "missing_verified_content"
    assert comp_blocked_mig is None

    # Prepared previews cannot authorize publication, even with a caller-asserted QA flag.
    legacy_preview = preview.model_copy(update={"status": "preview_verified"})
    # Exercise every diagnostic even if a caller fabricates a legacy verified status.
    for pol, prev, qa_ok, exp_code in (
        (
            ProductionRuntimePolicy(production_publishing_enabled=False),
            preview,
            True,
            "PRODUCTION_PUBLISHING_DISABLED",
        ),
        (
            ProductionRuntimePolicy(production_publishing_enabled=True, preview_only=True),
            preview,
            True,
            "PREVIEW_ONLY_POLICY",
        ),
        (
            ProductionRuntimePolicy(production_publishing_enabled=True, preview_only=False),
            blocked,
            True,
            "PREVIEW_NOT_VERIFIED",
        ),
        (
            ProductionRuntimePolicy(production_publishing_enabled=True, preview_only=False),
            legacy_preview,
            False,
            "QA_VERIFICATION_REQUIRED",
        ),
        (
            ProductionRuntimePolicy(production_publishing_enabled=True, preview_only=False),
            legacy_preview,
            True,
            "MANUAL_APPROVAL_REQUIRED",
        ),
    ):
        with pytest.raises(ReleaseError) as exc_gate:
            verify_production_publish_authorization(
                policy=pol,
                preview=prev,
                approval=None,
                qa_passed=qa_ok,
            )
        assert exc_gate.value.code == exp_code

    # Synthetic, rejected and forged production approvals cannot authorize through this API.
    dummy_digest = f"sha256:{'0' * 64}"
    valid_approval = ReleaseApprovalSubmission(
        approval_id="appr_t802_pub01",
        release_id="rel_t802_pub01",
        approver="owner",
        decision="approved",
        input_snapshot_digest=dummy_digest,
        expected_portfolio_revision="rev_1",
        approved_content_digest=dummy_digest,
        cv_pdf_digest=dummy_digest,
        qa_report_digest=dummy_digest,
        approved_at=_T0,
    )
    for approval in (
        valid_approval,
        valid_approval.model_copy(update={"decision": "rejected"}),
        valid_approval.model_copy(update={"evidence_classification": "production"}),
    ):
        with pytest.raises(ReleaseError) as exc_approval:
            verify_production_publish_authorization(
                policy=ProductionRuntimePolicy(
                    production_publishing_enabled=True,
                    preview_only=False,
                ),
                preview=legacy_preview,
                approval=approval,
                qa_passed=True,
            )
        assert exc_approval.value.code == "AUTHENTICATED_RELEASE_REQUIRED"

    with pytest.raises(ReleaseError) as exc_prepared:
        verify_production_publish_authorization(
            policy=ProductionRuntimePolicy(
                production_publishing_enabled=True,
                preview_only=False,
            ),
            preview=preview,
            approval=valid_approval,
            qa_passed=True,
        )
    assert exc_prepared.value.code == "PREVIEW_NOT_VERIFIED"

    # Explicit vault_storage branch in run_production_preview_from_env
    explicit_env_preview = run_production_preview_from_env(
        {"PRODUCTION_PUBLISHING_ENABLED": "false"},
        vault_storage=storage,
        now=_T0,
    )
    assert explicit_env_preview.status == "preview_prepared"

    # EvaluationStatus.ERROR branch in run_production_preview_pipeline (line 204)
    def _error_eval(**_kwargs: object) -> RunResult:
        return RunResult(
            run_id="run_t802_eval_err",
            trigger=TriggerType.WORKFLOW_DISPATCH,
            evaluated_at=_T0,
            reconciliation_due=False,
            reason=ReasonCode.INVALID_INPUT,
            elapsed_hours=0.0,
            checkpoint=seeded.checkpoint,
            status=EvaluationStatus.ERROR,
            error_code="forced_eval_error",
        )

    with monkeypatch.context() as mp:
        mp.setattr(production_runtime, "evaluate_reconciliation_due", _error_eval)
        err_res, err_mig = run_production_preview_pipeline(
            run_id="run_t802_eval_err",
            now=_T0,
            vault_storage=storage,
            portfolio_config=cfg,
        )
    assert err_res.status == "blocked"
    assert err_res.reason_code == "forced_eval_error"
    assert err_mig is None

    # Workflow env entry point with FileVaultStorage
    vault_dir = tmp_path / "vault"
    fstorage = FileVaultStorage(vault_dir)
    fstorage.commit_bundle(seeded, expected_revision="0")
    env_preview = run_production_preview_from_env(
        {
            "CAREEROS_VAULT_DIR": str(vault_dir),
            "PRODUCTION_PUBLISHING_ENABLED": "false",
            "PRODUCTION_SCHEDULING_ENABLED": "false",
            "RECONCILIATION_INTERVAL_HOURS": "240",
            "PREVIEW_RUN_ID": "run_gh_env_001",
            "PREVIEW_TRIGGER": "workflow_dispatch",
        },
        now=_T0,
    )
    assert env_preview.status == "preview_prepared"

    with pytest.raises(ReleaseError) as exc_missing_dir:
        run_production_preview_from_env({"PRODUCTION_PUBLISHING_ENABLED": "false"})
    assert exc_missing_dir.value.code == "MISSING_VAULT_STORAGE"


def test_t802_render_real_preview_and_fail_closed_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Render actual public PDF/DOCX on hosted CI; reject invalid renderer readbacks."""
    snap = build_synthetic_cv_snapshot()
    base = build_synthetic_initial_vault_bundle(now=_T0, run_id="run_render_preview")
    seeded = base.model_copy(update={"knowledge": snap}).with_updated_manifest(
        revision=base.manifest.revision, updated_at=_T0
    )
    preview, migration = run_production_preview_pipeline(
        run_id="run_render_actual",
        now=_T0,
        vault_storage=InMemoryVaultStorage(initial_bundle=seeded),
        portfolio_config=AdapterConfig(),
        render_cv=True,
    )
    assert preview.status == "preview_prepared"
    assert preview.cv_artifacts_rendered is True
    assert migration is not None
    assert migration.binary_files["public/cv/resume.pdf"].startswith(b"%PDF-")
    assert migration.binary_files["public/cv/resume.docx"].startswith(b"PK")

    def _blocked(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(status="blocked", parity_ok=False)

    def _missing(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(status="rendered", parity_ok=True, artifacts=[])

    def _bad_digest(*_args: object, output_dir: Path, **_kwargs: object) -> SimpleNamespace:
        (output_dir / "test.pdf").write_bytes(b"invalid")
        return SimpleNamespace(
            status="rendered",
            parity_ok=True,
            artifacts=[SimpleNamespace(filename="test.pdf", sha256="mismatch")],
        )

    for renderer, code in (
        (_blocked, "CV_PREVIEW_RENDER_FAILED"),
        (_missing, "CV_PREVIEW_ARTIFACT_MISSING"),
        (_bad_digest, "CV_PREVIEW_DIGEST_MISMATCH"),
    ):
        monkeypatch.setattr(production_runtime, "render_cv_documents", renderer)
        with pytest.raises(ReleaseError) as exc_render:
            production_runtime._render_preview_cv(
                snap, now=_T0, template_resource=OWNER_TEMPLATE_RESOURCE
            )
        assert exc_render.value.code == code


def test_t802_240h_schedule_gate_and_workflow_template() -> None:
    """240h scheduling template stays disabled and pins verified CI actions."""
    gate = check_240h_schedule_gate_from_env(
        {
            "PRODUCTION_PUBLISHING_ENABLED": "false",
            "PRODUCTION_SCHEDULING_ENABLED": "false",
            "RECONCILIATION_INTERVAL_HOURS": "240",
        }
    )
    assert gate["interval_hours"] == 240
    assert gate["production_publishing_enabled"] is False
    assert gate["manual_approval_required"] is True

    with pytest.raises(ReleaseError) as exc_pub:
        check_240h_schedule_gate_from_env({"PRODUCTION_PUBLISHING_ENABLED": "true"})
    assert exc_pub.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    with pytest.raises(ReleaseError) as exc_int:
        check_240h_schedule_gate_from_env({"RECONCILIATION_INTERVAL_HOURS": "5"})
    assert exc_int.value.code == "INVALID_SCHEDULE_INTERVAL"

    repo_root = Path(__file__).resolve().parents[1]
    ci_yml = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_pin = re.findall(r"actions/setup-python@[0-9a-f]{40}", ci_yml)[0]
    checkout_pin = re.findall(r"actions/checkout@[0-9a-f]{40}", ci_yml)[0]
    tpl = (repo_root / "docs" / "templates" / "career-vault-production-pipeline.yml").read_text(
        encoding="utf-8"
    )
    assert setup_pin in tpl
    assert checkout_pin in tpl
    assert "if: false" in tpl
    assert 'PRODUCTION_SCHEDULING_ENABLED: "false"' in tpl
    assert 'PRODUCTION_PUBLISHING_ENABLED: "false"' in tpl
    assert "run_production_preview_from_env" in tpl
    assert "contents: read" in tpl
    assert "contents: write" not in tpl
    assert "persist-credentials: false" in tpl
    assert "--require-hashes" in tpl
    heredocs = re.findall(r"python3?\s+-\s+<<\s+'PYEOF'\r?\n(.*?)\r?\n\s*PYEOF", tpl, flags=re.S)
    assert len(heredocs) == 1
    ast.parse(textwrap.dedent(heredocs[0]))
