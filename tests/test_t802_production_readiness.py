"""Synthetic regression tests for T-802 CV template, portfolio migration, preview & 240h."""

from __future__ import annotations

import ast
import json
import re
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from careeros.automation.candidate import build_synthetic_initial_vault_bundle
from careeros.automation.production_runtime import (
    ProductionPreviewResult,
    ProductionRuntimePolicy,
    check_240h_schedule_gate_from_env,
    run_production_preview_pipeline,
    verify_production_publish_authorization,
)
from careeros.cv.render_models import (
    DEFAULT_TEMPLATE_RESOURCE,
    OWNER_TEMPLATE_RESOURCE,
)
from careeros.cv.render_pdf import load_packaged_typst_template
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.errors import CVRenderingError, ReleaseError
from careeros.knowledge.entities import ApprovalRecord, record_content_digest
from careeros.knowledge.enums import ProvenanceSource, PublicationDestination
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.run import TriggerType
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.migration import (
    PortfolioMigrationSpec,
    build_portfolio_migration_bundle,
)
from careeros.portfolio.models import AdapterConfig
from careeros.vault.store import InMemoryVaultStorage

_T0 = datetime(2026, 12, 27, 2, 0, tzinfo=UTC)


def test_t802_owner_cv_template_loads_and_rejects_unknown() -> None:
    """Owner ATS Typst template loads deterministically without hardcoded PII."""
    default_src, default_dig = load_packaged_typst_template(DEFAULT_TEMPLATE_RESOURCE)
    owner_src, owner_dig = load_packaged_typst_template(OWNER_TEMPLATE_RESOURCE)
    assert "data.json" in owner_src
    assert default_src != owner_src
    assert default_dig != owner_dig
    assert "Shubham" not in owner_src

    with pytest.raises(CVRenderingError) as exc:
        load_packaged_typst_template("nonexistent_v99.typ")
    assert exc.value.code == "TEMPLATE_NOT_FOUND"


def test_t802_portfolio_migration_bundle_and_path_safety() -> None:
    """Portfolio migration builds allowlisted JSON/CV files and rejects presentation writes."""
    snap = build_synthetic_cv_snapshot()
    comp = compose_public_portfolio_content(snap, evaluation_date=_T0.date())
    assert comp.status == "composed"
    assert comp.content is not None

    cfg = AdapterConfig(
        repo_owner="example-owner",
        repo_name="synth-portfolio",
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

    for bad_spec in (
        PortfolioMigrationSpec(content_path="src/App.tsx"),
        PortfolioMigrationSpec(cv_pdf_path="../escape.pdf"),
        PortfolioMigrationSpec(cv_manifest_path="package.json"),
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


def test_t802_production_preview_pipeline_and_manual_publish_gate() -> None:
    """Production preview verifies full chain non-destructively and enforces manual approval."""
    cfg = AdapterConfig(repo_owner="example-owner", repo_name="synth-portfolio")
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

    # Seed initialized vault with synthetic public-approved project and claim
    base_bundle = build_synthetic_initial_vault_bundle(now=_T0 - timedelta(days=11))
    cv_snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in cv_snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in cv_snap.claims if c.entity_id == "proj_cvpub01")
    seeded_knowledge = cv_snap.model_copy(
        update={
            "approvals": [
                *cv_snap.approvals,
                ApprovalRecord(
                    id="appr_t802_proj",
                    target_id=pub_proj.id,
                    target_digest=record_content_digest(pub_proj),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=_T0,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=_T0,
                    updated_at=_T0,
                ),
                ApprovalRecord(
                    id="appr_t802_clm",
                    target_id=pub_claim.id,
                    target_digest=record_content_digest(pub_claim),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=_T0,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=_T0,
                    updated_at=_T0,
                ),
            ]
        }
    )
    seeded = base_bundle.model_copy(
        update={
            "knowledge": seeded_knowledge,
            "checkpoint": SynchronisationCheckpoint(
                last_successful_full_reconciliation=_T0 - timedelta(hours=250)
            ),
        }
    )
    storage = InMemoryVaultStorage()
    storage.save_bundle(seeded, commit_message="seed t802")

    preview, migration = run_production_preview_pipeline(
        run_id="run_t802_preview_ok",
        now=_T0,
        vault_storage=storage,
        portfolio_config=cfg,
        pdf_bytes=b"%PDF-1.4\nsynth\n",
    )
    assert isinstance(preview, ProductionPreviewResult)
    assert preview.status == "preview_verified"
    assert preview.live_production_modified is False
    assert preview.production_publishing_enabled is False
    assert preview.production_scheduling_enabled is False
    assert preview.reconciliation_due is True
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
    )
    recent_storage = InMemoryVaultStorage()
    recent_storage.save_bundle(recent, commit_message="seed recent")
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

    # Manual publish gate refuses without explicit activation and approval
    with pytest.raises(ReleaseError) as exc_pub:
        verify_production_publish_authorization(
            policy=ProductionRuntimePolicy(production_publishing_enabled=False),
            preview=preview,
            approval=None,
            qa_passed=True,
        )
    assert exc_pub.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    with pytest.raises(ReleaseError) as exc_appr:
        verify_production_publish_authorization(
            policy=ProductionRuntimePolicy(
                production_publishing_enabled=True,
                preview_only=False,
            ),
            preview=preview,
            approval=None,
            qa_passed=True,
        )
    assert exc_appr.value.code == "MANUAL_APPROVAL_REQUIRED"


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
    assert "contents: read" in tpl
    assert "contents: write" not in tpl
    assert "persist-credentials: false" in tpl
    assert "--require-hashes" in tpl
    heredocs = re.findall(r"python3?\s+-\s+<<\s+'PYEOF'\r?\n(.*?)\r?\n\s*PYEOF", tpl, flags=re.S)
    assert len(heredocs) == 1
    ast.parse(textwrap.dedent(heredocs[0]))
