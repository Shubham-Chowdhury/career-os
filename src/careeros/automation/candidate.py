"""Authoritative candidate preparation & release-intent core QA handoff (`Prompt 016-C`).

Executes one single authoritative chain:
  Persisted vault -> Complete reconciliation -> CV generation -> Genuine PDF/DOCX rendering
  -> Portfolio composition -> Authorized portfolio change planning -> Release-intent core QA
  -> Verified candidate handoff for subsequent browser QA.

Never deploys, never publishes, never issues release receipts, never invokes
`_synthetic_fixture_qa_digest()`, and preserves `release_ready=False` with browser gates `NOT_RUN`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
from collections.abc import Mapping
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from pydantic import StrictBool, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVGenerationRequest,
    CVTemplateConfig,
)
from careeros.cv.render_models import CVRenderResult, RenderFormat
from careeros.cv.render_service import render_cv_documents
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.cv.validation import strip_to_renderer_safe
from careeros.errors import ReleaseError
from careeros.knowledge.entities import ApprovalRecord, Sha256Digest
from careeros.knowledge.enums import ProvenanceSource, PublicationDestination
from careeros.knowledge.privacy import record_content_digest
from careeros.models.common import DEFAULT_RECONCILIATION_INTERVAL_HOURS, StrictBaseModel
from careeros.models.run import TriggerType
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.discovery import discover_portfolio_adapter, extract_portfolio_content
from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    DEFAULT_PUBLIC_CV_PATH,
    AdapterConfig,
    AdapterStatus,
    BaselineSnapshot,
    CandidatePatchPlan,
    ChangePlan,
    PortfolioContent,
    PortfolioPublicCV,
)
from careeros.portfolio.ownership import compute_ownership_policy_digest
from careeros.portfolio.patching import plan_content_patch
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QACandidateIntent,
    QAGateStatus,
    QAReport,
    QAStatus,
)
from careeros.qa.portfolio import (
    AuthoritativeInventoryEvidence,
    InventoryCompletenessProof,
    InventoryFreshnessPolicy,
    PublicCVProvenance,
    TrustedPortfolioContext,
)
from careeros.qa.service import QACandidateInput, run_core_qa
from careeros.vault.models import VaultStateBundle
from careeros.vault.orchestrator import run_vault_collection_cycle
from careeros.vault.store import VaultStorage

_DEFAULT_CV_DOWNLOAD_PATH = DEFAULT_PUBLIC_CV_PATH
_DEFAULT_PORTFOLIO_SOURCE_REV = "rev_port_synth_001"
_SYNTH_PRESENTATION_PATHS: tuple[str, ...] = ("index.html", "src/App.tsx", "src/index.css")


def _sha256_bytes(raw: bytes) -> Sha256Digest:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class VerifiedCandidateHandoff(StrictBaseModel):
    """Strict, independently verified candidate handoff ready for browser QA only."""

    run_id: StrictStr
    status: Literal["ready_for_browser_qa"] = "ready_for_browser_qa"
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    vault_revision: StrictStr
    snapshot_digest: Sha256Digest
    portfolio_source_revision: StrictStr
    portfolio_content_digest: Sha256Digest
    portfolio_content_bytes_digest: Sha256Digest
    cv_pdf_digest: Sha256Digest
    cv_docx_digest: Sha256Digest
    cv_semantic_digest: Sha256Digest
    cv_renderer_safe_digest: Sha256Digest
    cv_projection_digest: Sha256Digest
    template_digest: Sha256Digest
    template_config_digest: Sha256Digest
    patch_plan_digest: Sha256Digest
    change_plan_digest: Sha256Digest
    qa_report_digest: Sha256Digest
    qa_status: QAStatus
    core_qa_passed: StrictBool
    release_ready: StrictBool = False
    browser_qa_status: Literal["not_run"] = "not_run"
    production_publishing_enabled: StrictBool = False
    external_mutation_performed: StrictBool = False
    release_receipts_issued: StrictBool = False


class AuthoritativeCandidatePreparationResult(StrictBaseModel):
    """Outcome of authoritative candidate preparation and release-intent core QA."""

    run_id: StrictStr
    status: Literal["ready_for_browser_qa", "blocked"]
    blockers: tuple[StrictStr, ...] = ()
    handoff: VerifiedCandidateHandoff | None = None
    qa_report: QAReport | None = None
    cv_render_result: CVRenderResult | None = None
    portfolio_content: PortfolioContent | None = None
    patch_plan: CandidatePatchPlan | None = None
    change_plan: ChangePlan | None = None
    pdf_bytes: bytes | None = None
    docx_bytes: bytes | None = None
    production_publishing_enabled: StrictBool = False
    external_mutation_performed: StrictBool = False
    release_receipts_issued: StrictBool = False


def _blocked(
    run_id: str,
    blockers: list[str] | tuple[str, ...],
    *,
    qa_report: QAReport | None = None,
) -> AuthoritativeCandidatePreparationResult:
    return AuthoritativeCandidatePreparationResult(
        run_id=run_id,
        status="blocked",
        blockers=tuple(sorted(set(blockers))),
        qa_report=qa_report,
        production_publishing_enabled=False,
        external_mutation_performed=False,
        release_receipts_issued=False,
    )


class _CandidateGitHubRouter:
    def __init__(self, routes: dict[str, CollectorHttpResponse]) -> None:
        self._routes = routes

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> CollectorHttpResponse:
        del method, headers, timeout_seconds, max_response_bytes
        return self._routes.get(
            url, CollectorHttpResponse(status_code=404, body=b'{"message":"Not Found"}')
        )


def _ok_json(payload: object) -> CollectorHttpResponse:
    return CollectorHttpResponse(status_code=200, body=json.dumps(payload).encode("utf-8"))


def _b64_file(path: str, text: str) -> dict[str, object]:
    raw = text.encode("utf-8")
    return {
        "type": "file",
        "path": path,
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode("ascii"),
    }


def build_synthetic_authoritative_collector(head_sha: str) -> GitHubCollector:
    """Build deterministic collector observing a separate synthetic public repo.

    Leaves existing pre-authorized `ev_cvpub01` current while proving newly collected
    repositories are materialized without fabricating public approvals.
    """
    policy = DiscoveryPolicy(owner="example-synth", include_public=True, collect_releases=True)
    repo_obj = {
        "id": 2001,
        "node_id": "R_cand_obs_01",
        "full_name": "example-synth/telemetry-engine",
        "owner": {"login": "example-synth", "id": 101},
        "description": "Newly collected synthetic repository (no fabricated approval).",
        "topics": ["python", "telemetry"],
        "default_branch": "main",
        "visibility": "public",
        "private": False,
        "fork": False,
        "archived": False,
        "pushed_at": "2026-12-25T12:00:00Z",
    }
    base = "https://api.github.com/repos/example-synth/telemetry-engine"
    routes = {
        "https://api.github.com/users/example-synth/repos?per_page=100&type=owner&sort=updated": (
            _ok_json([repo_obj])
        ),
        f"{base}/commits/main": _ok_json({"sha": head_sha}),
        f"{base}/readme?ref={head_sha}": _ok_json(
            _b64_file("README.md", "# Telemetry Engine\nNewly collected synthetic fixture.\n")
        ),
        f"{base}/contents/pyproject.toml?ref={head_sha}": _ok_json(
            _b64_file("pyproject.toml", "[project]\nname='telemetry-engine'\n")
        ),
        f"{base}/languages": _ok_json({"Python": 2400}),
        f"{base}/commits?sha={head_sha}&per_page=20": _ok_json([]),
        f"{base}/releases/latest": _ok_json({"tag_name": "v1.0.0"}),
    }
    client = RateLimitedGitHubClient.from_policy(
        transport=_CandidateGitHubRouter(routes),
        credential=GitHubTokenCredential(
            "ghp_synthetic_cand_token_canary", scheme=TokenScheme.FINE_GRAINED_PAT
        ),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy)


def build_synthetic_initial_vault_bundle(
    *,
    now: datetime,
    run_id: str,
) -> VaultStateBundle:
    """Seed an authoritative synthetic VaultStateBundle with pre-authorized CV knowledge."""
    snap = build_synthetic_cv_snapshot()
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    approved_snap = snap.model_copy(
        update={
            "approvals": [
                *snap.approvals,
                ApprovalRecord(
                    id="appr_candproj1",
                    target_id=pub_proj.id,
                    target_digest=record_content_digest(pub_proj),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=now,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=now,
                    updated_at=now,
                ),
                ApprovalRecord(
                    id="appr_candclm1",
                    target_id=pub_claim.id,
                    target_digest=record_content_digest(pub_claim),
                    destination=PublicationDestination.PUBLIC_PORTFOLIO,
                    decision="approved",
                    approved_at=now,
                    approver="owner",
                    provenance=ProvenanceSource.OWNER_MANUAL,
                    created_at=now,
                    updated_at=now,
                ),
            ]
        }
    )
    empty = VaultStateBundle.empty(now=now, run_id=run_id)
    return VaultStateBundle.build_validated(
        knowledge=approved_snap,
        sync_state=empty.sync_state,
        continuation=None,
        checkpoint=empty.checkpoint,
        execution_state=empty.execution_state,
        revision=0,
        updated_at=now,
    )


def create_synthetic_portfolio_repo(repo_root: Path, content: PortfolioContent) -> Path:
    """Materialize a minimal synthetic React/Vite portfolio fixture preserving presentation."""
    repo_root.mkdir(parents=True, exist_ok=True)
    (repo_root / "src").mkdir(parents=True, exist_ok=True)
    content_file = repo_root / DEFAULT_CONTENT_PATH
    content_file.parent.mkdir(parents=True, exist_ok=True)
    (repo_root / "package.json").write_text(
        json.dumps({"name": "portfolio-synth", "dependencies": {"react": "^18.0.0"}}),
        encoding="utf-8",
    )
    (repo_root / "index.html").write_text("<html><body>Preserved</body></html>", encoding="utf-8")
    (repo_root / "src" / "App.tsx").write_text(
        "export function App() { return null; }\n", encoding="utf-8"
    )
    (repo_root / "src" / "index.css").write_text("body { margin: 0; }\n", encoding="utf-8")
    content_file.write_text(content.canonical_json(), encoding="utf-8")
    return repo_root


def _render_pdf_and_docx(
    *,
    snapshot: VaultStateBundle,
    cv_req: CVGenerationRequest,
    cv_res_obj: object,
    owner_contact_policy: ContactDisclosurePolicy,
    eval_time: datetime,
    out_dir: Path,
) -> tuple[CVRenderResult, bytes | None, bytes | None]:
    from careeros.cv.models import CVGenerationResult

    assert isinstance(cv_res_obj, CVGenerationResult)
    res = render_cv_documents(
        snapshot.knowledge,
        cv_req,
        cv_res_obj,
        output_dir=out_dir,
        formats=(RenderFormat.PDF, RenderFormat.DOCX),
        owner_contact_policy=owner_contact_policy,
        rendered_at=eval_time,
    )
    pdf_bytes: bytes | None = None
    docx_bytes: bytes | None = None
    if res.status == "rendered":
        pdf_rep = next((a for a in res.artifacts if a.format == RenderFormat.PDF), None)
        docx_rep = next((a for a in res.artifacts if a.format == RenderFormat.DOCX), None)
        if pdf_rep is not None:
            pdf_path = out_dir / pdf_rep.filename
            if pdf_path.is_file():
                pdf_bytes = pdf_path.read_bytes()
        if docx_rep is not None:
            docx_path = out_dir / docx_rep.filename
            if docx_path.is_file():
                docx_bytes = docx_path.read_bytes()
    return res, pdf_bytes, docx_bytes


def prepare_authoritative_candidate(
    *,
    run_id: str,
    vault_storage: VaultStorage,
    collector: GitHubCollector,
    portfolio_repo_root: Path,
    owner_contact_policy: ContactDisclosurePolicy,
    now: datetime | None = None,
    portfolio_source_revision: str = _DEFAULT_PORTFOLIO_SOURCE_REV,
    allowed_cv_download_path: str = _DEFAULT_CV_DOWNLOAD_PATH,
    max_inventory_age_hours: int = DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    render_output_dir: Path | None = None,
    for_production: bool = True,
) -> AuthoritativeCandidatePreparationResult:
    """Reconcile persisted vault, render genuine CV, compose/plan portfolio, run CV_RELEASE QA.

    Blocks on incomplete reconciliation, stale inventory, render failure, missing bytes,
    unauthorized portfolio content, patch conflicts, or any failing core QA gate.
    """
    if for_production:
        raise ReleaseError(
            "Production candidate preparation is disabled until Phase 8.",
            code="PRODUCTION_PUBLISHING_DISABLED",
        )

    eval_time = now if now is not None else datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
    eval_date = date(eval_time.year, eval_time.month, eval_time.day)

    # 1. Reconcile against persisted vault storage & reload exact committed bundle/revision
    summary = run_vault_collection_cycle(
        storage=vault_storage,
        collector=collector,
        now=eval_time,
        run_id=run_id,
        trigger=TriggerType.WORKFLOW_DISPATCH,
        interval_hours=max_inventory_age_hours,
        allow_initialize=False,
    )
    if (
        not summary.complete_inventory
        or not summary.discovery_complete
        or summary.pending_continuation
        or summary.status != "completed"
    ):
        return _blocked(run_id, ["reconciliation_incomplete"])

    bundle, rev_handle = vault_storage.load_bundle()
    auth_snap = bundle.knowledge
    auth_snap_digest = auth_snap.compute_digest()

    # 2. Generate CV candidate from the exact authoritative persisted snapshot
    tmpl = CVTemplateConfig()
    cv_req = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        template=tmpl,
        contact_policy=owner_contact_policy,
        generated_at=eval_time,
    )
    cv_res = generate_cv_candidate(auth_snap, cv_req, owner_contact_policy=owner_contact_policy)
    if cv_res.status != "ready" or cv_res.document is None or cv_res.renderer_safe_document is None:
        return _blocked(run_id, list(cv_res.blockers) or ["cv_generation_failed"])

    # 3. Render genuine PDF & DOCX bytes (zero placeholder fallback)
    if render_output_dir is not None:
        render_output_dir.mkdir(parents=True, exist_ok=True)
        cv_render_res, pdf_bytes, docx_bytes = _render_pdf_and_docx(
            snapshot=bundle,
            cv_req=cv_req,
            cv_res_obj=cv_res,
            owner_contact_policy=owner_contact_policy,
            eval_time=eval_time,
            out_dir=render_output_dir,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="careeros_cand_") as tmp:
            cv_render_res, pdf_bytes, docx_bytes = _render_pdf_and_docx(
                snapshot=bundle,
                cv_req=cv_req,
                cv_res_obj=cv_res,
                owner_contact_policy=owner_contact_policy,
                eval_time=eval_time,
                out_dir=Path(tmp),
            )

    if cv_render_res.status != "rendered" or cv_render_res.final_document is None:
        return _blocked(run_id, list(cv_render_res.blockers) or ["cv_render_failed"])
    if not pdf_bytes or not docx_bytes:
        return _blocked(run_id, ["cv_artifact_bytes_missing"])

    pdf_rep = next((a for a in cv_render_res.artifacts if a.format == RenderFormat.PDF), None)
    docx_rep = next((a for a in cv_render_res.artifacts if a.format == RenderFormat.DOCX), None)
    if pdf_rep is None or docx_rep is None:
        return _blocked(run_id, ["cv_artifact_report_missing"])

    actual_pdf_sha = _sha256_bytes(pdf_bytes)
    actual_docx_sha = _sha256_bytes(docx_bytes)
    if actual_pdf_sha != pdf_rep.sha256 or actual_docx_sha != docx_rep.sha256:
        return _blocked(run_id, ["cv_artifact_digest_mismatch"])
    if len(pdf_bytes) != pdf_rep.byte_size or len(docx_bytes) != docx_rep.byte_size:
        return _blocked(run_id, ["cv_artifact_byte_size_mismatch"])

    # 4. Compose public portfolio using the same authoritative snapshot & real public CV bytes
    public_cv = PortfolioPublicCV(
        artifact_id=f"cvpub_{run_id.removeprefix('run_')[:16]}",
        sha256=actual_pdf_sha,
        download_path=allowed_cv_download_path,
    )
    port_res = compose_public_portfolio_content(
        auth_snap,
        evaluation_date=eval_date,
        public_cv=public_cv,
        cv_render_result=cv_render_res,
        public_cv_bytes=pdf_bytes,
        allowed_download_path=allowed_cv_download_path,
    )
    if port_res.status != "ready" or port_res.content is None:
        return _blocked(run_id, list(port_res.blockers) or ["portfolio_composition_failed"])
    proposal_content = port_res.content

    # 5. Discover authoritative synthetic portfolio repo & compute real 3-way change + patch plans
    adapter_cfg = AdapterConfig(
        content_path=DEFAULT_CONTENT_PATH,
        public_cv_path=allowed_cv_download_path,
        presentation_paths=list(_SYNTH_PRESENTATION_PATHS),
    )
    manifest = discover_portfolio_adapter(portfolio_repo_root, config=adapter_cfg)
    if manifest.status != AdapterStatus.READY:
        return _blocked(run_id, list(manifest.issues) or ["portfolio_adapter_not_ready"])

    current_content, current_file_digest = extract_portfolio_content(
        portfolio_repo_root, config=adapter_cfg
    )
    own_digest = compute_ownership_policy_digest()
    baseline = BaselineSnapshot(
        adapter_id=adapter_cfg.adapter_id,
        source_revision=portfolio_source_revision,
        content=current_content,
        content_digest=current_content.compute_digest(),
        file_digests={adapter_cfg.content_path: current_file_digest},
        presentation_digests=dict(manifest.presentation_digests),
        ownership_policy_digest=own_digest,
        recorded_at=eval_time,
    )
    change_plan = plan_three_way_changes(
        baseline_a=baseline,
        current_b=current_content,
        proposal_c=proposal_content,
        current_presentation_digests=dict(manifest.presentation_digests),
        complete_inventory=summary.complete_inventory,
    )
    if change_plan.status not in {"ready_to_apply", "no_op"}:
        return _blocked(run_id, list(change_plan.blockers) or ["portfolio_change_plan_blocked"])

    patch_plan = plan_content_patch(
        config=adapter_cfg,
        baseline=baseline,
        change_plan=change_plan,
        current_content_digest=current_content.compute_digest(),
        current_source_revision=portfolio_source_revision,
        current_ownership_digest=own_digest,
        current_file_digest=current_file_digest,
    )
    if patch_plan.status not in {"ready", "no_op"}:
        return _blocked(run_id, list(patch_plan.blockers) or ["portfolio_patch_plan_blocked"])

    merged_bytes = change_plan.merged_content.canonical_json().encode("utf-8")
    merged_bytes_sha = _sha256_bytes(merged_bytes)

    # 6. Execute real CV_RELEASE core QA with trusted orchestration contexts
    inv_proof = InventoryCompletenessProof(
        source_revision=portfolio_source_revision,
        complete=summary.complete_inventory,
        status=(
            "complete"
            if summary.complete_inventory and summary.status == "completed"
            else "partial"
        ),
        collection_digest=rev_handle.manifest_digest,
    )
    inv_evidence = AuthoritativeInventoryEvidence(
        bundle=bundle,
        revision_handle=rev_handle,
        summary=summary,
        max_age_hours=max_inventory_age_hours,
        evaluation_time=eval_time,
    )
    final_view = strip_to_renderer_safe(cv_render_res.final_document)
    pub_prov = PublicCVProvenance(
        cv_document=cv_render_res.final_document,
        cv_view=final_view,
        cv_template=tmpl,
        cv_render_result=cv_render_res,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        source_revision=portfolio_source_revision,
    )
    qa_cand = QACandidateInput(
        snapshot=auth_snap,
        evaluation_date=eval_date,
        source_revision=portfolio_source_revision,
        intent=QACandidateIntent.CV_RELEASE,
        evidence_classification="synthetic",
        cv_document=cv_render_res.final_document,
        cv_view=final_view,
        cv_template=tmpl,
        cv_render_result=cv_render_res,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        portfolio_content=change_plan.merged_content,
        portfolio_config=adapter_cfg,
        portfolio_manifest=manifest,
        portfolio_baseline=baseline,
        portfolio_patch_plan=patch_plan,
        portfolio_change_plan=change_plan,
        portfolio_current_content=current_content,
        public_cv_pdf_bytes=pdf_bytes,
        public_cv_provenance=pub_prov,
        inventory_proof=inv_proof,
        inventory_evidence=inv_evidence,
        expected_vault_revision=rev_handle.revision_id,
        allowed_public_emails=set(owner_contact_policy.include_public_emails),
        allowed_public_phones=None,
    )
    trusted_port_ctx = TrustedPortfolioContext(
        current_content=current_content,
        current_file_digest=current_file_digest,
        baseline=baseline,
        source_revision=portfolio_source_revision,
    )
    freshness = InventoryFreshnessPolicy(
        evaluation_time=eval_time,
        max_age_hours=max_inventory_age_hours,
    )
    raw_qa_report = run_core_qa(
        qa_cand,
        owner_contact_policy=owner_contact_policy,
        authoritative_storage=vault_storage,
        freshness_policy=freshness,
        trusted_portfolio_context=trusted_port_ctx,
        evaluated_at=eval_time,
    )
    try:
        qa_report = QAReport.model_validate(
            raw_qa_report.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        return _blocked(run_id, ["core_qa_report_invalid"])

    gate_map = {g.gate_id: g for g in qa_report.gates}
    all_core_pass = all(
        gid in gate_map and gate_map[gid].status == QAGateStatus.PASS
        for gid in REQUIRED_CORE_GATE_IDS
    )
    all_browser_not_run = all(
        gid in gate_map and gate_map[gid].status == QAGateStatus.NOT_RUN
        for gid in REQUIRED_BROWSER_GATE_IDS
    )
    if not all_core_pass or not qa_report.core_qa_passed:
        failed_codes = [
            f"{g.gate_id}:{','.join(g.finding_codes) or g.status.value}"
            for g in qa_report.gates
            if g.gate_id in REQUIRED_CORE_GATE_IDS and g.status != QAGateStatus.PASS
        ]
        return _blocked(run_id, failed_codes or ["core_qa_failed"], qa_report=qa_report)
    if qa_report.release_ready or not all_browser_not_run:
        return _blocked(run_id, ["unexpected_core_qa_release_ready_state"], qa_report=qa_report)

    # 7. Independently verify handoff bindings against actual persisted state & bytes
    b = qa_report.bindings
    if (
        b.snapshot_digest != auth_snap_digest
        or b.cv_semantic_digest is None
        or b.cv_renderer_safe_digest is None
        or b.cv_projection_digest is None
        or b.template_digest is None
        or b.template_config_digest is None
        or b.portfolio_content_digest != change_plan.merged_content.compute_digest()
        or b.source_revision != portfolio_source_revision
        or b.patch_digest != patch_plan.plan_digest
        or b.artifact_digests.get("pdf") != actual_pdf_sha
        or b.artifact_digests.get("docx") != actual_docx_sha
    ):
        return _blocked(run_id, ["handoff_binding_mismatch"], qa_report=qa_report)

    handoff = VerifiedCandidateHandoff(
        run_id=run_id,
        evidence_classification="synthetic",
        vault_revision=rev_handle.revision_id,
        snapshot_digest=auth_snap_digest,
        portfolio_source_revision=portfolio_source_revision,
        portfolio_content_digest=change_plan.merged_content.compute_digest(),
        portfolio_content_bytes_digest=merged_bytes_sha,
        cv_pdf_digest=actual_pdf_sha,
        cv_docx_digest=actual_docx_sha,
        cv_semantic_digest=b.cv_semantic_digest,
        cv_renderer_safe_digest=b.cv_renderer_safe_digest,
        cv_projection_digest=b.cv_projection_digest,
        template_digest=b.template_digest,
        template_config_digest=b.template_config_digest,
        patch_plan_digest=patch_plan.plan_digest,
        change_plan_digest=change_plan.plan_digest,
        qa_report_digest=qa_report.report_digest,
        qa_status=qa_report.status,
        core_qa_passed=qa_report.core_qa_passed,
        release_ready=False,
        browser_qa_status="not_run",
        production_publishing_enabled=False,
        external_mutation_performed=False,
        release_receipts_issued=False,
    )
    return AuthoritativeCandidatePreparationResult(
        run_id=run_id,
        status="ready_for_browser_qa",
        handoff=handoff,
        qa_report=qa_report,
        cv_render_result=cv_render_res,
        portfolio_content=change_plan.merged_content,
        patch_plan=patch_plan,
        change_plan=change_plan,
        pdf_bytes=pdf_bytes,
        docx_bytes=docx_bytes,
        production_publishing_enabled=False,
        external_mutation_performed=False,
        release_receipts_issued=False,
    )
