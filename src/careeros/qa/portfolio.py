"""Final portfolio authorization, presentation scope, & inventory QA (`QA-005`–`QA-007`)."""

from __future__ import annotations

import hashlib
import json
from datetime import date
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError
from pydantic_core import PydanticSerializationError

from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
)
from careeros.cv.eligibility import (
    index_approvals_by_target,
    is_evidence_eligible_for_audience,
    verify_destination_approval,
)
from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVContentDocument,
    CVTemplateConfig,
    RendererSafeCVDocument,
)
from careeros.cv.render_models import CVRenderResult, RenderLimits
from careeros.cv.validation import strip_to_renderer_safe
from careeros.knowledge.entities import Sha256Digest
from careeros.knowledge.enums import (
    PrivacyClassification,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import (
    DEFAULT_RECONCILIATION_INTERVAL_HOURS,
    StrictBaseModel,
    UtcDatetime,
)
from careeros.models.run import TriggerType
from careeros.portfolio.models import (
    AdapterConfig,
    AdapterManifest,
    AdapterStatus,
    BaselineSnapshot,
    CandidatePatchPlan,
    ChangePlan,
    PortfolioContent,
)
from careeros.portfolio.patching import validate_safe_relative_content_path
from careeros.portfolio.service import validate_portfolio_content
from careeros.qa.artifacts import run_artifact_integrity_gate
from careeros.qa.grounding import run_claim_grounding_gate, run_final_cv_gate
from careeros.qa.models import (
    QACandidateIntent,
    QAFinding,
    QAGateResult,
    QAGateStatus,
    QASeverity,
)
from careeros.qa.privacy import derive_authorized_contacts, run_privacy_secret_gate
from careeros.vault.models import VaultRevisionHandle, VaultStateBundle
from careeros.vault.orchestrator import CollectionCycleSummary

_CERT_POLICY = CertificateProcessingPolicy()
_DISALLOWED_STATES = frozenset(
    {VerificationState.DISPUTED, VerificationState.REVOKED, VerificationState.UNKNOWN}
)


class InventoryCompletenessProof(StrictBaseModel):
    """Structured proof of collection completeness (bare bool is insufficient)."""

    source_revision: StrictStr = Field(min_length=1, max_length=128)
    complete: StrictBool
    status: Literal["complete", "partial", "interrupted", "unverified"]
    collection_digest: Sha256Digest | None = None


class InventoryFreshnessPolicy(StrictBaseModel):
    """Trusted orchestration freshness policy for inventory verification (`FIX-003`)."""

    evaluation_time: UtcDatetime
    max_age_hours: StrictInt = Field(default=DEFAULT_RECONCILIATION_INTERVAL_HOURS, ge=1, le=720)


class TrustedPortfolioContext(StrictBaseModel):
    """Orchestration-supplied authoritative portfolio state (`FIX-006`).

    Distinct from candidate-owned proposal fields; `current_file_digest` is the actual
    managed-file byte digest, separate from canonical JSON content digests.
    """

    current_content: PortfolioContent
    current_file_digest: Sha256Digest
    baseline: BaselineSnapshot
    source_revision: StrictStr = Field(min_length=1, max_length=128)


class AuthoritativeInventoryEvidence(StrictBaseModel):
    """Persisted vault-backed collection evidence verifying inventory completeness (`QA-F05`)."""

    bundle: VaultStateBundle
    revision_handle: VaultRevisionHandle
    summary: CollectionCycleSummary | None = None
    max_age_hours: StrictInt | None = Field(default=None, ge=1)
    evaluation_time: UtcDatetime | None = None


def verify_authoritative_inventory_evidence(
    evidence: AuthoritativeInventoryEvidence,
    *,
    expected_snapshot_digest: str | None = None,
    expected_vault_revision: str | None = None,
    freshness_policy: InventoryFreshnessPolicy | None = None,
    require_freshness_policy: bool = False,
) -> list[QAFinding]:
    """Verify persisted vault evidence directly rather than trusting self-asserted flags."""
    findings: list[QAFinding] = []

    def _add(code: str, location: str, detail: str) -> None:
        findings.append(
            QAFinding(
                code=code,
                severity=QASeverity.CRITICAL,
                location=location,
                requirement_id="REQ-NFR-001",
                detail=detail,
            )
        )

    try:
        bundle = VaultStateBundle.model_validate(
            evidence.bundle.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        _add(
            "inventory_vault_bundle_invalid",
            "inventory.vault",
            "Persisted vault state bundle failed strict integrity validation.",
        )
        return findings

    if bundle.compute_file_digests() != bundle.manifest.file_digests:
        _add(
            "inventory_vault_manifest_tampered",
            "inventory.vault.manifest",
            "Vault manifest file_digests do not match canonical state payloads.",
        )
    manifest_json = json.dumps(
        bundle.manifest.model_dump(mode="json", warnings="error"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    computed_manifest_sha = f"sha256:{hashlib.sha256(manifest_json.encode('utf-8')).hexdigest()}"
    if computed_manifest_sha != evidence.revision_handle.manifest_digest:
        _add(
            "inventory_vault_manifest_digest_mismatch",
            "inventory.vault.revision_handle",
            "Revision handle manifest_digest does not match persisted vault manifest.",
        )
    if (
        expected_vault_revision is not None
        and evidence.revision_handle.revision_id != expected_vault_revision
    ):
        _add(
            "inventory_vault_revision_mismatch",
            "inventory.vault.revision_handle",
            "Vault revision_id does not match expected authoritative vault revision.",
        )
    if (
        expected_snapshot_digest is not None
        and bundle.knowledge.compute_digest() != expected_snapshot_digest
    ):
        _add(
            "inventory_snapshot_digest_mismatch",
            "inventory.vault.knowledge",
            "Vault knowledge snapshot digest does not match candidate snapshot.",
        )

    exec_st = bundle.execution_state
    last_full = bundle.checkpoint.last_successful_full_reconciliation
    if exec_st.status == "initialized" or last_full is None:
        _add(
            "inventory_vault_uninitialized_or_no_full_sync",
            "inventory.vault.execution_state",
            "Vault lacks a verified completed full reconciliation checkpoint.",
        )
    elif exec_st.status not in ("completed", "idle"):
        _add(
            f"inventory_execution_{exec_st.status}",
            "inventory.vault.execution_state",
            "Last persisted vault collection execution did not complete cleanly.",
        )
    if exec_st.last_trigger == TriggerType.MANUAL_PREVIEW:
        _add(
            "inventory_manual_preview_not_authoritative",
            "inventory.vault.execution_state",
            "Manual preview execution cannot establish authoritative inventory completeness.",
        )
    if bundle.continuation is not None or exec_st.pending_continuation:
        _add(
            "inventory_continuation_pending",
            "inventory.vault.continuation",
            "Repository collection has an unresolved continuation state.",
        )
    if exec_st.inaccessible_node_ids:
        _add(
            "inventory_inaccessible_repositories",
            "inventory.vault.execution_state",
            "One or more authorized repositories were inaccessible during collection.",
        )
    if exec_st.last_error_code is not None:
        _add(
            "inventory_collection_error_recorded",
            "inventory.vault.execution_state",
            "Vault execution state records an unresolved collection error.",
        )
    if require_freshness_policy and freshness_policy is None:
        _add(
            "inventory_freshness_policy_missing",
            "inventory.freshness",
            "Trusted orchestration inventory freshness policy is required.",
        )
    # Trusted freshness_policy always overrides optional candidate-supplied time/age values
    eff_eval_time = (
        freshness_policy.evaluation_time
        if freshness_policy is not None
        else evidence.evaluation_time
    )
    eff_max_age = (
        freshness_policy.max_age_hours if freshness_policy is not None else evidence.max_age_hours
    )
    if last_full is not None and eff_eval_time is not None:
        elapsed_seconds = (eff_eval_time - last_full).total_seconds()
        if elapsed_seconds < 0:
            _add(
                "inventory_checkpoint_in_future",
                "inventory.vault.checkpoint",
                "Last verified full reconciliation timestamp is in the future.",
            )
        elif eff_max_age is not None and elapsed_seconds > eff_max_age * 3600:
            _add(
                "inventory_evidence_stale",
                "inventory.vault.checkpoint",
                "Last verified full reconciliation exceeds maximum allowed inventory age.",
            )

    summary = evidence.summary
    if summary is not None:
        if summary.status not in ("completed", "idle") or not summary.complete_inventory:
            _add(
                "inventory_summary_incomplete",
                "inventory.summary",
                "Collection cycle summary reports incomplete inventory.",
            )
        if not summary.discovery_complete or summary.pending_continuation:
            _add(
                "inventory_summary_discovery_incomplete",
                "inventory.summary",
                "Collection cycle summary indicates incomplete discovery or pending continuation.",
            )
        if summary.inaccessible_node_ids or summary.partial_failures:
            _add(
                "inventory_summary_failures_present",
                "inventory.summary",
                "Collection cycle summary contains inaccessible nodes or partial failures.",
            )
        if summary.revision_id != evidence.revision_handle.revision_id:
            _add(
                "inventory_summary_revision_mismatch",
                "inventory.summary",
                "Collection cycle summary revision_id does not match vault revision handle.",
            )
    return findings


class PublicCVProvenance(StrictBaseModel):
    """Independently revalidated provenance bundle for a portfolio-linked public CV PDF."""

    cv_document: CVContentDocument
    cv_view: RendererSafeCVDocument | None = None
    cv_template: CVTemplateConfig
    cv_render_result: CVRenderResult
    pdf_bytes: bytes
    docx_bytes: bytes
    render_limits: RenderLimits | None = None
    expected_template_resource_digest: StrictStr | None = None
    require_verified_docx_page_count: bool = True
    source_revision: StrictStr = Field(min_length=1, max_length=128)


def _validate_public_cv_provenance(
    snapshot: KnowledgeSnapshot,
    *,
    portfolio_content: PortfolioContent,
    public_cv_pdf_bytes: bytes | None,
    public_cv_provenance: PublicCVProvenance | None,
    expected_source_revision: str | None,
    owner_contact_policy: ContactDisclosurePolicy | None,
    caller_emails: set[str] | None,
    caller_phones: set[str] | None,
    restricted_canaries: set[str] | None = None,
    require_release_context: bool = False,
) -> list[QAFinding]:
    """Independently revalidate a portfolio-linked public CV PDF against authoritative inputs."""
    findings: list[QAFinding] = []
    pub_cv = portfolio_content.public_cv
    if pub_cv is None:
        return findings

    def _add(code: str, detail: str) -> None:
        findings.append(
            QAFinding(
                code=code,
                severity=QASeverity.CRITICAL,
                location="portfolio.public_cv",
                requirement_id="REQ-CON-010",
                detail=detail,
            )
        )

    if public_cv_provenance is None:
        if public_cv_pdf_bytes is None or not public_cv_pdf_bytes:
            _add(
                "portfolio_public_cv_bytes_missing",
                "Actual public CV PDF bytes are required to verify portfolio link.",
            )
        else:
            actual_sha = f"sha256:{hashlib.sha256(public_cv_pdf_bytes).hexdigest()}"
            if actual_sha != pub_cv.sha256:
                _add(
                    "portfolio_public_cv_sha256_mismatch",
                    "Public CV metadata SHA-256 does not match actual PDF bytes.",
                )
        _add(
            "portfolio_public_cv_provenance_missing",
            "Authoritative public CV provenance bundle is required for download verification.",
        )
        return findings

    prov = public_cv_provenance
    if not prov.pdf_bytes:
        _add(
            "portfolio_public_cv_bytes_missing",
            "Actual public CV PDF bytes are required to verify portfolio link.",
        )
        return findings

    actual_sha = f"sha256:{hashlib.sha256(prov.pdf_bytes).hexdigest()}"
    if actual_sha != pub_cv.sha256:
        _add(
            "portfolio_public_cv_sha256_mismatch",
            "Public CV metadata SHA-256 does not match actual PDF bytes.",
        )
    if public_cv_pdf_bytes is not None and public_cv_pdf_bytes != prov.pdf_bytes:
        _add(
            "portfolio_public_cv_bytes_conflict",
            "Supplied public_cv_pdf_bytes conflicts with provenance PDF bytes.",
        )
    if expected_source_revision is not None and prov.source_revision != expected_source_revision:
        _add(
            "portfolio_public_cv_source_revision_mismatch",
            "Public CV provenance source_revision does not match candidate revision.",
        )
    if (
        prov.cv_document.audience != CVAudience.PUBLIC
        or prov.cv_document.destination != PublicationDestination.PUBLIC_CV
        or prov.cv_render_result.audience != CVAudience.PUBLIC
        or prov.cv_render_result.destination != PublicationDestination.PUBLIC_CV
    ):
        _add(
            "portfolio_public_cv_not_public",
            "Portfolio-linked CV download must be strictly PUBLIC_CV audience and destination.",
        )
        return findings

    g_ground = run_claim_grounding_gate(snapshot, cv_document=prov.cv_document)
    if g_ground.status == QAGateStatus.FAIL:
        _add(
            "portfolio_public_cv_grounding_failed",
            "Portfolio-linked public CV failed authoritative claim grounding.",
        )

    g_cv = run_final_cv_gate(
        snapshot,
        cv_document=prov.cv_document,
        cv_view=prov.cv_view,
        template=prov.cv_template,
        render_result=prov.cv_render_result,
        intent=QACandidateIntent.CV_RELEASE,
        expected_template_resource_digest=prov.expected_template_resource_digest,
    )
    if g_cv.status == QAGateStatus.FAIL:
        _add(
            "portfolio_public_cv_final_cv_failed",
            "Portfolio-linked public CV failed final semantic or template verification.",
        )

    reconstructed_view = strip_to_renderer_safe(prov.cv_document)
    g_art, art_surfs, _ = run_artifact_integrity_gate(
        view=reconstructed_view,
        template=prov.cv_template,
        render_result=prov.cv_render_result,
        pdf_bytes=prov.pdf_bytes,
        docx_bytes=prov.docx_bytes,
        limits=prov.render_limits,
        intent=QACandidateIntent.CV_RELEASE,
        require_verified_docx_page_count=(
            True if require_release_context else prov.require_verified_docx_page_count
        ),
    )
    if g_art.status != QAGateStatus.PASS:
        _add(
            "portfolio_public_cv_artifact_failed",
            "Portfolio-linked public CV failed independent artifact or parity verification.",
        )

    pub_surfaces = dict(art_surfs)
    pub_surfaces["cv.renderer_safe"] = reconstructed_view.model_dump_json()
    pub_emails, pub_phones = derive_authorized_contacts(
        snapshot,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=owner_contact_policy,
        caller_emails=caller_emails,
        caller_phones=caller_phones,
    )
    g_priv = run_privacy_secret_gate(
        surfaces=pub_surfaces,
        allowed_emails=pub_emails,
        allowed_phones=pub_phones,
        restricted_canaries=restricted_canaries,
    )
    if g_priv.status == QAGateStatus.FAIL:
        _add(
            "portfolio_public_cv_privacy_failed",
            "Portfolio-linked public CV failed public privacy or contact disclosure check.",
        )
    return findings


def _validate_presentation_and_patch_context(
    *,
    portfolio_content: PortfolioContent,
    cfg: AdapterConfig,
    config: AdapterConfig | None,
    manifest: AdapterManifest | None,
    baseline: BaselineSnapshot | None,
    patch_plan: CandidatePatchPlan | None,
    change_plan: ChangePlan | None = None,
    current_portfolio_content: PortfolioContent | None = None,
    trusted_current_file_digest: str | None = None,
    expected_source_revision: str | None,
    require_release_context: bool,
) -> list[QAFinding]:
    """Validate mandatory release context, presentation integrity, and patch bindings."""
    findings: list[QAFinding] = []

    def _add(code: str, location: str, detail: str, req: str = "REQ-CON-006") -> None:
        findings.append(
            QAFinding(
                code=code,
                severity=QASeverity.CRITICAL,
                location=location,
                requirement_id=req,
                detail=detail,
            )
        )

    if require_release_context:
        if config is None:
            _add("portfolio_config_missing", "portfolio.config", "AdapterConfig is required.")
        if manifest is None:
            _add("portfolio_manifest_missing", "portfolio.manifest", "AdapterManifest is required.")
        if baseline is None:
            _add(
                "portfolio_baseline_missing",
                "portfolio.baseline",
                "BaselineSnapshot is required.",
            )
        if patch_plan is None:
            _add(
                "portfolio_patch_plan_missing",
                "portfolio.patch_plan",
                "CandidatePatchPlan is required.",
                "REQ-CON-010",
            )
        if change_plan is None:
            _add(
                "portfolio_change_plan_missing",
                "portfolio.change_plan",
                "ChangePlan is required for portfolio release verification.",
                "REQ-CON-010",
            )
        if current_portfolio_content is None:
            _add(
                "portfolio_current_content_missing",
                "portfolio.current_content",
                "Authoritative current portfolio content is required for release verification.",
                "REQ-CON-010",
            )
        if not expected_source_revision or not expected_source_revision.strip():
            _add(
                "portfolio_source_revision_missing",
                "portfolio.source_revision",
                "Authoritative source_revision is required.",
                "REQ-CON-010",
            )

    if baseline is not None:
        if baseline.adapter_id != cfg.adapter_id:
            _add(
                "portfolio_baseline_adapter_mismatch",
                "portfolio.baseline",
                "Baseline adapter_id does not match AdapterConfig.",
            )
        if baseline.content.compute_digest() != baseline.content_digest:
            _add(
                "portfolio_baseline_digest_tampered",
                "portfolio.baseline",
                "Baseline content_digest does not match canonical baseline content.",
                "REQ-CON-010",
            )
        if require_release_context and not baseline.presentation_digests:
            _add(
                "portfolio_presentation_context_empty",
                "portfolio.presentation",
                "Baseline presentation_digests cannot be empty for release verification.",
            )

    if manifest is not None:
        if manifest.adapter_id != cfg.adapter_id:
            _add(
                "portfolio_adapter_identity_mismatch",
                "portfolio.manifest",
                "AdapterManifest adapter_id does not match AdapterConfig.",
            )
        if manifest.status != AdapterStatus.READY:
            _add(
                "portfolio_adapter_not_ready",
                "portfolio.manifest",
                "Portfolio adapter manifest status is not READY.",
            )
        if "presentation_file_unreadable_or_oversized" in manifest.issues:
            _add(
                "portfolio_presentation_unverified",
                "portfolio.presentation",
                "Presentation file could not be read or verified within byte limits.",
            )
        for p_rel in sorted(cfg.presentation_paths):
            if p_rel not in manifest.presentation_digests or (
                baseline is not None and p_rel not in baseline.presentation_digests
            ):
                _add(
                    "portfolio_presentation_digest_missing",
                    f"portfolio.presentation.{p_rel}",
                    "Configured presentation file digest is missing.",
                )
        if baseline is not None and baseline.presentation_digests:
            for p_rel, old_dig in sorted(baseline.presentation_digests.items()):
                cur_dig = manifest.presentation_digests.get(p_rel)
                if cur_dig is None:
                    _add(
                        "portfolio_presentation_digest_missing",
                        f"portfolio.presentation.{p_rel}",
                        "Required presentation file digest is missing from manifest.",
                    )
                elif cur_dig != old_dig:
                    _add(
                        "portfolio_presentation_changed",
                        f"portfolio.presentation.{p_rel}",
                        "Protected presentation file digest differs from baseline.",
                    )
            for p_rel in sorted(manifest.presentation_digests):
                if p_rel not in baseline.presentation_digests:
                    _add(
                        "portfolio_presentation_unexpected_path",
                        f"portfolio.presentation.{p_rel}",
                        "Manifest contains unexpected presentation path absent from baseline.",
                    )

    if patch_plan is not None:
        if patch_plan.adapter_id != cfg.adapter_id:
            _add(
                "portfolio_patch_adapter_mismatch",
                "portfolio.patch_plan",
                "Patch plan adapter_id does not match AdapterConfig.",
                "REQ-CON-010",
            )
        if (
            expected_source_revision is not None
            and expected_source_revision.strip()
            and patch_plan.source_revision != expected_source_revision
        ):
            _add(
                "portfolio_patch_revision_mismatch",
                "portfolio.patch_plan",
                "Patch plan source_revision does not match candidate revision.",
                "REQ-CON-010",
            )
        if baseline is not None:
            if patch_plan.baseline_digest != baseline.content_digest:
                _add(
                    "portfolio_patch_stale_baseline",
                    "portfolio.patch_plan",
                    "Patch plan baseline_digest does not match provided baseline.",
                    "REQ-CON-010",
                )
            if patch_plan.ownership_policy_digest != baseline.ownership_policy_digest:
                _add(
                    "portfolio_patch_ownership_digest_mismatch",
                    "portfolio.patch_plan",
                    "Patch plan ownership_policy_digest differs from baseline.",
                    "REQ-CON-010",
                )
        if patch_plan.status not in ("ready", "no_op"):
            _add(
                "portfolio_patch_not_ready",
                "portfolio.patch_plan",
                "CandidatePatchPlan status is not ready or no_op.",
                "REQ-CON-010",
            )
        elif patch_plan.status == "no_op" and patch_plan.operations:
            _add(
                "portfolio_patch_contradictory_noop",
                "portfolio.patch_plan",
                "no_op patch plan must not contain write operations.",
                "REQ-CON-010",
            )
        elif patch_plan.status == "ready" and not patch_plan.operations:
            _add(
                "portfolio_patch_contradictory_ready",
                "portfolio.patch_plan",
                "ready patch plan must contain at least one write operation.",
                "REQ-CON-010",
            )

        allowlist = {cfg.content_path}
        content_bytes = portfolio_content.canonical_json().encode("utf-8")
        expected_content_sha = f"sha256:{hashlib.sha256(content_bytes).hexdigest()}"
        cur_sha = (
            current_portfolio_content.compute_digest()
            if current_portfolio_content is not None
            else None
        )
        if patch_plan.status == "no_op" and cur_sha is not None and cur_sha != expected_content_sha:
            _add(
                "portfolio_patch_noop_content_changed",
                "portfolio.patch_plan",
                "no_op patch plan contradicts changed current vs candidate portfolio content.",
                "REQ-CON-010",
            )
        if change_plan is not None:
            recomputed_cp = ChangePlan.compute_plan_digest(
                baseline_digest=change_plan.baseline_digest,
                current_digest=change_plan.current_digest,
                proposal_digest=change_plan.proposal_digest,
                merged_digest=change_plan.merged_digest,
                status=change_plan.status,
            )
            if recomputed_cp != change_plan.plan_digest:
                _add(
                    "portfolio_change_plan_digest_tampered",
                    "portfolio.change_plan",
                    "ChangePlan digest does not match canonical payload.",
                    "REQ-CON-010",
                )
            if change_plan.merged_content.compute_digest() != change_plan.merged_digest:
                _add(
                    "portfolio_change_plan_merged_digest_tampered",
                    "portfolio.change_plan",
                    "ChangePlan merged_digest does not match merged content.",
                    "REQ-CON-010",
                )
            if cur_sha is not None and change_plan.current_digest != cur_sha:
                _add(
                    "portfolio_change_plan_current_digest_mismatch",
                    "portfolio.change_plan",
                    "ChangePlan current_digest does not match authoritative current content.",
                    "REQ-CON-010",
                )
            if change_plan.merged_digest != expected_content_sha:
                _add(
                    "portfolio_change_plan_merged_candidate_mismatch",
                    "portfolio.change_plan",
                    "ChangePlan merged_digest does not match candidate portfolio content.",
                    "REQ-CON-010",
                )
            if baseline is not None and change_plan.baseline_digest != baseline.content_digest:
                _add(
                    "portfolio_change_plan_baseline_mismatch",
                    "portfolio.change_plan",
                    "ChangePlan baseline_digest does not match baseline.",
                    "REQ-CON-010",
                )
            if patch_plan.status == "ready" and change_plan.status in (
                "blocked",
                "awaiting_approval",
            ):
                _add(
                    "portfolio_change_plan_not_ready",
                    "portfolio.change_plan",
                    "Blocked or unapproved ChangePlan cannot back a ready patch plan.",
                    "REQ-CON-010",
                )
            if patch_plan.plan_digest != change_plan.plan_digest:
                _add(
                    "portfolio_patch_plan_digest_mismatch",
                    "portfolio.patch_plan",
                    "Patch plan digest does not match originating ChangePlan.",
                    "REQ-CON-010",
                )
            expected_cid = f"cand_{change_plan.plan_digest.removeprefix('sha256:')[:16]}"
            if patch_plan.candidate_id != expected_cid:
                _add(
                    "portfolio_patch_candidate_id_mismatch",
                    "portfolio.patch_plan",
                    "Patch candidate_id does not match canonical ChangePlan derivation.",
                    "REQ-CON-010",
                )

        seen_paths: set[str] = set()
        for op in patch_plan.operations:
            if op.relative_path in seen_paths:
                _add(
                    "portfolio_patch_duplicate_operation",
                    "portfolio.patch_plan.operations",
                    "Patch plan contains duplicate operations for the same path.",
                    "REQ-CON-010",
                )
                continue
            seen_paths.add(op.relative_path)
            path_ok, _ = validate_safe_relative_content_path(
                op.relative_path, allowlisted_paths=allowlist
            )
            if not path_ok:
                _add(
                    "portfolio_patch_path_forbidden",
                    "portfolio.patch_plan.operations",
                    "Patch targets an unauthorized or presentation path.",
                )
            elif op.relative_path == cfg.content_path:
                if op.new_sha256 != expected_content_sha:
                    _add(
                        "portfolio_patch_content_digest_mismatch",
                        "portfolio.patch_plan.operations",
                        "Patch operation digest does not match candidate portfolio content.",
                        "REQ-CON-010",
                    )
                if op.content_bytes_len != len(content_bytes):
                    _add(
                        "portfolio_patch_content_length_mismatch",
                        "portfolio.patch_plan.operations",
                        "Patch operation byte length does not match canonical content bytes.",
                        "REQ-CON-010",
                    )
                if cur_sha is not None and op.expected_current_digest is None:
                    _add(
                        "portfolio_patch_missing_current_digest",
                        "portfolio.patch_plan.operations",
                        "Patch operation omits expected_current_digest for existing content.",
                        "REQ-CON-010",
                    )
                elif (
                    trusted_current_file_digest is not None
                    and op.expected_current_digest != trusted_current_file_digest
                ):
                    _add(
                        "portfolio_patch_current_file_digest_mismatch",
                        "portfolio.patch_plan.operations",
                        "Patch expected_current_digest differs from actual managed-file digest.",
                        "REQ-CON-010",
                    )
                elif (
                    trusted_current_file_digest is None
                    and cur_sha is not None
                    and op.expected_current_digest != cur_sha
                ):
                    _add(
                        "portfolio_patch_current_digest_mismatch",
                        "portfolio.patch_plan.operations",
                        "Patch expected_current_digest differs from current content digest.",
                        "REQ-CON-010",
                    )
    return findings


def run_portfolio_qa_gate(
    snapshot: KnowledgeSnapshot,
    *,
    portfolio_content: PortfolioContent | None,
    evaluation_date: date,
    config: AdapterConfig | None = None,
    manifest: AdapterManifest | None = None,
    baseline: BaselineSnapshot | None = None,
    patch_plan: CandidatePatchPlan | None = None,
    change_plan: ChangePlan | None = None,
    current_portfolio_content: PortfolioContent | None = None,
    trusted_current_file_digest: str | None = None,
    public_cv_pdf_bytes: bytes | None = None,
    public_cv_provenance: PublicCVProvenance | None = None,
    expected_source_revision: str | None = None,
    owner_contact_policy: ContactDisclosurePolicy | None = None,
    caller_emails: set[str] | None = None,
    caller_phones: set[str] | None = None,
    restricted_canaries: set[str] | None = None,
    require_release_context: bool = False,
) -> QAGateResult:
    """Validate final retained + proposed portfolio content, CV link, and presentation scope."""
    if portfolio_content is None:
        return QAGateResult(
            gate_id="qa_portfolio_authorization",
            status=QAGateStatus.PASS,
            severity=QASeverity.INFO,
            requirement_ids=["REQ-CON-006", "REQ-PRT-001"],
            details={"portfolio_present": "false"},
        )

    cfg = config or AdapterConfig()
    findings: list[QAFinding] = []
    approvals = index_approvals_by_target(snapshot.approvals)
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    repos_by_id = {r.id: r for r in snapshot.repositories}
    proj_by_id = {p.id: p for p in snapshot.projects}
    cert_by_id = {c.id: c for c in snapshot.certifications}
    sk_by_id = {s.id: s for s in snapshot.skills}
    ach_by_id = {a.id: a for a in snapshot.achievements}
    edu_by_id = {e.id: e for e in snapshot.educations}

    ok_val, val_errs = validate_portfolio_content(
        portfolio_content, allowed_cv_download_path=cfg.public_cv_path
    )
    if not ok_val:
        for err in sorted(set(val_errs)):
            findings.append(
                QAFinding(
                    code=f"portfolio_{err.split(':', 1)[0]}",
                    severity=QASeverity.CRITICAL,
                    location="portfolio.content",
                    requirement_id="REQ-PRT-001",
                    detail="Portfolio content failed structural or safety validation.",
                )
            )

    # Retained + new entity fresh authorization
    for proj in portfolio_content.projects:
        sp = proj_by_id.get(proj.id)
        if sp is None or sp.archived or sp.privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
            findings.append(
                QAFinding(
                    code="portfolio_project_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.projects.{proj.id}",
                    requirement_id="REQ-PRT-001",
                    detail="Project is missing, archived, or non-public in current snapshot.",
                )
            )
            continue
        if (
            verify_destination_approval(
                sp, sp.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_project_approval_missing",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.projects.{proj.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Project lacks current PUBLIC_PORTFOLIO approval.",
                )
            )
        for rid in sp.repo_ids:
            repo = repos_by_id.get(rid)
            if (
                repo is None
                or repo.archived
                or repo.visibility != "public"
                or repo.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
                or repo.availability_status != "observed"
            ):
                findings.append(
                    QAFinding(
                        code="portfolio_project_repo_ineligible",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.projects.{proj.id}",
                        requirement_id="REQ-SEC-001",
                        detail="Linked repository is unavailable, archived, or non-public.",
                    )
                )
                break

    for cert in portfolio_content.certifications:
        sc = cert_by_id.get(cert.id)
        if sc is None or sc.archived or sc.superseded_by is not None:
            findings.append(
                QAFinding(
                    code="portfolio_cert_missing_or_superseded",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.certifications.{cert.id}",
                    requirement_id="REQ-PRT-001",
                    detail="Certification is missing, archived, or superseded.",
                )
            )
            continue
        lc = assess_certificate_lifecycle(
            sc.expiry_date,
            evaluation_date=evaluation_date,
            expiring_soon_days=_CERT_POLICY.expiring_soon_days,
        )
        appr = verify_destination_approval(
            sc, sc.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
        )
        if (
            sc.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or sc.verification_state in _DISALLOWED_STATES
            or lc.status == CertificateLifecycleStatus.EXPIRED
            or appr is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_cert_unauthorized_or_expired",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.certifications.{cert.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Certification is expired, disputed, revoked, or unapproved.",
                )
            )
        if sc.evidence_ids:
            ev_ok = all(
                (ev := evidence_by_id.get(eid)) is not None
                and is_evidence_eligible_for_audience(ev, audience=CVAudience.PUBLIC)
                for eid in sc.evidence_ids
            )
            if not ev_ok:
                findings.append(
                    QAFinding(
                        code="portfolio_cert_evidence_invalid",
                        severity=QASeverity.CRITICAL,
                        location=f"portfolio.certifications.{cert.id}",
                        requirement_id="REQ-SEC-001",
                        detail="Certification evidence is missing, stale, or ineligible.",
                    )
                )
        elif sc.verification_state != VerificationState.OWNER_CONFIRMED:
            findings.append(
                QAFinding(
                    code="portfolio_cert_evidence_missing",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.certifications.{cert.id}",
                    requirement_id="REQ-PRT-001",
                    detail="Unconfirmed certification lacks backing evidence.",
                )
            )

    for sk in portfolio_content.skills:
        ss = sk_by_id.get(sk.id)
        if (
            ss is None
            or ss.archived
            or ss.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or verify_destination_approval(
                ss, ss.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_skill_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.skills.{sk.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Skill lacks current PUBLIC_PORTFOLIO approval or is non-public.",
                )
            )

    for ach in portfolio_content.achievements:
        sa = ach_by_id.get(ach.id)
        if (
            sa is None
            or sa.archived
            or sa.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or verify_destination_approval(
                sa, sa.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_achievement_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.achievements.{ach.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Achievement lacks current PUBLIC_PORTFOLIO approval.",
                )
            )

    for edu in portfolio_content.educations:
        se = edu_by_id.get(edu.id)
        if (
            se is None
            or se.archived
            or se.privacy_tier != PrivacyClassification.PUBLIC_APPROVED
            or verify_destination_approval(
                se, se.id, PublicationDestination.PUBLIC_PORTFOLIO, approvals
            )
            is None
        ):
            findings.append(
                QAFinding(
                    code="portfolio_education_unauthorized",
                    severity=QASeverity.CRITICAL,
                    location=f"portfolio.educations.{edu.id}",
                    requirement_id="REQ-SEC-001",
                    detail="Education record lacks current PUBLIC_PORTFOLIO approval.",
                )
            )

    # Public CV actual-bytes & authoritative provenance binding (QA-F04)
    findings.extend(
        _validate_public_cv_provenance(
            snapshot,
            portfolio_content=portfolio_content,
            public_cv_pdf_bytes=public_cv_pdf_bytes,
            public_cv_provenance=public_cv_provenance,
            expected_source_revision=expected_source_revision,
            owner_contact_policy=owner_contact_policy,
            caller_emails=caller_emails,
            caller_phones=caller_phones,
            restricted_canaries=restricted_canaries,
            require_release_context=require_release_context,
        )
    )

    # Mandatory release context, presentation integrity & patch scope (QA-F08 / QA-006)
    findings.extend(
        _validate_presentation_and_patch_context(
            portfolio_content=portfolio_content,
            cfg=cfg,
            config=config,
            manifest=manifest,
            baseline=baseline,
            patch_plan=patch_plan,
            change_plan=change_plan,
            current_portfolio_content=current_portfolio_content,
            trusted_current_file_digest=trusted_current_file_digest,
            expected_source_revision=expected_source_revision,
            require_release_context=require_release_context,
        )
    )

    findings.sort(key=lambda f: (f.location, f.code))
    return QAGateResult(
        gate_id="qa_portfolio_authorization",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=sorted({f.code for f in findings}),
        findings=findings,
        requirement_ids=["REQ-CON-006", "REQ-PRT-001", "REQ-SEC-001"],
        candidate_digest=portfolio_content.compute_digest(),
        details={"portfolio_present": "true"},
    )


def run_inventory_completeness_gate(
    proof: InventoryCompletenessProof | None,
    *,
    expected_source_revision: str | None = None,
    authoritative_evidence: AuthoritativeInventoryEvidence | None = None,
    expected_snapshot_digest: str | None = None,
    expected_vault_revision: str | None = None,
    freshness_policy: InventoryFreshnessPolicy | None = None,
    require_authoritative_evidence: bool = False,
    require_freshness_policy: bool = False,
) -> QAGateResult:
    """Validate repository inventory completeness proof and vault evidence (QA-007 / QA-F05)."""
    findings: list[QAFinding] = []
    if proof is None:
        findings.append(
            QAFinding(
                code="inventory_completeness_proof_missing",
                severity=QASeverity.CRITICAL,
                location="inventory",
                requirement_id="REQ-NFR-001",
                detail="Structured inventory completeness proof is required.",
            )
        )
    else:
        if proof.status != "complete" or not proof.complete:
            findings.append(
                QAFinding(
                    code=f"inventory_incomplete_{proof.status}",
                    severity=QASeverity.CRITICAL,
                    location="inventory.status",
                    requirement_id="REQ-NFR-001",
                    detail="Repository inventory collection did not complete cleanly.",
                )
            )
        if proof.collection_digest is None:
            findings.append(
                QAFinding(
                    code="inventory_collection_digest_missing",
                    severity=QASeverity.CRITICAL,
                    location="inventory.collection_digest",
                    requirement_id="REQ-NFR-001",
                    detail="Inventory proof lacks verifiable collection_digest.",
                )
            )
        if expected_source_revision and proof.source_revision != expected_source_revision:
            findings.append(
                QAFinding(
                    code="inventory_source_revision_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="inventory.source_revision",
                    requirement_id="REQ-NFR-001",
                    detail="Inventory proof source_revision does not match candidate revision.",
                )
            )

    if authoritative_evidence is not None:
        findings.extend(
            verify_authoritative_inventory_evidence(
                authoritative_evidence,
                expected_snapshot_digest=expected_snapshot_digest,
                expected_vault_revision=expected_vault_revision,
                freshness_policy=freshness_policy,
                require_freshness_policy=require_freshness_policy,
            )
        )
    elif require_authoritative_evidence:
        findings.append(
            QAFinding(
                code="inventory_authoritative_evidence_missing",
                severity=QASeverity.CRITICAL,
                location="inventory.vault",
                requirement_id="REQ-NFR-001",
                detail="Authoritative persisted vault collection evidence is required.",
            )
        )

    findings.sort(key=lambda f: (f.location, f.code))
    return QAGateResult(
        gate_id="qa_inventory_completeness",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=sorted({f.code for f in findings}),
        findings=findings,
        requirement_ids=["REQ-NFR-001"],
    )
