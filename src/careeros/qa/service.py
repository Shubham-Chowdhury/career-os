"""Orchestration service for the Core Release Candidate QA Engine (`MOD-07`, `T-701` Part 1)."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import UTC, date, datetime
from typing import Literal

from pydantic import Field, StrictStr

from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVContentDocument,
    CVTemplateConfig,
    RendererSafeCVDocument,
)
from careeros.cv.render_models import CVRenderResult, RenderLimits
from careeros.cv.validation import strip_to_renderer_safe
from careeros.knowledge.enums import PublicationDestination
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import (
    AdapterConfig,
    AdapterManifest,
    BaselineSnapshot,
    CandidatePatchPlan,
    ChangePlan,
    PortfolioContent,
)
from careeros.qa.artifacts import run_artifact_integrity_gate
from careeros.qa.grounding import run_claim_grounding_gate, run_final_cv_gate
from careeros.qa.models import (
    QA_SCHEMA_VERSION,
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QACandidateIntent,
    QAFinding,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QASeverity,
    QAStatus,
    compute_qa_report_digest,
)
from careeros.qa.portfolio import (
    AuthoritativeInventoryEvidence,
    InventoryCompletenessProof,
    InventoryFreshnessPolicy,
    PublicCVProvenance,
    TrustedPortfolioContext,
    run_inventory_completeness_gate,
    run_portfolio_qa_gate,
)
from careeros.qa.privacy import (
    RESERVED_PUBLIC_SURFACES,
    derive_authorized_contacts,
    run_privacy_secret_gate,
)
from careeros.vault.store import VaultStorage


class QACandidateInput(StrictBaseModel):
    """Pure, read-only input bundle for independent core QA evaluation."""

    snapshot: KnowledgeSnapshot
    evaluation_date: date
    source_revision: StrictStr | None = Field(default=None, max_length=128)
    intent: QACandidateIntent = QACandidateIntent.CV_RELEASE
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    cv_document: CVContentDocument | None = None
    cv_view: RendererSafeCVDocument | None = None
    cv_template: CVTemplateConfig | None = None
    cv_render_result: CVRenderResult | None = None
    expected_template_resource_digest: StrictStr | None = None
    pdf_bytes: bytes | None = None
    docx_bytes: bytes | None = None
    render_limits: RenderLimits | None = None
    require_verified_docx_page_count: bool = True
    portfolio_content: PortfolioContent | None = None
    portfolio_config: AdapterConfig | None = None
    portfolio_manifest: AdapterManifest | None = None
    portfolio_baseline: BaselineSnapshot | None = None
    portfolio_patch_plan: CandidatePatchPlan | None = None
    portfolio_change_plan: ChangePlan | None = None
    portfolio_current_content: PortfolioContent | None = None
    public_cv_pdf_bytes: bytes | None = None
    public_cv_provenance: PublicCVProvenance | None = None
    inventory_proof: InventoryCompletenessProof | None = None
    inventory_evidence: AuthoritativeInventoryEvidence | None = None
    expected_vault_revision: StrictStr | None = Field(default=None, max_length=128)
    allowed_public_emails: set[str] | None = None
    allowed_public_phones: set[str] | None = None
    restricted_canaries: set[str] = Field(default_factory=set)
    extra_public_surfaces: dict[str, str] = Field(default_factory=dict)


def _safe_execute(gate_id: str, fn: Callable[[], QAGateResult]) -> QAGateResult:
    try:
        return fn()
    except Exception:
        return QAGateResult(
            gate_id=gate_id,
            status=QAGateStatus.FAIL,
            severity=QASeverity.CRITICAL,
            finding_codes=["gate_execution_exception"],
            findings=[
                QAFinding(
                    code="gate_execution_exception",
                    severity=QASeverity.CRITICAL,
                    location=gate_id,
                    requirement_id="REQ-CON-010",
                    detail="QA gate raised an unexpected exception; failing closed.",
                )
            ],
            requirement_ids=["REQ-CON-010"],
        )


def _run_schema_gate(candidate: QACandidateInput) -> QAGateResult:
    snap_digest = candidate.snapshot.compute_digest()
    eff_doc = candidate.cv_document or (
        candidate.cv_render_result.final_document
        if candidate.cv_render_result is not None
        else None
    )
    findings: list[QAFinding] = []

    if candidate.intent == QACandidateIntent.PORTFOLIO_ONLY:
        if candidate.portfolio_content is None:
            findings.append(
                QAFinding(
                    code="portfolio_content_missing",
                    severity=QASeverity.CRITICAL,
                    location="candidate.portfolio_content",
                    requirement_id="REQ-DAT-001",
                    detail="PORTFOLIO_ONLY intent requires portfolio_content.",
                )
            )
        if any(
            x is not None
            for x in (
                candidate.cv_document,
                candidate.cv_view,
                candidate.cv_template,
                candidate.cv_render_result,
                candidate.expected_template_resource_digest,
                candidate.pdf_bytes,
                candidate.docx_bytes,
            )
        ):
            findings.append(
                QAFinding(
                    code="cv_context_unexpected_for_portfolio_only",
                    severity=QASeverity.CRITICAL,
                    location="candidate.intent",
                    requirement_id="REQ-DAT-001",
                    detail="PORTFOLIO_ONLY candidate must not include CV artifacts or documents.",
                )
            )
    elif candidate.intent == QACandidateIntent.CV_RELEASE:
        if eff_doc is None:
            findings.append(
                QAFinding(
                    code="cv_document_missing_for_release",
                    severity=QASeverity.CRITICAL,
                    location="candidate.cv_document",
                    requirement_id="REQ-CON-010",
                    detail="CV_RELEASE requires authoritative final CVContentDocument.",
                )
            )
        if candidate.cv_template is None:
            findings.append(
                QAFinding(
                    code="cv_template_missing_for_release",
                    severity=QASeverity.CRITICAL,
                    location="candidate.cv_template",
                    requirement_id="REQ-CON-010",
                    detail="CV_RELEASE requires explicit CVTemplateConfig.",
                )
            )
        if candidate.cv_render_result is None:
            findings.append(
                QAFinding(
                    code="cv_render_result_missing_for_release",
                    severity=QASeverity.CRITICAL,
                    location="candidate.cv_render_result",
                    requirement_id="REQ-CON-010",
                    detail="CV_RELEASE requires complete CVRenderResult provenance.",
                )
            )
        elif (
            candidate.cv_document is not None
            and candidate.cv_render_result.final_document is not None
            and candidate.cv_document != candidate.cv_render_result.final_document
        ):
            findings.append(
                QAFinding(
                    code="cv_document_handoff_conflict",
                    severity=QASeverity.CRITICAL,
                    location="candidate.cv_document",
                    requirement_id="REQ-CON-010",
                    detail="Supplied cv_document conflicts with render_result.final_document.",
                )
            )
        if (
            candidate.cv_template is not None
            and eff_doc is not None
            and eff_doc.template != candidate.cv_template
        ):
            findings.append(
                QAFinding(
                    code="cv_document_template_mismatch",
                    severity=QASeverity.CRITICAL,
                    location="candidate.cv_template",
                    requirement_id="REQ-CON-010",
                    detail="CV document template config differs from supplied cv_template.",
                )
            )
    elif eff_doc is None and candidate.portfolio_content is None:
        findings.append(
            QAFinding(
                code="no_candidate_provided",
                severity=QASeverity.CRITICAL,
                location="candidate",
                requirement_id="REQ-DAT-001",
                detail="At least one CV or portfolio candidate is required for QA.",
            )
        )

    findings.sort(key=lambda f: (f.location, f.code))
    return QAGateResult(
        gate_id="qa_schema_integrity",
        status=QAGateStatus.FAIL if findings else QAGateStatus.PASS,
        severity=QASeverity.CRITICAL,
        finding_codes=sorted({f.code for f in findings}),
        findings=findings,
        requirement_ids=["REQ-DAT-001"],
        candidate_digest=snap_digest,
    )


def run_core_qa(
    candidate: QACandidateInput,
    *,
    owner_contact_policy: ContactDisclosurePolicy | None = None,
    authoritative_storage: VaultStorage | None = None,
    freshness_policy: InventoryFreshnessPolicy | None = None,
    trusted_portfolio_context: TrustedPortfolioContext | None = None,
    evaluated_at: datetime | None = None,
) -> QAReport:
    """Execute all 7 core QA gates and emit a fail-closed, browser-pending QAReport."""
    ts = evaluated_at or datetime.now(UTC)
    snap_digest = candidate.snapshot.compute_digest()

    eff_doc = candidate.cv_document or (
        candidate.cv_render_result.final_document
        if candidate.cv_render_result is not None
        else None
    )
    reconstructed_view = strip_to_renderer_safe(eff_doc) if eff_doc is not None else None
    artifact_surfaces: dict[str, str] = {}
    actual_artifact_digests: dict[str, str] = {}

    def _run_art() -> QAGateResult:
        res, surfs, digs = run_artifact_integrity_gate(
            view=reconstructed_view or candidate.cv_view,
            template=candidate.cv_template,
            render_result=candidate.cv_render_result,
            pdf_bytes=candidate.pdf_bytes,
            docx_bytes=candidate.docx_bytes,
            limits=candidate.render_limits,
            intent=candidate.intent,
            require_verified_docx_page_count=candidate.require_verified_docx_page_count,
        )
        artifact_surfaces.update(surfs)
        actual_artifact_digests.update(digs)
        return res

    g_schema = _safe_execute("qa_schema_integrity", lambda: _run_schema_gate(candidate))
    g_art = _safe_execute("qa_artifact_byte_integrity", _run_art)

    def _run_priv() -> QAGateResult:
        collision_findings: list[QAFinding] = []
        surfaces: dict[str, str] = dict(artifact_surfaces)
        if reconstructed_view is not None:
            surfaces["cv.renderer_safe"] = reconstructed_view.model_dump_json()
        elif candidate.cv_view is not None:
            surfaces["cv.renderer_safe"] = candidate.cv_view.model_dump_json()
        if candidate.portfolio_content is not None:
            surfaces["portfolio.content"] = candidate.portfolio_content.canonical_json()

        extra_surfaces = candidate.extra_public_surfaces
        if len(surfaces) + len(extra_surfaces) > 32:
            collision_findings.append(
                QAFinding(
                    code="scan_surface_count_exceeded",
                    severity=QASeverity.CRITICAL,
                    location="privacy.surfaces",
                    requirement_id="REQ-SEC-001",
                    detail="Public candidate surface count exceeded bounded limit.",
                )
            )
        else:
            for surf_key, surf_val in sorted(extra_surfaces.items()):
                if surf_key in RESERVED_PUBLIC_SURFACES:
                    collision_findings.append(
                        QAFinding(
                            code="scan_surface_collision",
                            severity=QASeverity.CRITICAL,
                            location="extra_public_surfaces.reserved_collision",
                            requirement_id="REQ-SEC-001",
                            detail=(
                                "Extra surface attempted to overwrite a reserved mandatory "
                                "QA surface."
                            ),
                        )
                    )
                    continue
                surfaces[surf_key] = surf_val

        cv_contact_dest = (
            eff_doc.destination if eff_doc is not None else PublicationDestination.PUBLIC_CV
        )
        cv_emails, cv_phones = derive_authorized_contacts(
            candidate.snapshot,
            destination=cv_contact_dest,
            owner_contact_policy=owner_contact_policy,
            caller_emails=candidate.allowed_public_emails,
            caller_phones=candidate.allowed_public_phones,
        )
        public_emails, public_phones = derive_authorized_contacts(
            candidate.snapshot,
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
            owner_contact_policy=owner_contact_policy,
            caller_emails=candidate.allowed_public_emails,
            caller_phones=candidate.allowed_public_phones,
        )
        # Prevent PRIVATE_CV contact authorization from bleeding onto public surfaces
        per_surface_allowlists: dict[str, tuple[set[str], set[str]]] = {}
        for surf_name in surfaces:
            if surf_name in ("cv.pdf.text", "cv.docx.text", "cv.renderer_safe"):
                per_surface_allowlists[surf_name] = (cv_emails, cv_phones)
            else:
                per_surface_allowlists[surf_name] = (public_emails, public_phones)

        return run_privacy_secret_gate(
            surfaces=surfaces,
            allowed_emails=public_emails,
            allowed_phones=public_phones,
            restricted_canaries=candidate.restricted_canaries,
            candidate_digest=snap_digest,
            extra_findings=collision_findings,
            per_surface_allowlists=per_surface_allowlists,
        )

    g_priv = _safe_execute("qa_privacy_secret_scan", _run_priv)
    g_ground = _safe_execute(
        "qa_claim_evidence_grounding",
        lambda: run_claim_grounding_gate(
            candidate.snapshot,
            cv_document=eff_doc,
            portfolio_content=candidate.portfolio_content,
            candidate_digest=snap_digest,
            evaluation_date=candidate.evaluation_date,
        ),
    )
    g_cv = _safe_execute(
        "qa_final_cv_integrity",
        lambda: run_final_cv_gate(
            candidate.snapshot,
            cv_document=eff_doc,
            cv_view=candidate.cv_view,
            template=candidate.cv_template,
            render_result=candidate.cv_render_result,
            intent=candidate.intent,
            expected_template_resource_digest=candidate.expected_template_resource_digest,
        ),
    )
    is_release_intent = candidate.intent != QACandidateIntent.SEMANTIC_PREVIEW

    def _run_port() -> QAGateResult:
        eff_baseline = candidate.portfolio_baseline
        eff_current = candidate.portfolio_current_content
        eff_source_rev = candidate.source_revision
        eff_file_dig: str | None = None
        if candidate.portfolio_content is not None and is_release_intent:
            if trusted_portfolio_context is None:
                return QAGateResult(
                    gate_id="qa_portfolio_authorization",
                    status=QAGateStatus.FAIL,
                    severity=QASeverity.CRITICAL,
                    finding_codes=["portfolio_trusted_context_missing"],
                    findings=[
                        QAFinding(
                            code="portfolio_trusted_context_missing",
                            severity=QASeverity.CRITICAL,
                            location="portfolio.trusted_context",
                            requirement_id="REQ-CON-006",
                            detail=(
                                "Trusted orchestration portfolio context is required for release."
                            ),
                        )
                    ],
                    requirement_ids=["REQ-CON-006", "REQ-CON-010"],
                )
            if (
                eff_current is not None
                and eff_current.compute_digest()
                != trusted_portfolio_context.current_content.compute_digest()
            ):
                return QAGateResult(
                    gate_id="qa_portfolio_authorization",
                    status=QAGateStatus.FAIL,
                    severity=QASeverity.CRITICAL,
                    finding_codes=["portfolio_current_content_conflict"],
                    findings=[
                        QAFinding(
                            code="portfolio_current_content_conflict",
                            severity=QASeverity.CRITICAL,
                            location="portfolio.current_content",
                            requirement_id="REQ-CON-010",
                            detail=(
                                "Candidate current portfolio content differs from trusted state."
                            ),
                        )
                    ],
                    requirement_ids=["REQ-CON-006", "REQ-CON-010"],
                )
            eff_baseline = trusted_portfolio_context.baseline
            eff_current = trusted_portfolio_context.current_content
            eff_source_rev = trusted_portfolio_context.source_revision
            eff_file_dig = trusted_portfolio_context.current_file_digest
        return run_portfolio_qa_gate(
            candidate.snapshot,
            portfolio_content=candidate.portfolio_content,
            evaluation_date=candidate.evaluation_date,
            config=candidate.portfolio_config,
            manifest=candidate.portfolio_manifest,
            baseline=eff_baseline,
            patch_plan=candidate.portfolio_patch_plan,
            change_plan=candidate.portfolio_change_plan,
            current_portfolio_content=eff_current,
            trusted_current_file_digest=eff_file_dig,
            public_cv_pdf_bytes=candidate.public_cv_pdf_bytes,
            public_cv_provenance=candidate.public_cv_provenance,
            expected_source_revision=eff_source_rev,
            owner_contact_policy=owner_contact_policy,
            caller_emails=candidate.allowed_public_emails,
            caller_phones=candidate.allowed_public_phones,
            restricted_canaries=candidate.restricted_canaries,
            require_release_context=is_release_intent,
        )

    g_port = _safe_execute("qa_portfolio_authorization", _run_port)

    def _run_inv() -> QAGateResult:
        eff_evidence = candidate.inventory_evidence
        eff_vault_rev = candidate.expected_vault_revision
        if is_release_intent and authoritative_storage is None:
            return QAGateResult(
                gate_id="qa_inventory_completeness",
                status=QAGateStatus.FAIL,
                severity=QASeverity.CRITICAL,
                finding_codes=["inventory_authoritative_storage_missing"],
                findings=[
                    QAFinding(
                        code="inventory_authoritative_storage_missing",
                        severity=QASeverity.CRITICAL,
                        location="inventory.vault",
                        requirement_id="REQ-NFR-001",
                        detail="Authoritative VaultStorage provider is required for release QA.",
                    )
                ],
                requirement_ids=["REQ-NFR-001"],
            )
        if authoritative_storage is not None:
            stored_bundle, stored_handle = authoritative_storage.load_bundle()
            if eff_evidence is not None and (
                eff_evidence.revision_handle != stored_handle
                or eff_evidence.bundle.knowledge.compute_digest()
                != stored_bundle.knowledge.compute_digest()
                or eff_evidence.bundle.compute_file_digests()
                != stored_bundle.compute_file_digests()
            ):
                return QAGateResult(
                    gate_id="qa_inventory_completeness",
                    status=QAGateStatus.FAIL,
                    severity=QASeverity.CRITICAL,
                    finding_codes=["inventory_storage_evidence_mismatch"],
                    findings=[
                        QAFinding(
                            code="inventory_storage_evidence_mismatch",
                            severity=QASeverity.CRITICAL,
                            location="inventory.vault",
                            requirement_id="REQ-NFR-001",
                            detail=(
                                "Candidate inventory evidence does not match authoritative storage."
                            ),
                        )
                    ],
                    requirement_ids=["REQ-NFR-001"],
                )
            # Never trust candidate-supplied CollectionCycleSummary as authoritative proof
            eff_evidence = AuthoritativeInventoryEvidence(
                bundle=stored_bundle,
                revision_handle=stored_handle,
                summary=None,
            )
            eff_vault_rev = stored_handle.revision_id
        return run_inventory_completeness_gate(
            candidate.inventory_proof,
            expected_source_revision=candidate.source_revision,
            authoritative_evidence=eff_evidence,
            expected_snapshot_digest=snap_digest,
            expected_vault_revision=eff_vault_rev,
            freshness_policy=freshness_policy,
            require_authoritative_evidence=is_release_intent,
            require_freshness_policy=is_release_intent,
        )

    g_inv = _safe_execute("qa_inventory_completeness", _run_inv)

    browser_gates = [
        QAGateResult(
            gate_id=gid,
            status=QAGateStatus.NOT_RUN,
            severity=QASeverity.CRITICAL,
            requirement_ids=["REQ-CON-006", "REQ-TST-001"],
            details={"reason": "pending_prompt_014b_playwright_qa"},
        )
        for gid in REQUIRED_BROWSER_GATE_IDS
    ]

    all_gates = sorted(
        [g_schema, g_priv, g_ground, g_cv, g_art, g_port, g_inv, *browser_gates],
        key=lambda g: g.gate_id,
    )
    gate_map = {g.gate_id: g for g in all_gates}
    all_core_pass = all(gate_map[gid].status == QAGateStatus.PASS for gid in REQUIRED_CORE_GATE_IDS)
    any_failed = any(gate_map[gid].status == QAGateStatus.FAIL for gid in REQUIRED_CORE_GATE_IDS)
    # SEMANTIC_PREVIEW can never receive core_qa_passed=True (FIX-002).
    core_passed = all_core_pass and candidate.intent != QACandidateIntent.SEMANTIC_PREVIEW
    release_ready = False
    if core_passed:
        status = QAStatus.CORE_PASSED
    elif any_failed:
        status = QAStatus.FAILED
    else:
        status = QAStatus.INCOMPLETE

    pub_prov = candidate.public_cv_provenance
    pub_view = strip_to_renderer_safe(pub_prov.cv_document) if pub_prov is not None else None
    bindings = QAReportBindings(
        snapshot_digest=snap_digest,
        cv_semantic_digest=(eff_doc.compute_semantic_digest() if eff_doc is not None else None),
        cv_renderer_safe_digest=(
            reconstructed_view.content_digest if reconstructed_view is not None else None
        ),
        cv_projection_digest=(
            reconstructed_view.compute_projection_digest()
            if reconstructed_view is not None
            else None
        ),
        public_cv_semantic_digest=(
            pub_prov.cv_document.compute_semantic_digest() if pub_prov is not None else None
        ),
        public_cv_renderer_safe_digest=(pub_view.content_digest if pub_view is not None else None),
        public_cv_projection_digest=(
            pub_view.compute_projection_digest() if pub_view is not None else None
        ),
        public_cv_template_digest=(
            pub_prov.cv_render_result.template_digest if pub_prov is not None else None
        ),
        public_cv_template_config_digest=(
            pub_prov.cv_template.template_digest() if pub_prov is not None else None
        ),
        public_cv_pdf_digest=(
            f"sha256:{hashlib.sha256(pub_prov.pdf_bytes).hexdigest()}"
            if pub_prov is not None and pub_prov.pdf_bytes
            else None
        ),
        public_cv_docx_digest=(
            f"sha256:{hashlib.sha256(pub_prov.docx_bytes).hexdigest()}"
            if pub_prov is not None and pub_prov.docx_bytes
            else None
        ),
        public_cv_source_revision=(pub_prov.source_revision if pub_prov is not None else None),
        public_cv_provenance_verified=(
            (
                candidate.portfolio_content is not None
                and candidate.portfolio_content.public_cv is not None
                and g_port.status == QAGateStatus.PASS
                and "gate_execution_exception" not in g_port.finding_codes
                and not any(c.startswith("portfolio_public_cv_") for c in g_port.finding_codes)
            )
            if pub_prov is not None
            else None
        ),
        portfolio_content_digest=(
            candidate.portfolio_content.compute_digest()
            if candidate.portfolio_content is not None
            else None
        ),
        source_revision=candidate.source_revision,
        template_digest=(
            candidate.cv_render_result.template_digest
            if candidate.cv_render_result is not None
            else None
        ),
        template_config_digest=(
            candidate.cv_template.template_digest() if candidate.cv_template is not None else None
        ),
        patch_digest=(
            candidate.portfolio_patch_plan.plan_digest
            if candidate.portfolio_patch_plan is not None
            else None
        ),
        artifact_digests=actual_artifact_digests,
    )
    digest = compute_qa_report_digest(
        schema_version=QA_SCHEMA_VERSION,
        status=status,
        core_qa_passed=core_passed,
        release_ready=release_ready,
        evidence_classification=candidate.evidence_classification,
        bindings=bindings,
        gates=all_gates,
    )
    return QAReport(
        schema_version=QA_SCHEMA_VERSION,
        status=status,
        core_qa_passed=core_passed,
        release_ready=release_ready,
        evidence_classification=candidate.evidence_classification,
        bindings=bindings,
        gates=all_gates,
        report_digest=digest,
        evaluated_at=ts,
    )
