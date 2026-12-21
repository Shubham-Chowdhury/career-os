"""Strict versioned domain contracts for the CareerOS QA Engine (`MOD-07`, `T-701` Part 1)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Final, Literal, Protocol

from pydantic import Field, StrictBool, StrictStr, ValidationError, model_validator
from pydantic_core import PydanticSerializationError

from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel

QA_SCHEMA_VERSION: Final[Literal["1.0.0"]] = "1.0.0"

REQUIRED_CORE_GATE_IDS: Final[tuple[str, ...]] = (
    "qa_schema_integrity",
    "qa_privacy_secret_scan",
    "qa_claim_evidence_grounding",
    "qa_final_cv_integrity",
    "qa_artifact_byte_integrity",
    "qa_portfolio_authorization",
    "qa_inventory_completeness",
)

REQUIRED_BROWSER_GATE_IDS: Final[tuple[str, ...]] = (
    "qa_playwright_visual",
    "qa_playwright_a11y",
    "qa_playwright_links",
)


class QACandidateIntent(StrEnum):
    """Explicit intent separating release verification from semantic previews."""

    CV_RELEASE = "cv_release"
    SEMANTIC_PREVIEW = "semantic_preview"
    PORTFOLIO_ONLY = "portfolio_only"


class QAStatus(StrEnum):
    """Overall release-candidate QA outcome separating core checks from release readiness."""

    CORE_PASSED = "core_passed"
    RELEASE_READY = "release_ready"
    FAILED = "failed"
    INCOMPLETE = "incomplete"


class QAGateStatus(StrEnum):
    """Explicit tri-state outcome for an individual QA gate."""

    PASS = "pass"
    FAIL = "fail"
    NOT_RUN = "not_run"


class QASeverity(StrEnum):
    """Finding and gate severity classification."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    INFO = "info"


class QAFinding(StrictBaseModel):
    """Sanitized QA finding carrying no matched secret or private raw values."""

    code: StrictStr = Field(min_length=1, max_length=120)
    severity: QASeverity = QASeverity.CRITICAL
    location: StrictStr = Field(min_length=1, max_length=200)
    requirement_id: StrictStr | None = Field(default=None, max_length=64)
    detail: StrictStr = Field(min_length=1, max_length=300)


class QAGateResult(StrictBaseModel):
    """Outcome of a single independent QA gate with deterministic ordering."""

    gate_id: StrictStr = Field(min_length=1, max_length=80)
    status: QAGateStatus
    severity: QASeverity = QASeverity.CRITICAL
    finding_codes: list[StrictStr] = Field(default_factory=list)
    findings: list[QAFinding] = Field(default_factory=list)
    requirement_ids: list[StrictStr] = Field(default_factory=list)
    candidate_digest: Sha256Digest | None = None
    details: dict[StrictStr, StrictStr] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _reject_contradictory_pass(self) -> QAGateResult:
        if self.status == QAGateStatus.PASS:
            blocking = [
                f for f in self.findings if f.severity in (QASeverity.CRITICAL, QASeverity.HIGH)
            ]
            if blocking:
                raise ValueError(
                    f"Gate '{self.gate_id}' cannot report PASS with blocking findings."
                )
        return self


class QAReportBindings(StrictBaseModel):
    """Immutable semantic input digests binding a QA report to one exact candidate."""

    snapshot_digest: Sha256Digest
    cv_semantic_digest: Sha256Digest | None = None
    cv_renderer_safe_digest: Sha256Digest | None = None
    cv_projection_digest: Sha256Digest | None = None
    public_cv_semantic_digest: Sha256Digest | None = None
    public_cv_renderer_safe_digest: Sha256Digest | None = None
    public_cv_projection_digest: Sha256Digest | None = None
    public_cv_template_digest: Sha256Digest | None = None
    public_cv_template_config_digest: Sha256Digest | None = None
    public_cv_pdf_digest: Sha256Digest | None = None
    public_cv_docx_digest: Sha256Digest | None = None
    public_cv_source_revision: StrictStr | None = Field(default=None, max_length=128)
    public_cv_provenance_verified: StrictBool | None = None
    portfolio_content_digest: Sha256Digest | None = None
    source_revision: StrictStr | None = Field(default=None, max_length=128)
    policy_digest: Sha256Digest | None = None
    template_digest: Sha256Digest | None = None
    template_config_digest: Sha256Digest | None = None
    patch_digest: Sha256Digest | None = None
    artifact_digests: dict[StrictStr, Sha256Digest] = Field(default_factory=dict)


def compute_qa_report_digest(
    *,
    schema_version: str,
    status: QAStatus,
    core_qa_passed: bool,
    release_ready: bool,
    evidence_classification: str,
    bindings: QAReportBindings,
    gates: list[QAGateResult],
) -> Sha256Digest:
    """Compute deterministic semantic report digest excluding volatile timestamps."""
    payload = {
        "schema_version": schema_version,
        "status": status.value,
        "core_qa_passed": core_qa_passed,
        "release_ready": release_ready,
        "evidence_classification": evidence_classification,
        "bindings": bindings.model_dump(mode="json"),
        "gates": [g.model_dump(mode="json") for g in sorted(gates, key=lambda x: x.gate_id)],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class QAReport(StrictBaseModel):
    """Structured release-candidate QA report bound to exact candidate digests."""

    schema_version: Literal["1.0.0"] = QA_SCHEMA_VERSION
    status: QAStatus
    core_qa_passed: StrictBool
    release_ready: StrictBool
    evidence_classification: Literal["synthetic", "hosted_ci", "production"] = "synthetic"
    bindings: QAReportBindings
    gates: list[QAGateResult]
    report_digest: Sha256Digest
    evaluated_at: datetime

    @model_validator(mode="after")
    def _validate_integrity(self) -> QAReport:
        gate_ids = [g.gate_id for g in self.gates]
        if len(gate_ids) != len(set(gate_ids)):
            raise ValueError("Duplicate gate_id detected in QAReport.")

        gate_map = {g.gate_id: g for g in self.gates}
        missing_core = [gid for gid in REQUIRED_CORE_GATE_IDS if gid not in gate_map]
        if missing_core:
            raise ValueError(f"Missing required core QA gates: {', '.join(missing_core)}.")

        all_core_pass = all(
            gate_map[gid].status == QAGateStatus.PASS for gid in REQUIRED_CORE_GATE_IDS
        )
        if self.core_qa_passed and not all_core_pass:
            raise ValueError("core_qa_passed cannot be True when a core gate did not PASS.")

        all_browser_present_and_pass = all(
            gid in gate_map and gate_map[gid].status == QAGateStatus.PASS
            for gid in REQUIRED_BROWSER_GATE_IDS
        )
        if self.release_ready and (not self.core_qa_passed or not all_browser_present_and_pass):
            raise ValueError("release_ready cannot be True while browser QA gates are incomplete.")

        expected_digest = compute_qa_report_digest(
            schema_version=self.schema_version,
            status=self.status,
            core_qa_passed=self.core_qa_passed,
            release_ready=self.release_ready,
            evidence_classification=self.evidence_classification,
            bindings=self.bindings,
            gates=self.gates,
        )
        if self.report_digest != expected_digest:
            raise ValueError("QAReport report_digest does not match canonical semantic payload.")
        return self


class TrustedExecutionReceipt(StrictBaseModel):
    """Explicit execution-authenticity receipt issued outside candidate control (`QA-F10`).

    Production trust requires cryptographic or hosted-orchestrator verification; a bare
    self-supplied report_digest or status boolean is never sufficient.
    """

    execution_id: StrictStr = Field(min_length=3, max_length=128)
    report_digest: Sha256Digest
    snapshot_digest: Sha256Digest
    candidate_id: StrictStr | None = Field(default=None, max_length=128)
    evidence_classification: Literal["synthetic", "hosted_ci", "production"]
    verifier_kind: Literal["independent_reexecution", "cloud_release_verifier"]
    verified_at: datetime


class ReceiptVerifierProtocol(Protocol):
    """Trusted orchestration-supplied receipt issuer verifier (`QA-F10`).

    Production implementations must authenticate the receipt issuer outside candidate control;
    matching SHA-256 digests alone never establish execution authenticity.
    """

    def verify_receipt(
        self,
        receipt: TrustedExecutionReceipt,
        *,
        expected_bindings: QAReportBindings,
        evidence_classification: Literal["synthetic", "hosted_ci", "production"],
    ) -> bool: ...


def verify_report_binding(
    report: QAReport,
    expected_bindings: QAReportBindings,
) -> tuple[bool, list[str]]:
    """Verify a QAReport matches exact candidate bindings without trusting self-asserted state."""
    errors: list[str] = []
    recomputed = compute_qa_report_digest(
        schema_version=report.schema_version,
        status=report.status,
        core_qa_passed=report.core_qa_passed,
        release_ready=report.release_ready,
        evidence_classification=report.evidence_classification,
        bindings=report.bindings,
        gates=report.gates,
    )
    if report.report_digest != recomputed:
        errors.append("report_digest_mismatch")
    if report.bindings != expected_bindings:
        errors.append("candidate_bindings_mismatch")
    if not report.core_qa_passed:
        errors.append("core_qa_not_passed")
    if not report.release_ready:
        errors.append("release_qa_incomplete")
    return not errors, sorted(set(errors))


def verify_trusted_qa_report(
    report: QAReport,
    *,
    expected_bindings: QAReportBindings,
    execution_receipt: TrustedExecutionReceipt | None = None,
    receipt_verifier: ReceiptVerifierProtocol | None = None,
    expected_candidate_id: str | None = None,
    allow_synthetic: bool = False,
) -> tuple[bool, list[str]]:
    """Separate report integrity from authenticated execution provenance (`QA-F10`)."""
    errors: list[str] = []
    try:
        validated = QAReport.model_validate(report.model_dump(mode="python", warnings="error"))
    except (ValidationError, PydanticSerializationError):
        return False, ["report_schema_invalid"]

    _, bind_errors = verify_report_binding(validated, expected_bindings)
    errors.extend(bind_errors)

    gate_map = {g.gate_id: g for g in validated.gates}
    for gid in (*REQUIRED_CORE_GATE_IDS, *REQUIRED_BROWSER_GATE_IDS):
        if gid not in gate_map or gate_map[gid].status != QAGateStatus.PASS:
            errors.append("required_gate_not_passing")
            break

    if not expected_candidate_id or not expected_candidate_id.strip():
        errors.append("missing_expected_candidate_id")

    if execution_receipt is None:
        errors.append("missing_trusted_execution_receipt")
    else:
        try:
            validated_receipt = TrustedExecutionReceipt.model_validate(
                execution_receipt.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError):
            errors.append("execution_receipt_schema_invalid")
            return False, sorted(set(errors))
        if validated_receipt.report_digest != validated.report_digest:
            errors.append("execution_receipt_digest_mismatch")
        if validated_receipt.snapshot_digest != expected_bindings.snapshot_digest:
            errors.append("execution_receipt_snapshot_mismatch")
        if not validated_receipt.candidate_id:
            errors.append("missing_receipt_candidate_id")
        elif (
            expected_candidate_id is not None
            and validated_receipt.candidate_id != expected_candidate_id
        ):
            errors.append("execution_receipt_candidate_mismatch")
        if not allow_synthetic and (
            validated.evidence_classification != "production"
            or validated_receipt.evidence_classification != "production"
        ):
            errors.append("synthetic_evidence_not_production_authorized")
        if receipt_verifier is None:
            errors.append("missing_trusted_receipt_verifier")
        else:
            try:
                issuer_ok = receipt_verifier.verify_receipt(
                    validated_receipt,
                    expected_bindings=expected_bindings,
                    evidence_classification=validated.evidence_classification,
                )
            except Exception:
                errors.append("receipt_verifier_exception")
            else:
                if not issuer_ok:
                    errors.append("unauthenticated_execution_receipt")

    return not errors, sorted(set(errors))
