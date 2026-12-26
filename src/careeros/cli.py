"""Command-line entry point for CareerOS.

Security note: Real private records, personal contact details, and secrets
must NEVER be passed as command-line arguments. Future private data ingestion
uses controlled storage interfaces.
"""

import argparse
import contextlib
import json
import logging
import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, date, datetime
from io import BytesIO
from pathlib import Path
from typing import TextIO

from PIL import Image
from pydantic import ValidationError

from careeros import __version__
from careeros.automation.controller import (
    evaluate_pipeline_eligibility,
    run_synthetic_pipeline_demo,
    select_permitted_action,
)
from careeros.automation.models import (
    PipelineAction,
    PipelineMode,
    PipelineRequest,
)
from careeros.automation.pipeline import run_integrated_synthetic_pipeline
from careeros.certificates.integration import process_certificate_file
from careeros.certificates.models import (
    CertificateDocumentFormat,
    CertificateProcessingPolicy,
    PageExtractionMethod,
    PageExtractionResult,
)
from careeros.certificates.sandbox import SandboxExtractionResult
from careeros.config import ExecutionMode, load_runtime_config
from careeros.cv.render_service import run_synthetic_cv_render_demo
from careeros.cv.synthetic import run_synthetic_cv_demo
from careeros.errors import CareerOSError, InputValidationError
from careeros.intelligence.disclosure import build_disclosable_inference_request
from careeros.intelligence.evaluation import run_cp5_ai_evaluation_harness
from careeros.intelligence.grounding import validate_grounded_response
from careeros.intelligence.models import (
    CandidateAssertion,
    InferenceProviderMetadata,
    InferenceResponse,
    IntelligenceTaskType,
    ProviderKind,
)
from careeros.intelligence.service import run_grounded_intelligence
from careeros.intelligence.synthetic import build_synthetic_disclosable_snapshot
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.diff import compare_snapshots
from careeros.knowledge.enums import PrivacyClassification, PublicationDestination
from careeros.knowledge.privacy import project_public_knowledge
from careeros.knowledge.snapshot import KnowledgeSnapshot, export_json_schemas
from careeros.knowledge.storage import JsonFileKnowledgeStorage
from careeros.learning.service import run_synthetic_learning_demo
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import DEFAULT_RECONCILIATION_INTERVAL_HOURS
from careeros.models.run import TriggerType
from careeros.portfolio.discovery import discover_portfolio_adapter, extract_portfolio_content
from careeros.portfolio.service import validate_portfolio_content
from careeros.portfolio.synthetic import run_synthetic_portfolio_demo
from careeros.qa.synthetic import run_synthetic_qa_demo
from careeros.ranking.service import run_synthetic_ranking_demo
from careeros.release.models import ReleaseState
from careeros.scheduling import evaluate_reconciliation_due

logger = logging.getLogger("careeros.cli")


def _configure_logging(stream: TextIO) -> None:
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root_logger = logging.getLogger("careeros")
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)
    root_logger.propagate = False


def _parse_iso_datetime(raw: str, field_name: str) -> datetime:
    normalised = raw.strip()
    if normalised.endswith("Z"):
        normalised = f"{normalised[:-1]}+00:00"
    try:
        return datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise InputValidationError(f"Invalid ISO-8601 timestamp for '{field_name}'.") from exc


def _redacted_validation_detail(exc: ValidationError, context: str) -> str:
    """Return field location only, never echoing raw input values."""
    first = exc.errors()[0]
    loc = ".".join(str(part) for part in first.get("loc", ()))
    return f"Invalid {context} (field '{loc}')." if loc else f"Invalid {context}."


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="careeros",
        description="CareerOS cloud-native career intelligence CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")

    check_due = subparsers.add_parser(
        "check-due",
        help="Evaluate whether a 240-hour full reconciliation is due.",
    )
    check_due.add_argument(
        "--now",
        required=True,
        help="Timezone-aware ISO-8601 evaluation timestamp (e.g. 2026-12-17T02:00:00Z).",
    )
    check_due.add_argument(
        "--last-reconciled",
        default=None,
        help="Optional timezone-aware ISO-8601 timestamp of last successful full reconciliation.",
    )
    check_due.add_argument(
        "--checkpoint-json",
        default=None,
        help="Optional JSON string representing a SynchronisationCheckpoint.",
    )
    check_due.add_argument(
        "--interval-hours",
        type=int,
        default=DEFAULT_RECONCILIATION_INTERVAL_HOURS,
        help="Reconciliation interval in elapsed hours (default: 240).",
    )
    check_due.add_argument(
        "--preview",
        action="store_true",
        help="Evaluate as a manual preview without mutating checkpoints.",
    )
    check_due.add_argument(
        "--mode",
        default=ExecutionMode.CHECK_DUE.value,
        help="Execution mode (supports 'check_due' and 'preview').",
    )
    check_due.add_argument(
        "--run-id",
        default=None,
        help="Optional explicit run identifier (e.g. run_ci_smoke_001).",
    )

    knowledge = subparsers.add_parser(
        "knowledge",
        help="Career Knowledge Base validation, inspection, schema export, and synthetic demo.",
    )
    kb_sub = knowledge.add_subparsers(dest="knowledge_command")

    kb_val = kb_sub.add_parser("validate", help="Validate a knowledge snapshot JSON file.")
    kb_val.add_argument("--input", required=True, help="Path to snapshot JSON file.")

    kb_insp = kb_sub.add_parser("inspect", help="Inspect privacy-safe snapshot summary.")
    kb_insp.add_argument("--input", required=True, help="Path to snapshot JSON file.")

    kb_sub.add_parser("demo", help="Run a synthetic knowledge-base lifecycle demonstration.")
    kb_sub.add_parser("export-schemas", help="Export JSON Schema definitions from models.")

    certs = subparsers.add_parser(
        "certificates",
        help="Synthetic certificate intelligence demonstration and validation.",
    )
    certs_sub = certs.add_subparsers(dest="certificates_command")
    certs_sub.add_parser("demo", help="Run a synthetic certificate OCR and lifecycle demo.")

    intel = subparsers.add_parser(
        "intelligence",
        help="Evidence-grounded AI intelligence and deterministic fallback demo.",
    )
    intel_sub = intel.add_subparsers(dest="intelligence_command")
    intel_sub.add_parser("demo", help="Run a synthetic zero-network intelligence demo.")
    intel_sub.add_parser(
        "evaluate-demo",
        help="Run the CP-5 synthetic AI, grounding, privacy, ranking & ML evaluation harness.",
    )

    ranking = subparsers.add_parser(
        "ranking",
        help="Evidence-based project ranking and featured selection demo.",
    )
    ranking_sub = ranking.add_subparsers(dest="ranking_command")
    ranking_sub.add_parser("demo", help="Run a synthetic deterministic project ranking demo.")

    learning = subparsers.add_parser(
        "learning",
        help="Personalized preference learning and model evaluation demo.",
    )
    learning_sub = learning.add_subparsers(dest="learning_command")
    learning_sub.add_parser("demo", help="Run a synthetic zero-network preference learning demo.")

    cv_cmd = subparsers.add_parser(
        "cv",
        help="Evidence-grounded CV content generation and privacy demo.",
    )
    cv_sub = cv_cmd.add_subparsers(dest="cv_command")
    cv_sub.add_parser("demo", help="Run a synthetic dual-audience CV content generation demo.")
    cv_render_demo = cv_sub.add_parser(
        "render-demo",
        help="Render synthetic public CV PDF and DOCX files to an explicit output directory.",
    )
    cv_render_demo.add_argument(
        "--output-dir",
        required=True,
        help="Explicit directory where synthetic PDF and DOCX files will be written.",
    )

    port_cmd = subparsers.add_parser(
        "portfolio",
        help="Evidence-backed portfolio content adapter, validation, and reconciliation demo.",
    )
    port_sub = port_cmd.add_subparsers(dest="portfolio_command")
    port_sub.add_parser("demo", help="Run a synthetic zero-network portfolio merge demo.")
    port_val = port_sub.add_parser("validate", help="Validate a portfolio content JSON file.")
    port_val.add_argument("--repo-root", required=True, help="Path to portfolio directory.")
    port_val.add_argument(
        "--allowed-cv-download-path",
        default=None,
        help=(
            "Operator-approved relative PDF download path for public CV metadata "
            "(validation only; never inferred from portfolio JSON)."
        ),
    )
    port_insp = port_sub.add_parser("inspect", help="Inspect portfolio adapter readiness.")
    port_insp.add_argument("--repo-root", required=True, help="Path to portfolio directory.")

    qa_cmd = subparsers.add_parser(
        "qa",
        help="Core release-candidate QA checks (privacy, grounding, artifacts, portfolio).",
    )
    qa_sub = qa_cmd.add_subparsers(dest="qa_command")
    qa_sub.add_parser("demo", help="Run a synthetic zero-network core QA demo.")

    auto_cmd = subparsers.add_parser(
        "automation",
        help="Scheduled pipeline eligibility evaluation, manual controls, and synthetic demo.",
    )
    auto_sub = auto_cmd.add_subparsers(dest="automation_command")
    auto_sub.add_parser(
        "demo",
        help="Run a synthetic end-to-end pipeline demo (zero live production writes).",
    )
    auto_int = auto_sub.add_parser(
        "integrated-demo",
        help=(
            "Run genuine synthetic vault reconciliation, CV/portfolio generation, "
            "core QA, and release/rollback lifecycle (zero live production writes)."
        ),
    )
    auto_int.add_argument(
        "--run-id",
        default=None,
        help="Explicit unique run identifier (must match ^run_[a-zA-Z0-9_-]{3,64}$).",
    )
    auto_int.add_argument(
        "--work-dir",
        default=None,
        help="Optional temporary directory for file-backed vault and rendered CV artifacts.",
    )
    auto_int.add_argument(
        "--render-cv",
        action="store_true",
        help="Render genuine PDF and DOCX bytes using installed Typst/LibreOffice tools.",
    )
    auto_eval = auto_sub.add_parser(
        "evaluate",
        help="Evaluate pipeline eligibility and permitted action without executing mutations.",
    )
    auto_eval.add_argument(
        "--mode",
        default=PipelineMode.PREVIEW.value,
        help="Execution mode: preview, reconcile_only, approve, publish, or rollback.",
    )
    auto_eval.add_argument(
        "--now",
        required=True,
        help="Timezone-aware ISO-8601 UTC evaluation timestamp.",
    )
    auto_eval.add_argument(
        "--last-reconciled",
        default=None,
        help="Optional timezone-aware ISO-8601 timestamp of last successful full reconciliation.",
    )
    auto_eval.add_argument(
        "--trigger",
        default=TriggerType.WORKFLOW_DISPATCH.value,
        help="Trigger type: schedule, manual_preview, or workflow_dispatch.",
    )
    auto_eval.add_argument(
        "--run-id",
        default=None,
        help="Optional explicit run identifier (must match ^run_[a-zA-Z0-9_-]{3,64}$).",
    )
    auto_eval.add_argument(
        "--pending-continuation",
        action="store_true",
        help="Indicate a durable collection continuation is pending.",
    )
    auto_eval.add_argument(
        "--recovery-required",
        action="store_true",
        help="Indicate durable recovery_required is set.",
    )
    auto_eval.add_argument(
        "--pending-state",
        default=None,
        help="Optional pending release lifecycle state name.",
    )
    auto_eval.add_argument(
        "--has-last-verified",
        action="store_true",
        help="Indicate an authoritative last_verified_release_id exists.",
    )
    auto_eval.add_argument(
        "--for-production",
        action="store_true",
        help="Request production execution (unconditionally rejected until Phase 8).",
    )

    return parser


def _handle_automation(args: argparse.Namespace) -> tuple[str, int]:
    if args.automation_command == "demo":
        report = run_synthetic_pipeline_demo()
        return report.model_dump_json(indent=2), 0
    if args.automation_command == "integrated-demo":
        resolved_run_id = args.run_id if args.run_id is not None else "run_int_cli_001"
        if not resolved_run_id.startswith("run_"):
            raise InputValidationError("run_id must start with 'run_'.")
        work_dir = Path(args.work_dir) if args.work_dir else None
        report = run_integrated_synthetic_pipeline(
            run_id=resolved_run_id,
            work_dir=work_dir,
            render_cv_artifacts=bool(args.render_cv),
        )
        return report.model_dump_json(indent=2), 0 if report.status == "completed" else 2
    if args.automation_command != "evaluate":
        raise InputValidationError("Unsupported automation subcommand.")
    try:
        mode = PipelineMode(args.mode)
    except ValueError as exc:
        raise InputValidationError(f"Unsupported automation mode: '{args.mode}'.") from exc
    try:
        trigger = TriggerType(args.trigger)
    except ValueError as exc:
        raise InputValidationError(f"Unsupported trigger type: '{args.trigger}'.") from exc
    pending_state: ReleaseState | None = None
    if args.pending_state:
        try:
            pending_state = ReleaseState(args.pending_state)
        except ValueError as exc:
            raise InputValidationError(
                f"Unsupported pending release state: '{args.pending_state}'."
            ) from exc
    now_dt = _parse_iso_datetime(args.now, "now")
    last_dt = (
        _parse_iso_datetime(args.last_reconciled, "last_reconciled")
        if args.last_reconciled
        else None
    )
    cp = SynchronisationCheckpoint(last_successful_full_reconciliation=last_dt)
    resolved_run_id = (
        args.run_id
        if args.run_id is not None
        else f"run_{now_dt.astimezone(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    )
    try:
        req = PipelineRequest(
            run_id=resolved_run_id,
            mode=mode,
            trigger=trigger,
            now=now_dt,
            for_production=bool(args.for_production),
        )
    except ValidationError as exc:
        raise InputValidationError(_redacted_validation_detail(exc, "automation request")) from exc
    elig = evaluate_pipeline_eligibility(
        request=req,
        checkpoint=cp,
        pending_continuation=bool(args.pending_continuation),
        recovery_required=bool(args.recovery_required),
        pending_release_state=pending_state,
        has_last_verified_release=bool(args.has_last_verified),
    )
    selected, reason = select_permitted_action(request=req, eligibility=elig)
    exit_code = 2 if selected == PipelineAction.BLOCKED else 0
    payload = json.dumps(
        {
            "run_id": elig.run_id,
            "mode": elig.mode.value,
            "trigger": elig.trigger.value,
            "evaluated_at": elig.scheduling.evaluated_at.isoformat(),
            "reconciliation_due": elig.scheduling.reconciliation_due,
            "elapsed_hours": elig.scheduling.elapsed_hours,
            "action": selected.value,
            "expensive_processing_required": elig.expensive_processing_required,
            "reason_code": reason,
            "production_publishing_enabled": False,
        },
        indent=2,
    )
    return payload, exit_code


def _handle_check_due(args: argparse.Namespace) -> str:
    if args.mode != ExecutionMode.CHECK_DUE.value:
        load_runtime_config({"mode": args.mode})
    mode_value = ExecutionMode.PREVIEW.value if args.preview else args.mode
    config = load_runtime_config(
        {
            "mode": mode_value,
            "reconciliation_interval_hours": args.interval_hours,
        }
    )

    if args.checkpoint_json and args.last_reconciled:
        raise InputValidationError(
            "Provide either '--checkpoint-json' or '--last-reconciled', not both."
        )

    if args.checkpoint_json:
        try:
            checkpoint = SynchronisationCheckpoint.model_validate_json(args.checkpoint_json)
        except ValidationError as exc:
            raise InputValidationError(_redacted_validation_detail(exc, "checkpoint JSON")) from exc
    else:
        last_dt = (
            _parse_iso_datetime(args.last_reconciled, "last-reconciled")
            if args.last_reconciled is not None
            else None
        )
        try:
            checkpoint = SynchronisationCheckpoint(last_successful_full_reconciliation=last_dt)
        except ValidationError as exc:
            raise InputValidationError(
                _redacted_validation_detail(exc, "checkpoint timestamp")
            ) from exc

    now_dt = _parse_iso_datetime(args.now, "now")
    trigger = (
        TriggerType.MANUAL_PREVIEW
        if config.mode == ExecutionMode.PREVIEW or args.preview
        else TriggerType.SCHEDULE
    )
    result = evaluate_reconciliation_due(
        now=now_dt,
        checkpoint=checkpoint,
        interval_hours=config.reconciliation_interval_hours,
        trigger=trigger,
        run_id=args.run_id,
    )
    return result.model_dump_json(indent=2)


def _handle_knowledge(args: argparse.Namespace) -> str:
    sub = args.knowledge_command
    if sub is None:
        raise InputValidationError("Specify a knowledge subcommand: validate, inspect, demo.")

    if sub == "export-schemas":
        return json.dumps(export_json_schemas(), indent=2)

    if sub == "demo":
        snap = build_synthetic_demo_snapshot()
        restored = KnowledgeSnapshot.model_validate_json(snap.canonical_json())
        digest_before = restored.compute_digest()

        modified_projects = [
            p.model_copy(update={"privacy_tier": PrivacyClassification.PRIVATE})
            if p.id == "proj_telemetry"
            else p
            for p in restored.projects
        ]
        modified = restored.model_copy(update={"projects": modified_projects})
        digest_after = modified.compute_digest()
        diff = compare_snapshots(restored, modified, complete_inventory=True)
        public_proj = project_public_knowledge(
            restored,
            destination=PublicationDestination.PUBLIC_PORTFOLIO,
        )

        payload = {
            "status": "ok",
            "synthetic_demo": True,
            "entity_count": len(restored.all_entities_by_id()),
            "digest_before": digest_before,
            "digest_after": digest_after,
            "digest_changed": digest_before != digest_after,
            "visibility_changes": diff.visibility_changes,
            "public_projection": public_proj.model_dump(mode="json"),
        }
        return json.dumps(payload, indent=2)

    storage = JsonFileKnowledgeStorage(Path(args.input))
    snap = storage.load()
    if sub == "validate":
        return json.dumps(
            {
                "status": "valid",
                "schema_version": snap.schema_version,
                "revision": snap.revision,
                "digest": snap.compute_digest(),
                "entity_count": len(snap.all_entities_by_id()),
            },
            indent=2,
        )

    if sub == "inspect":
        counts = {
            "profiles": len(snap.profiles),
            "repositories": len(snap.repositories),
            "projects": len(snap.projects),
            "skills": len(snap.skills),
            "certifications": len(snap.certifications),
            "educations": len(snap.educations),
            "evidence": len(snap.evidence),
            "claims": len(snap.claims),
            "approvals": len(snap.approvals),
        }
        return json.dumps(
            {
                "status": "ok",
                "schema_version": snap.schema_version,
                "revision": snap.revision,
                "digest": snap.compute_digest(),
                "entity_counts": counts,
            },
            indent=2,
        )

    raise InputValidationError(f"Unknown knowledge subcommand: '{sub}'.")


class _SyntheticDemoSandboxWorker:
    """Deterministic synthetic worker for CLI demo (never used for real documents)."""

    def process_document(
        self,
        staged_bytes: bytes,
        *,
        detected_format: CertificateDocumentFormat,
        policy: CertificateProcessingPolicy,
        deadline_monotonic: float,
    ) -> SandboxExtractionResult:
        del staged_bytes, detected_format, policy, deadline_monotonic
        text = (
            "Title: Synthetic Cloud Architecture Credential\n"
            "Issuer: Synthetic Cloud Institute\n"
            "Recipient: Synthetic Owner\n"
            "Issue Date: 2026-06-01\n"
            "Expiry Date: 2028-06-01\n"
            "Credential ID: SYN-CERT-001\n"
            "Verification URL: https://example.invalid/verify/SYN-CERT-001"
        )
        return SandboxExtractionResult(
            page_count=1,
            image_width=64,
            image_height=64,
            truncated=False,
            incomplete_pages=False,
            pages=[
                PageExtractionResult(
                    page_number=1,
                    method=PageExtractionMethod.OCR_IMAGE,
                    raw_text=text,
                    char_count=len(text),
                    mean_confidence=0.95,
                    word_count=len(text.split()),
                    low_confidence_words=0,
                )
            ],
        )


def _handle_certificates(args: argparse.Namespace) -> str:
    sub = getattr(args, "certificates_command", None)
    if sub != "demo":
        raise InputValidationError("Specify a certificates subcommand (e.g. 'demo').")

    with tempfile.TemporaryDirectory(prefix="careeros_cert_cli_") as tmp_dir_str:
        root_dir = Path(tmp_dir_str)
        img_path = root_dir / "synthetic_cert.png"
        buf = BytesIO()
        Image.new("RGB", (64, 64), color=(255, 255, 255)).save(buf, format="PNG")
        img_path.write_bytes(buf.getvalue())

        outcome = process_certificate_file(
            img_path,
            root_dir=root_dir,
            authorized_owner_names=["Synthetic Owner"],
            observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
            evaluation_date=date(2026, 12, 18),
            policy=CertificateProcessingPolicy(),
            sandbox_worker=_SyntheticDemoSandboxWorker(),
        )
        payload = {
            "status": "ok",
            "synthetic_demo": True,
            "processing_status": outcome.status.value,
            "lifecycle_status": outcome.lifecycle.status.value if outcome.lifecycle else None,
            "overall_confidence": (outcome.fields.overall_confidence if outcome.fields else None),
            "needs_review": outcome.fields.needs_review if outcome.fields else None,
            "certification_id": (
                outcome.certification_record.id if outcome.certification_record else None
            ),
            "evidence_privacy": (
                outcome.evidence_record.privacy_tier.value if outcome.evidence_record else None
            ),
        }
        return json.dumps(payload, indent=2)


def _handle_intelligence(args: argparse.Namespace) -> str:
    sub = getattr(args, "intelligence_command", None)
    if sub == "evaluate-demo":
        eval_res = run_cp5_ai_evaluation_harness()
        return json.dumps(
            {"status": "ok", "synthetic_demo": True, **eval_res.model_dump(mode="json")},
            indent=2,
        )
    if sub != "demo":
        raise InputValidationError(
            "Specify an intelligence subcommand (e.g. 'demo' or 'evaluate-demo')."
        )

    demo_snap = build_synthetic_disclosable_snapshot()

    result = run_grounded_intelligence(
        demo_snap,
        task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION,
    )
    req = build_disclosable_inference_request(
        demo_snap,
        task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION,
    )
    unsupported_probe = validate_grounded_response(
        InferenceResponse(
            candidates=[
                CandidateAssertion(
                    assertion_id="probe_bad",
                    kind="career_bullet",
                    text="Scaled to 999k users with 99.9% accuracy.",
                    evidence_ids=["ev_nonexistent_999"],
                )
            ],
            metadata=InferenceProviderMetadata(
                provider=ProviderKind.DETERMINISTIC,
                model="probe",
                prompt_version=req.prompt_version,
                output_schema_version=req.output_schema_version,
            ),
        ),
        request=req,
        snapshot=demo_snap,
        fingerprint=result.fingerprint,
    )

    evidence_ids = [eid for c in result.validated_claims for eid in c.evidence_ids]
    payload = {
        "status": "ok",
        "synthetic_demo": True,
        "provider": result.metadata.provider.value,
        "validated_count": len(result.validated_claims),
        "validated_evidence_ids": evidence_ids,
        "unsupported_probe_rejected": len(unsupported_probe.rejected_claims),
        "fingerprint": result.fingerprint,
        "provider_candidates_only": result.provider_candidates_only,
    }
    return json.dumps(payload, indent=2)


def _handle_ranking(args: argparse.Namespace) -> str:
    if args.ranking_command != "demo":
        raise InputValidationError("Provide a valid ranking subcommand (demo).")
    return json.dumps(run_synthetic_ranking_demo(), indent=2)


def _handle_learning(args: argparse.Namespace) -> str:
    if args.learning_command != "demo":
        raise InputValidationError("Provide a valid learning subcommand (demo).")
    return json.dumps(run_synthetic_learning_demo(), indent=2)


def _handle_cv(args: argparse.Namespace) -> str:
    if args.cv_command == "demo":
        return json.dumps(run_synthetic_cv_demo(), indent=2)
    if args.cv_command == "render-demo":
        result = run_synthetic_cv_render_demo(Path(args.output_dir))
        if result["status"] != "rendered":
            blockers = result.get("blockers")
            code = (
                str(blockers[0]) if isinstance(blockers, list) and blockers else "CV_RENDER_FAILED"
            )
            raise CareerOSError(
                f"Synthetic CV rendering failed ({code}).",
                code="CV_RENDER_FAILED",
            )
        return json.dumps(result, indent=2)
    raise InputValidationError("Provide a valid cv subcommand (demo, render-demo).")


def _handle_portfolio(args: argparse.Namespace) -> str:
    sub = args.portfolio_command
    if sub == "demo":
        return json.dumps(run_synthetic_portfolio_demo(), indent=2)
    if sub == "inspect":
        manifest = discover_portfolio_adapter(Path(args.repo_root))
        return json.dumps(manifest.model_dump(mode="json"), indent=2)
    if sub == "validate":
        content, digest = extract_portfolio_content(Path(args.repo_root))
        valid, errs = validate_portfolio_content(
            content,
            allowed_cv_download_path=args.allowed_cv_download_path,
        )
        return json.dumps(
            {"status": "valid" if valid else "invalid", "digest": digest, "errors": errs},
            indent=2,
        )
    raise InputValidationError("Provide a valid portfolio subcommand (demo, inspect, validate).")


def _handle_qa(args: argparse.Namespace) -> str:
    if args.qa_command == "demo":
        return json.dumps(run_synthetic_qa_demo(), indent=2)
    raise InputValidationError("Provide a valid qa subcommand (demo).")


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entry point returning POSIX exit code."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    _configure_logging(err)
    parser = _build_parser()

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            args = parser.parse_args(list(argv) if argv is not None else None)
        except SystemExit as exc:
            return int(exc.code) if isinstance(exc.code, int) else 2

    if args.command is None:
        parser.print_help(file=out)
        return 0

    try:
        if args.command == "check-due":
            payload = _handle_check_due(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "knowledge":
            payload = _handle_knowledge(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "certificates":
            payload = _handle_certificates(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "intelligence":
            payload = _handle_intelligence(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "ranking":
            payload = _handle_ranking(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "learning":
            payload = _handle_learning(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "cv":
            payload = _handle_cv(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "portfolio":
            payload = _handle_portfolio(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "qa":
            payload = _handle_qa(args)
            out.write(f"{payload}\n")
            return 0
        if args.command == "automation":
            payload, exit_code = _handle_automation(args)
            out.write(f"{payload}\n")
            return exit_code
    except CareerOSError as exc:
        logger.error("%s: %s", exc.code, exc.message)
        error_payload = json.dumps(
            {
                "status": "error",
                "error_code": exc.code,
                "error_message": exc.message,
            },
            indent=2,
        )
        out.write(f"{error_payload}\n")
        return 2
    except Exception:
        logger.error("Unexpected failure during CLI execution.")
        error_payload = json.dumps(
            {
                "status": "error",
                "error_code": "EXECUTION_ERROR",
                "error_message": "Unexpected execution failure.",
            },
            indent=2,
        )
        out.write(f"{error_payload}\n")
        return 1

    return 2
