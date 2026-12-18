"""Command-line entry point for CareerOS foundation.

Security note: Real private records, personal contact details, and secrets
must NEVER be passed as command-line arguments. Future private data ingestion
uses controlled storage interfaces.
"""

import argparse
import contextlib
import json
import logging
import sys
from collections.abc import Sequence
from datetime import datetime
from typing import TextIO

from pydantic import ValidationError

from careeros import __version__
from careeros.config import ExecutionMode, load_runtime_config
from careeros.errors import CareerOSError, InputValidationError
from careeros.models.checkpoint import SynchronisationCheckpoint
from careeros.models.common import DEFAULT_RECONCILIATION_INTERVAL_HOURS
from careeros.models.run import TriggerType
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
        description="CareerOS cloud-native career intelligence CLI (Phase 2 foundation).",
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
        help="Execution mode (Phase 2 supports 'check_due' and 'preview').",
    )
    check_due.add_argument(
        "--run-id",
        default=None,
        help="Optional explicit run identifier (e.g. run_ci_smoke_001).",
    )
    return parser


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
