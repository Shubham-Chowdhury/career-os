"""Isolated container sandbox worker with bounded stdout IPC and fail-closed cleanup."""

from __future__ import annotations

import json
import math
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    model_validator,
)

from careeros.certificates.models import (
    CertificateDocumentFormat,
    CertificateProcessingPolicy,
    PageExtractionMethod,
    PageExtractionResult,
)
from careeros.errors import CertificateProcessingError, CertificateQuarantineError

DEFAULT_WORKER_IMAGE = "careeros-cert-worker:ci"
_MAX_RESULT_JSON_BYTES = 1_048_576
_MAX_CONTAINER_STDERR_BYTES = 16_384
_CLEANUP_TIMEOUT_SECONDS = 10.0
_CLEANUP_MAX_ATTEMPTS = 3
_CLEANUP_RETRY_BACKOFF_SECONDS = 0.2
_AMBIGUOUS_CREATE_RECONCILE_SECONDS = 3.0
_AMBIGUOUS_CREATE_POLL_INTERVAL_SECONDS = 0.25
_AMBIGUOUS_CREATE_CONFIRM_ABSENT_COUNT = 2

_QUARANTINE_CODES = frozenset(
    {
        "ENCRYPTED_PDF",
        "MALFORMED_PDF",
        "EMPTY_PDF",
        "PDF_PAGE_LIMIT_EXCEEDED",
        "MALFORMED_IMAGE",
        "DECOMPRESSION_BOMB_REJECTED",
        "INVALID_IMAGE_DIMENSIONS",
        "IMAGE_PIXEL_LIMIT_EXCEEDED",
        "IMAGE_DIMENSION_LIMIT_EXCEEDED",
    }
)
_ALLOWED_WORKER_ERROR_CODES = _QUARANTINE_CODES | frozenset(
    {
        "OCR_BINARY_MISSING",
        "OCR_EXECUTION_FAILED",
        "PDF_RENDERER_MISSING",
        "PDF_RENDER_FAILED",
        "PDF_RENDER_EMPTY",
        "RENDERED_DIMENSION_EXCEEDED",
        "WORKER_TIMEOUT",
        "WORKER_RESOURCE_LIMIT",
        "OUTPUT_SIZE_EXCEEDED",
        "WORKER_RUNTIME_ERROR",
        "WORKER_FAILED",
    }
)


class _WorkerPagePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    page_number: StrictInt = Field(ge=1)
    method: PageExtractionMethod
    raw_text: StrictStr = Field(default="", max_length=50_000)
    char_count: StrictInt = Field(ge=0)
    mean_confidence: StrictFloat = Field(ge=0.0, le=1.0)
    word_count: StrictInt = Field(ge=0)
    low_confidence_words: StrictInt = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _check_finite_and_len(self) -> _WorkerPagePayload:
        if not math.isfinite(self.mean_confidence):
            raise ValueError("mean_confidence must be finite.")
        if self.char_count != len(self.raw_text):
            raise ValueError("char_count must match raw_text length.")
        return self


class _WorkerResultPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "quarantined", "error"]
    code: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    page_count: StrictInt | None = Field(default=None, ge=1)
    image_width: StrictInt | None = Field(default=None, ge=1)
    image_height: StrictInt | None = Field(default=None, ge=1)
    truncated: StrictBool = False
    incomplete_pages: StrictBool = False
    pages: list[_WorkerPagePayload] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class SandboxExtractionResult:
    """Validated extraction output returned by an isolated document worker."""

    page_count: int
    image_width: int | None
    image_height: int | None
    pages: list[PageExtractionResult]
    truncated: bool
    incomplete_pages: bool


class DocumentSandboxWorker(Protocol):
    """Protocol for isolated document parsing, rendering, and OCR workers."""

    def process_document(
        self,
        staged_bytes: bytes,
        *,
        detected_format: CertificateDocumentFormat,
        policy: CertificateProcessingPolicy,
        deadline_monotonic: float,
    ) -> SandboxExtractionResult:
        """Process immutable document bytes inside an isolated worker boundary."""


def _kill_proc_group(proc: subprocess.Popen[bytes]) -> None:
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if killpg is not None and sigkill is not None:
        try:
            killpg(proc.pid, sigkill)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    proc.kill()


def _remove_and_inspect_container(docker_bin: str, container_name: str) -> bool:
    """Issue `rm -f` on owned container and return True iff `inspect` confirms absence."""
    try:
        subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=_CLEANUP_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CertificateProcessingError(
            "Worker container cleanup failed.",
            code="CONTAINER_CLEANUP_FAILED",
        ) from None

    try:
        inspect = subprocess.run(
            [
                docker_bin,
                "inspect",
                "-f",
                "{{.State.Status}}|{{.State.Running}}",
                container_name,
            ],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=_CLEANUP_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CertificateProcessingError(
            "Worker container cleanup verification failed.",
            code="CONTAINER_CLEANUP_FAILED",
        ) from None

    if inspect.returncode != 0:
        stderr_low = inspect.stderr.lower()
        if "no such container" in stderr_low or "no such object" in stderr_low:
            return True
        raise CertificateProcessingError(
            "Worker container absence could not be verified.",
            code="CONTAINER_CLEANUP_FAILED",
        )
    return False


def _cleanup_container(
    docker_bin: str,
    container_name: str,
    *,
    ambiguous_create: bool = False,
) -> None:
    """Idempotently remove an owned worker container and confirm actual absence.

    When `ambiguous_create` is True (i.e. `docker create` timed out before returning),
    a single initial absence check is insufficient because the daemon may finish creating
    the container asynchronously. Reconcile inside a bounded control-plane window and
    require consecutive absence confirmations before returning.
    """
    if ambiguous_create:
        deadline = time.monotonic() + _AMBIGUOUS_CREATE_RECONCILE_SECONDS
        consecutive_absent = 0
        while True:
            if _remove_and_inspect_container(docker_bin, container_name):
                consecutive_absent += 1
                if consecutive_absent >= _AMBIGUOUS_CREATE_CONFIRM_ABSENT_COUNT:
                    return
            else:
                consecutive_absent = 0
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CertificateProcessingError(
                    "Ambiguous container creation could not be confirmed cleaned up.",
                    code="CONTAINER_CLEANUP_FAILED",
                )
            time.sleep(min(_AMBIGUOUS_CREATE_POLL_INTERVAL_SECONDS, remaining))

    for attempt in range(_CLEANUP_MAX_ATTEMPTS):
        if _remove_and_inspect_container(docker_bin, container_name):
            return

        # Container still exists (exited or running); bounded retry before failing closed
        if attempt + 1 < _CLEANUP_MAX_ATTEMPTS:
            time.sleep(_CLEANUP_RETRY_BACKOFF_SECONDS * (attempt + 1))

    raise CertificateProcessingError(
        "Worker container could not be confirmed removed.",
        code="CONTAINER_CLEANUP_FAILED",
    )


def parse_bounded_worker_stdout(raw_bytes: bytes) -> dict[str, Any]:
    """Decode and strictly parse a single JSON object from bounded container stdout."""
    if len(raw_bytes) > _MAX_RESULT_JSON_BYTES:
        raise CertificateProcessingError(
            "Isolated worker stdout exceeded size limit.",
            code="WORKER_OUTPUT_LIMIT",
        )
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise CertificateProcessingError(
            "Isolated worker produced invalid UTF-8 output.",
            code="WORKER_INVALID_OUTPUT",
        ) from None

    stripped = text.strip()
    if not stripped:
        raise CertificateProcessingError(
            "Isolated worker exited without JSON output.",
            code="WORKER_NO_OUTPUT",
        )

    def _reject_nonfinite(constant: str) -> Any:
        raise ValueError(f"Invalid JSON numeric constant: {constant}")

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("Duplicate JSON key detected.")
            obj[k] = v
        return obj

    decoder = json.JSONDecoder(
        parse_constant=_reject_nonfinite,
        object_pairs_hook=_reject_duplicate_keys,
    )
    try:
        parsed, end_idx = decoder.raw_decode(stripped)
    except (json.JSONDecodeError, ValueError):
        raise CertificateProcessingError(
            "Isolated worker produced malformed JSON output.",
            code="WORKER_INVALID_OUTPUT",
        ) from None

    if end_idx != len(stripped):
        raise CertificateProcessingError(
            "Isolated worker produced trailing data or multiple JSON objects.",
            code="WORKER_INVALID_OUTPUT",
        )
    if not isinstance(parsed, dict):
        raise CertificateProcessingError(
            "Isolated worker output root must be a JSON object.",
            code="WORKER_INVALID_OUTPUT",
        )
    return parsed


def validate_worker_result_payload(
    raw_result: dict[str, Any],
    *,
    return_code: int,
    detected_format: CertificateDocumentFormat,
    policy: CertificateProcessingPolicy,
) -> SandboxExtractionResult:
    """Validate untrusted worker JSON strictly against policy bounds and exit status."""
    try:
        payload = _WorkerResultPayload.model_validate(raw_result)
    except ValidationError:
        raise CertificateProcessingError(
            "Isolated worker output failed schema validation.",
            code="WORKER_INVALID_OUTPUT",
        ) from None

    if payload.status == "quarantined":
        if payload.pages or payload.code not in _QUARANTINE_CODES:
            raise CertificateProcessingError(
                "Isolated worker returned invalid quarantine payload.",
                code="WORKER_INVALID_OUTPUT",
            )
        raise CertificateQuarantineError(
            f"Quarantined by isolated worker ({payload.code}).",
            code=payload.code,
        )

    if payload.status == "error":
        if payload.pages or payload.code not in _ALLOWED_WORKER_ERROR_CODES:
            raise CertificateProcessingError(
                "Isolated worker returned invalid error payload.",
                code="WORKER_INVALID_OUTPUT",
            )
        raise CertificateProcessingError(
            f"Isolated worker failed ({payload.code}).",
            code=payload.code,
        )

    if return_code != 0 or payload.code is not None or payload.page_count is None:
        raise CertificateProcessingError(
            "Isolated worker reported inconsistent success state.",
            code="WORKER_INVALID_OUTPUT",
        )

    max_pages = 1 if detected_format != CertificateDocumentFormat.PDF else policy.max_pages_per_pdf
    if payload.page_count > max_pages or len(payload.pages) > payload.page_count:
        raise CertificateProcessingError(
            "Isolated worker page counts exceed policy limits.",
            code="WORKER_INVALID_OUTPUT",
        )

    seen_pages: set[int] = set()
    total_chars = 0
    pages_out: list[PageExtractionResult] = []
    for p in payload.pages:
        if p.page_number in seen_pages or p.page_number > payload.page_count:
            raise CertificateProcessingError(
                "Isolated worker returned duplicate or out-of-range page numbers.",
                code="WORKER_INVALID_OUTPUT",
            )
        seen_pages.add(p.page_number)
        total_chars += len(p.raw_text)
        if total_chars > policy.max_extracted_chars_per_document:
            raise CertificateProcessingError(
                "Isolated worker extracted text exceeds policy character limit.",
                code="WORKER_INVALID_OUTPUT",
            )
        pages_out.append(
            PageExtractionResult(
                page_number=p.page_number,
                method=p.method,
                raw_text=p.raw_text,
                char_count=p.char_count,
                mean_confidence=p.mean_confidence,
                word_count=p.word_count,
                low_confidence_words=p.low_confidence_words,
            )
        )

    return SandboxExtractionResult(
        page_count=payload.page_count,
        image_width=payload.image_width,
        image_height=payload.image_height,
        pages=pages_out,
        truncated=payload.truncated,
        incomplete_pages=payload.incomplete_pages,
    )


class DockerContainerSandboxWorker:
    """Runs untrusted PDF/image parsing and OCR inside a locked-down Docker container."""

    def __init__(
        self,
        *,
        image_name: str = DEFAULT_WORKER_IMAGE,
        docker_executable: str | None = None,
        language: str = "eng",
        memory_limit: str = "512m",
        cpu_limit: str = "1.0",
        pids_limit: int = 64,
    ) -> None:
        if not language.isalpha() or len(language) > 10:
            raise CertificateProcessingError(
                "Invalid OCR language code.",
                code="INVALID_OCR_LANGUAGE",
            )
        self._image_name = image_name
        self._docker_executable = docker_executable
        self._language = language
        self._memory_limit = memory_limit
        self._cpu_limit = cpu_limit
        self._pids_limit = pids_limit

    def _verify_isolation_available(self) -> str:
        docker_bin = self._docker_executable or shutil.which("docker")
        if not docker_bin:
            raise CertificateProcessingError(
                "Isolated Docker runtime is unavailable.",
                code="ISOLATION_UNAVAILABLE",
            )
        try:
            inspect = subprocess.run(
                [docker_bin, "image", "inspect", self._image_name],
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise CertificateProcessingError(
                "Isolated Docker worker image check failed.",
                code="ISOLATION_UNAVAILABLE",
            ) from None

        if inspect.returncode != 0:
            raise CertificateProcessingError(
                "Isolated Docker worker image is not built.",
                code="ISOLATION_UNAVAILABLE",
            )
        return docker_bin

    def process_document(
        self,
        staged_bytes: bytes,
        *,
        detected_format: CertificateDocumentFormat,
        policy: CertificateProcessingPolicy,
        deadline_monotonic: float,
    ) -> SandboxExtractionResult:
        """Execute document parsing and OCR in a network-disabled, read-only container."""
        docker_bin = self._verify_isolation_available()
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0:
            raise CertificateProcessingError(
                "Processing deadline expired before container launch.",
                code="DOCUMENT_OCR_TIMEOUT",
            )

        container_name = f"careeros-cert-{uuid.uuid4().hex[:12]}"
        with tempfile.TemporaryDirectory(prefix="careeros_sandbox_") as base_tmp:
            in_dir = Path(base_tmp) / "input"
            in_dir.mkdir(mode=0o755)

            doc_file = in_dir / f"document.{detected_format.value}"
            doc_file.write_bytes(staged_bytes)
            os.chmod(doc_file, 0o444)

            req_payload = {
                "detected_format": detected_format.value,
                "max_pages_per_pdf": policy.max_pages_per_pdf,
                "max_image_pixels": policy.max_image_pixels,
                "max_rendered_width": policy.max_rendered_width,
                "max_rendered_height": policy.max_rendered_height,
                "sparse_page_min_chars": policy.sparse_page_min_chars,
                "render_dpi": policy.render_dpi,
                "max_extracted_chars_per_document": policy.max_extracted_chars_per_document,
                "ocr_timeout_per_page_seconds": policy.ocr_timeout_per_page_seconds,
                "ocr_timeout_per_document_seconds": min(
                    policy.ocr_timeout_per_document_seconds,
                    remaining,
                ),
                "language": self._language,
            }
            req_file = in_dir / "request.json"
            req_file.write_text(json.dumps(req_payload), encoding="utf-8")
            os.chmod(req_file, 0o444)

            create_cmd = [
                docker_bin,
                "create",
                "--init",
                "--name",
                container_name,
                "--log-driver=none",
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user=65534:65534",
                f"--memory={self._memory_limit}",
                f"--memory-swap={self._memory_limit}",
                f"--cpus={self._cpu_limit}",
                f"--pids-limit={self._pids_limit}",
                "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
                "-e",
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "-e",
                "LC_ALL=C.UTF-8",
                "-e",
                "LANG=C.UTF-8",
                "-v",
                f"{in_dir}:/input:ro",
                self._image_name,
            ]

            docker_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
            create_ambiguous = False
            # Always clean up the owned container (even if create times out ambiguously)
            try:
                create_budget = max(0.1, deadline_monotonic - time.monotonic())
                try:
                    create_res = subprocess.run(
                        create_cmd,
                        shell=False,
                        env=docker_env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=create_budget,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    create_ambiguous = True
                    raise CertificateProcessingError(
                        "Isolated document container creation exceeded deadline.",
                        code="DOCUMENT_OCR_TIMEOUT",
                    ) from None
                except OSError:
                    raise CertificateProcessingError(
                        "Failed to invoke Docker runtime for container creation.",
                        code="ISOLATION_UNAVAILABLE",
                    ) from None

                if create_res.returncode != 0:
                    raise CertificateProcessingError(
                        "Isolated document container creation failed.",
                        code="WORKER_FAILED",
                    )

                remaining_before_start = deadline_monotonic - time.monotonic()
                if remaining_before_start <= 0:
                    raise CertificateProcessingError(
                        "Processing deadline expired before container start.",
                        code="DOCUMENT_OCR_TIMEOUT",
                    )

                start_cmd = [docker_bin, "start", "-a", container_name]
                proc = subprocess.Popen(
                    start_cmd,
                    shell=False,
                    env=docker_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=(os.name != "nt"),
                )

                out_chunks: list[bytes] = []
                overflow = threading.Event()
                drain_error = threading.Event()

                def _drain(stream: Any, max_bytes: int, collect: bool) -> None:
                    total = 0
                    try:
                        while True:
                            chunk = stream.read(4096)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > max_bytes:
                                overflow.set()
                                _kill_proc_group(proc)
                                break
                            if collect:
                                out_chunks.append(chunk)
                    except OSError:
                        drain_error.set()

                t_out = threading.Thread(
                    target=_drain,
                    args=(proc.stdout, _MAX_RESULT_JSON_BYTES, True),
                    daemon=True,
                )
                t_err = threading.Thread(
                    target=_drain,
                    args=(proc.stderr, _MAX_CONTAINER_STDERR_BYTES, False),
                    daemon=True,
                )
                t_out.start()
                t_err.start()

                try:
                    wait_budget = max(0.1, deadline_monotonic - time.monotonic())
                    try:
                        rc = proc.wait(timeout=wait_budget)
                    except subprocess.TimeoutExpired:
                        _kill_proc_group(proc)
                        proc.wait(timeout=5.0)
                        raise CertificateProcessingError(
                            "Isolated document container exceeded wall-clock deadline.",
                            code="DOCUMENT_OCR_TIMEOUT",
                        ) from None

                    t_out.join(timeout=1.0)
                    t_err.join(timeout=1.0)
                    if overflow.is_set():
                        raise CertificateProcessingError(
                            "Isolated document container exceeded stdio output limit.",
                            code="WORKER_OUTPUT_LIMIT",
                        )
                    if drain_error.is_set():
                        raise CertificateProcessingError(
                            "Isolated document container stdio stream failed.",
                            code="WORKER_INVALID_OUTPUT",
                        )
                finally:
                    for stream in (proc.stdout, proc.stderr):
                        if stream is not None:
                            try:
                                stream.close()
                            except OSError:
                                pass
                    t_out.join(timeout=1.0)
                    t_err.join(timeout=1.0)
            finally:
                _cleanup_container(
                    docker_bin,
                    container_name,
                    ambiguous_create=create_ambiguous,
                )

            raw_result = parse_bounded_worker_stdout(b"".join(out_chunks))
            return validate_worker_result_payload(
                raw_result,
                return_code=rc,
                detected_format=detected_format,
                policy=policy,
            )
