"""Isolated container sandbox worker with strict lifecycle and JSON validation."""

from __future__ import annotations

import json
import math
import os
import shutil
import stat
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
_MAX_CONTAINER_STDIO_BYTES = 65_536
_MAX_RESULT_JSON_BYTES = 1_048_576
_CLEANUP_TIMEOUT_SECONDS = 10.0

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
    sigkill = getattr(os, "SIGKILL", None)
    if killpg is not None and sigkill is not None:
        try:
            killpg(proc.pid, sigkill)
            return
        except (ProcessLookupError, OSError):
            pass
    proc.kill()


def _cleanup_container(docker_bin: str, container_name: str) -> None:
    """Idempotently force-remove a specific worker container and confirm it is not running."""
    try:
        subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_CLEANUP_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CertificateProcessingError(
            "Worker container cleanup failed.",
            code="CONTAINER_CLEANUP_FAILED",
        ) from exc

    try:
        check = subprocess.run(
            [docker_bin, "inspect", "-f", "{{.State.Running}}", container_name],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=_CLEANUP_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CertificateProcessingError(
            "Worker container cleanup verification failed.",
            code="CONTAINER_CLEANUP_FAILED",
        ) from exc

    if check.returncode == 0 and check.stdout.strip().lower() == "true":
        raise CertificateProcessingError(
            "Worker container remained running after cleanup.",
            code="CONTAINER_CLEANUP_FAILED",
        )


def _read_bounded_result_file(result_path: Path) -> dict[str, Any]:
    """Read and parse worker result JSON safely without following symlinks or special files."""
    try:
        st = os.lstat(result_path)
    except OSError as exc:
        raise CertificateProcessingError(
            "Isolated worker exited without a readable result file.",
            code="WORKER_NO_OUTPUT",
        ) from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CertificateProcessingError(
            "Isolated worker result path is not a regular file.",
            code="WORKER_INVALID_OUTPUT",
        )
    if st.st_size > _MAX_RESULT_JSON_BYTES:
        raise CertificateProcessingError(
            "Isolated worker output JSON exceeded size limit.",
            code="WORKER_OUTPUT_LIMIT",
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    chunks: list[bytes] = []
    total = 0
    try:
        fd = os.open(result_path, flags)
    except OSError as exc:
        raise CertificateProcessingError(
            "Isolated worker result file could not be opened safely.",
            code="WORKER_INVALID_OUTPUT",
        ) from exc

    try:
        with os.fdopen(fd, "rb") as handle:
            while True:
                chunk = handle.read(65_536)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_RESULT_JSON_BYTES:
                    raise CertificateProcessingError(
                        "Isolated worker output JSON exceeded size limit.",
                        code="WORKER_OUTPUT_LIMIT",
                    )
                chunks.append(chunk)
    except CertificateProcessingError:
        raise
    except OSError as exc:
        raise CertificateProcessingError(
            "Isolated worker result file could not be read.",
            code="WORKER_INVALID_OUTPUT",
        ) from exc

    try:
        text = b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CertificateProcessingError(
            "Isolated worker produced invalid UTF-8 output.",
            code="WORKER_INVALID_OUTPUT",
        ) from exc

    def _reject_nonfinite(constant: str) -> Any:
        raise ValueError(f"Invalid JSON numeric constant: {constant}")

    try:
        parsed = json.loads(text, parse_constant=_reject_nonfinite)
    except (json.JSONDecodeError, ValueError) as exc:
        raise CertificateProcessingError(
            "Isolated worker produced malformed JSON output.",
            code="WORKER_INVALID_OUTPUT",
        ) from exc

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
    except ValidationError as exc:
        raise CertificateProcessingError(
            "Isolated worker output failed schema validation.",
            code="WORKER_INVALID_OUTPUT",
        ) from exc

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

    # status == "ok"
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
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CertificateProcessingError(
                "Isolated Docker worker image check failed.",
                code="ISOLATION_UNAVAILABLE",
            ) from exc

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
            base_path = Path(base_tmp)
            in_dir = base_path / "input"
            out_dir = base_path / "output"
            in_dir.mkdir(mode=0o755)
            out_dir.mkdir(mode=0o777)
            os.chmod(out_dir, 0o777)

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

            cmd = [
                docker_bin,
                "run",
                "--rm",
                "--init",
                "--name",
                container_name,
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
                "-v",
                f"{out_dir}:/output:rw",
                self._image_name,
            ]

            proc = subprocess.Popen(
                cmd,
                shell=False,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=(os.name != "nt"),
            )

            overflow = threading.Event()

            def _drain(stream: Any) -> None:
                total = 0
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_CONTAINER_STDIO_BYTES:
                        overflow.set()
                        _kill_proc_group(proc)
                        break

            t_out = threading.Thread(target=_drain, args=(proc.stdout,), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr,), daemon=True)
            t_out.start()
            t_err.start()

            needs_cleanup = False
            try:
                wait_budget = max(0.1, deadline_monotonic - time.monotonic())
                try:
                    rc = proc.wait(timeout=wait_budget)
                except subprocess.TimeoutExpired as exc:
                    needs_cleanup = True
                    _kill_proc_group(proc)
                    proc.wait(timeout=5.0)
                    raise CertificateProcessingError(
                        "Isolated document container exceeded wall-clock deadline.",
                        code="DOCUMENT_OCR_TIMEOUT",
                    ) from exc

                if overflow.is_set():
                    needs_cleanup = True
                    raise CertificateProcessingError(
                        "Isolated document container exceeded stdio output limit.",
                        code="WORKER_OUTPUT_LIMIT",
                    )
            except BaseException:
                needs_cleanup = True
                raise
            finally:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                t_out.join(timeout=1.0)
                t_err.join(timeout=1.0)
                if needs_cleanup:
                    _cleanup_container(docker_bin, container_name)

            raw_result = _read_bounded_result_file(out_dir / "result.json")
            return validate_worker_result_payload(
                raw_result,
                return_code=rc,
                detected_format=detected_format,
                policy=policy,
            )
