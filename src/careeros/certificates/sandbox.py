"""Isolated container sandbox worker for untrusted certificate document processing."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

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

            wait_budget = max(0.1, deadline_monotonic - time.monotonic())
            try:
                rc = proc.wait(timeout=wait_budget)
            except subprocess.TimeoutExpired as exc:
                _kill_proc_group(proc)
                proc.wait()
                t_out.join(timeout=1.0)
                t_err.join(timeout=1.0)
                raise CertificateProcessingError(
                    "Isolated document container exceeded wall-clock deadline.",
                    code="DOCUMENT_OCR_TIMEOUT",
                ) from exc

            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
            if overflow.is_set():
                raise CertificateProcessingError(
                    "Isolated document container exceeded stdio output limit.",
                    code="WORKER_OUTPUT_LIMIT",
                )

            result_path = out_dir / "result.json"
            if not result_path.exists() or result_path.is_symlink():
                raise CertificateProcessingError(
                    f"Isolated worker exited ({rc}) without valid output.",
                    code="WORKER_NO_OUTPUT",
                )
            if result_path.stat().st_size > _MAX_RESULT_JSON_BYTES:
                raise CertificateProcessingError(
                    "Isolated worker output JSON exceeded size limit.",
                    code="WORKER_OUTPUT_LIMIT",
                )

            try:
                raw_result = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CertificateProcessingError(
                    "Isolated worker produced unreadable output.",
                    code="WORKER_INVALID_OUTPUT",
                ) from exc

            status = raw_result.get("status")
            if status == "quarantined":
                code = str(raw_result.get("code", "MALFORMED_DOCUMENT"))
                raise CertificateQuarantineError(
                    f"Quarantined by isolated worker ({code}).",
                    code=code,
                )
            if status != "ok":
                code = str(raw_result.get("code", "WORKER_FAILED"))
                raise CertificateProcessingError(
                    f"Isolated worker failed ({code}).",
                    code=code,
                )

            pages = [
                PageExtractionResult(
                    page_number=int(p["page_number"]),
                    method=PageExtractionMethod(str(p["method"])),
                    raw_text=str(p["raw_text"]),
                    char_count=int(p["char_count"]),
                    mean_confidence=float(p["mean_confidence"]),
                    word_count=int(p["word_count"]),
                    low_confidence_words=int(p["low_confidence_words"]),
                )
                for p in raw_result.get("pages", [])
            ]
            return SandboxExtractionResult(
                page_count=int(raw_result["page_count"]),
                image_width=(
                    int(raw_result["image_width"])
                    if raw_result.get("image_width") is not None
                    else None
                ),
                image_height=(
                    int(raw_result["image_height"])
                    if raw_result.get("image_height") is not None
                    else None
                ),
                pages=pages,
                truncated=bool(raw_result.get("truncated", False)),
                incomplete_pages=bool(raw_result.get("incomplete_pages", False)),
            )
