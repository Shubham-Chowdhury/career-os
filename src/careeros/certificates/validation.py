"""Fail-closed immutable document acquisition and quarantine validation."""

from __future__ import annotations

import hashlib
from pathlib import Path

from careeros.certificates.models import (
    CertificateDocumentFormat,
    CertificateProcessingPolicy,
    ValidatedCertificateInput,
)
from careeros.errors import CertificateQuarantineError

_PDF_MAGIC = b"%PDF-"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"

_EXTENSION_TO_FORMAT: dict[str, CertificateDocumentFormat] = {
    ".pdf": CertificateDocumentFormat.PDF,
    ".png": CertificateDocumentFormat.PNG,
    ".jpg": CertificateDocumentFormat.JPEG,
    ".jpeg": CertificateDocumentFormat.JPEG,
}

_READ_CHUNK_BYTES = 65_536


def compute_sha256_bytes(data: bytes) -> str:
    """Compute prefixed lowercase hexadecimal SHA-256 digest of raw bytes."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def detect_magic_format(data: bytes) -> CertificateDocumentFormat | None:
    """Identify supported document format solely from leading magic bytes."""
    if data.startswith(_PDF_MAGIC):
        return CertificateDocumentFormat.PDF
    if data.startswith(_PNG_MAGIC):
        return CertificateDocumentFormat.PNG
    if data.startswith(_JPEG_MAGIC):
        return CertificateDocumentFormat.JPEG
    return None


def _ensure_safe_original_path(file_path: Path, root_dir: Path) -> tuple[Path, str]:
    """Validate original path components (before resolve) against symlinks and traversal."""
    if not root_dir.exists() or not root_dir.is_dir() or root_dir.is_symlink():
        raise CertificateQuarantineError(
            "Certificate root directory is invalid or a symlink.",
            code="INVALID_ROOT_DIR",
        )
    if file_path.is_symlink():
        raise CertificateQuarantineError(
            "Symlink certificate inputs are rejected.",
            code="SYMLINK_REJECTED",
        )

    # Check every original component up to root_dir before resolving
    resolved_root = root_dir.resolve()
    candidate = file_path if file_path.is_absolute() else (root_dir / file_path)
    for parent in [candidate, *candidate.parents]:
        if parent.name in {".git", ".gitmodules"}:
            raise CertificateQuarantineError(
                "Git metadata or submodule paths are rejected.",
                code="GIT_PATH_REJECTED",
            )
        if parent.is_symlink():
            raise CertificateQuarantineError(
                "Symlink component in certificate path is rejected.",
                code="SYMLINK_REJECTED",
            )
        if parent == root_dir or parent == resolved_root:
            break

    try:
        resolved_file = candidate.resolve(strict=True)
    except OSError as exc:
        raise CertificateQuarantineError(
            "Certificate input path could not be resolved.",
            code="UNRESOLVED_PATH",
        ) from exc

    try:
        rel = resolved_file.relative_to(resolved_root)
    except ValueError as exc:
        raise CertificateQuarantineError(
            "Certificate input escapes approved root directory.",
            code="PATH_TRAVERSAL_REJECTED",
        ) from exc

    for part in rel.parts:
        if part in {".git", ".gitmodules"}:
            raise CertificateQuarantineError(
                "Git metadata or submodule paths are rejected.",
                code="GIT_PATH_REJECTED",
            )

    if not resolved_file.is_file():
        raise CertificateQuarantineError(
            "Certificate input must be a regular file.",
            code="NOT_A_FILE",
        )

    return resolved_file, rel.as_posix()


def _read_bounded_bytes(resolved_file: Path, max_bytes: int) -> bytes:
    """Read file bytes incrementally with a strict upper bound to prevent OOM on growing files."""
    chunks: list[bytes] = []
    total = 0
    try:
        with resolved_file.open("rb") as handle:
            while True:
                to_read = min(_READ_CHUNK_BYTES, (max_bytes + 1) - total)
                chunk = handle.read(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > max_bytes:
                    raise CertificateQuarantineError(
                        "Certificate file exceeds maximum byte size.",
                        code="FILE_SIZE_LIMIT_EXCEEDED",
                    )
    except CertificateQuarantineError:
        raise
    except OSError as exc:
        raise CertificateQuarantineError(
            "Certificate file could not be read safely.",
            code="UNREADABLE_FILE",
        ) from exc
    return b"".join(chunks)


def acquire_immutable_certificate_input(
    file_path: Path,
    *,
    root_dir: Path,
    policy: CertificateProcessingPolicy | None = None,
    source_commit_sha: str | None = None,
    expected_digest: str | None = None,
) -> tuple[ValidatedCertificateInput, bytes]:
    """Acquire bounded immutable document bytes once and bind them to their SHA-256 digest."""
    active_policy = policy or CertificateProcessingPolicy()
    resolved_file, relative_path = _ensure_safe_original_path(file_path, root_dir)

    stat_size = resolved_file.stat().st_size
    if stat_size <= 0:
        raise CertificateQuarantineError(
            "Empty certificate file is quarantined.",
            code="EMPTY_FILE",
        )
    if stat_size > active_policy.max_document_bytes:
        raise CertificateQuarantineError(
            "Certificate file exceeds maximum byte size.",
            code="FILE_SIZE_LIMIT_EXCEEDED",
        )

    data = _read_bounded_bytes(resolved_file, active_policy.max_document_bytes)
    if len(data) == 0:
        raise CertificateQuarantineError(
            "Empty certificate file is quarantined.",
            code="EMPTY_FILE",
        )
    if len(data) != stat_size:
        raise CertificateQuarantineError(
            "Certificate file size changed during read.",
            code="CONCURRENT_FILE_MODIFICATION",
        )

    sha256_digest = compute_sha256_bytes(data)
    if expected_digest is not None and sha256_digest != expected_digest:
        raise CertificateQuarantineError(
            "Certificate digest does not match expected immutable source digest.",
            code="DIGEST_MISMATCH",
        )

    detected_format = detect_magic_format(data)
    if detected_format is None:
        raise CertificateQuarantineError(
            "Unsupported or unrecognised certificate file header.",
            code="UNSUPPORTED_MAGIC_BYTES",
        )

    ext_format = _EXTENSION_TO_FORMAT.get(file_path.suffix.lower())
    if ext_format is None:
        raise CertificateQuarantineError(
            "Unsupported certificate file extension.",
            code="UNSUPPORTED_EXTENSION",
        )
    if ext_format != detected_format:
        raise CertificateQuarantineError(
            "Certificate file extension does not match magic bytes.",
            code="FORMAT_MISMATCH",
        )

    provenance_incomplete = source_commit_sha is None
    provenance_note = (
        "source_commit_sha unavailable; provenance incomplete"
        if provenance_incomplete
        else None
    )

    validated = ValidatedCertificateInput(
        relative_path=relative_path,
        detected_format=detected_format,
        size_bytes=len(data),
        sha256_digest=sha256_digest,
        source_commit_sha=source_commit_sha,
        provenance_incomplete=provenance_incomplete,
        provenance_note=provenance_note,
    )
    return validated, data


def validate_certificate_file(
    file_path: Path,
    *,
    root_dir: Path,
    policy: CertificateProcessingPolicy | None = None,
) -> ValidatedCertificateInput:
    """Validate certificate file containment, magic bytes, and bounded size."""
    validated, _ = acquire_immutable_certificate_input(
        file_path,
        root_dir=root_dir,
        policy=policy,
    )
    return validated
