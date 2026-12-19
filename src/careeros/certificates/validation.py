"""Fail-closed input validation and quarantine checks for certificate documents."""

from __future__ import annotations

import hashlib
import warnings
from io import BytesIO
from pathlib import Path

from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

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

_FORMAT_TO_PILLOW: dict[CertificateDocumentFormat, str] = {
    CertificateDocumentFormat.PNG: "PNG",
    CertificateDocumentFormat.JPEG: "JPEG",
}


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


def _ensure_safe_contained_path(file_path: Path, root_dir: Path) -> str:
    """Verify file_path is a non-symlink regular file strictly inside root_dir."""
    if not root_dir.exists() or not root_dir.is_dir():
        raise CertificateQuarantineError(
            "Certificate root directory is invalid.",
            code="INVALID_ROOT_DIR",
        )
    if file_path.is_symlink():
        raise CertificateQuarantineError(
            "Symlink certificate inputs are rejected.",
            code="SYMLINK_REJECTED",
        )
    resolved_root = root_dir.resolve()
    try:
        resolved_file = file_path.resolve(strict=True)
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

    # Reject symlinks anywhere along the relative path inside root_dir and .git/.gitmodules
    current = root_dir
    for part in rel.parts:
        if part in {".git", ".gitmodules"}:
            raise CertificateQuarantineError(
                "Git metadata or submodule paths are rejected.",
                code="GIT_PATH_REJECTED",
            )
        current = current / part
        if current.is_symlink():
            raise CertificateQuarantineError(
                "Symlink component in certificate path is rejected.",
                code="SYMLINK_REJECTED",
            )

    if not resolved_file.is_file():
        raise CertificateQuarantineError(
            "Certificate input must be a regular file.",
            code="NOT_A_FILE",
        )

    return rel.as_posix()


def _validate_pdf_bytes(data: bytes, policy: CertificateProcessingPolicy) -> int:
    try:
        with PdfReader(BytesIO(data), strict=False) as reader:
            if reader.is_encrypted:
                raise CertificateQuarantineError(
                    "Encrypted PDF certificates are quarantined.",
                    code="ENCRYPTED_PDF",
                )
            page_count = len(reader.pages)
    except CertificateQuarantineError:
        raise
    except (PdfReadError, OSError, ValueError, TypeError, KeyError, IndexError) as exc:
        raise CertificateQuarantineError(
            "Malformed or unreadable PDF certificate.",
            code="MALFORMED_PDF",
        ) from exc

    if page_count < 1:
        raise CertificateQuarantineError(
            "PDF certificate contains zero pages.",
            code="EMPTY_PDF",
        )
    if page_count > policy.max_pages_per_pdf:
        raise CertificateQuarantineError(
            f"PDF page count {page_count} exceeds limit of {policy.max_pages_per_pdf}.",
            code="PDF_PAGE_LIMIT_EXCEEDED",
        )
    return page_count


def _validate_image_bytes(
    data: bytes,
    detected_format: CertificateDocumentFormat,
    policy: CertificateProcessingPolicy,
) -> tuple[int, int]:
    pillow_format = _FORMAT_TO_PILLOW[detected_format]
    previous_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = policy.max_image_pixels
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(data), formats=[pillow_format]) as img:
                width, height = img.size
                img.verify()
            if width <= 0 or height <= 0:
                raise CertificateQuarantineError(
                    "Image dimensions must be positive.",
                    code="INVALID_IMAGE_DIMENSIONS",
                )
            if width * height > policy.max_image_pixels:
                raise CertificateQuarantineError(
                    "Image pixel count exceeds safety limit.",
                    code="IMAGE_PIXEL_LIMIT_EXCEEDED",
                )
            if width > policy.max_rendered_width or height > policy.max_rendered_height:
                raise CertificateQuarantineError(
                    "Image dimensions exceed configured maximum bounds.",
                    code="IMAGE_DIMENSION_LIMIT_EXCEEDED",
                )
            # Second pass decode check to ensure compressed payload is intact
            with Image.open(BytesIO(data), formats=[pillow_format]) as img_load:
                img_load.load()
            return width, height
    except CertificateQuarantineError:
        raise
    except (
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
    ) as exc:
        raise CertificateQuarantineError(
            "Image rejected by decompression bomb safeguard.",
            code="DECOMPRESSION_BOMB_REJECTED",
        ) from exc
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError) as exc:
        raise CertificateQuarantineError(
            "Malformed or unreadable image certificate.",
            code="MALFORMED_IMAGE",
        ) from exc
    finally:
        Image.MAX_IMAGE_PIXELS = previous_max_pixels


def validate_certificate_file(
    file_path: Path,
    *,
    root_dir: Path,
    policy: CertificateProcessingPolicy | None = None,
) -> ValidatedCertificateInput:
    """Validate certificate file containment, magic bytes, size, and structural bounds."""
    active_policy = policy or CertificateProcessingPolicy()
    relative_path = _ensure_safe_contained_path(file_path, root_dir)

    size_bytes = file_path.stat().st_size
    if size_bytes <= 0:
        raise CertificateQuarantineError(
            "Empty certificate file is quarantined.",
            code="EMPTY_FILE",
        )
    if size_bytes > active_policy.max_document_bytes:
        raise CertificateQuarantineError(
            "Certificate file exceeds maximum byte size.",
            code="FILE_SIZE_LIMIT_EXCEEDED",
        )

    data = file_path.read_bytes()
    if len(data) != size_bytes:
        raise CertificateQuarantineError(
            "Certificate file size changed during read.",
            code="CONCURRENT_FILE_MODIFICATION",
        )
    sha256_digest = compute_sha256_bytes(data)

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

    if detected_format == CertificateDocumentFormat.PDF:
        page_count = _validate_pdf_bytes(data, active_policy)
        return ValidatedCertificateInput(
            relative_path=relative_path,
            detected_format=detected_format,
            size_bytes=size_bytes,
            sha256_digest=sha256_digest,
            page_count=page_count,
        )

    width, height = _validate_image_bytes(data, detected_format, active_policy)
    return ValidatedCertificateInput(
        relative_path=relative_path,
        detected_format=detected_format,
        size_bytes=size_bytes,
        sha256_digest=sha256_digest,
        page_count=1,
        image_width=width,
        image_height=height,
    )
