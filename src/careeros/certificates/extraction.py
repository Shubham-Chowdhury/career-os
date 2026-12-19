"""Digital PDF text extraction and bounded Poppler/OCR page processing."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Protocol

from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from careeros.certificates.models import (
    CertificateDocumentFormat,
    CertificateProcessingPolicy,
    PageExtractionMethod,
    PageExtractionResult,
    ValidatedCertificateInput,
)
from careeros.certificates.ocr import OcrEngine, _terminate_process_group
from careeros.errors import CertificateProcessingError


class PdfRenderer(Protocol):
    """Protocol for rendering a single PDF page to a bounded PNG file."""

    def render_page(
        self,
        pdf_path: Path,
        *,
        page_number: int,
        output_dir: Path,
        dpi: int,
        max_width: int,
        max_height: int,
        timeout_seconds: float,
    ) -> Path:
        """Render 1-indexed page_number to PNG in output_dir and return its path."""


class PopplerPdfRenderer:
    """Offline Poppler pdftoppm wrapper with bounded resolution and timeouts."""

    def __init__(self, executable_path: str | None = None) -> None:
        self._executable_path = executable_path

    def _resolve_executable(self) -> str:
        resolved = self._executable_path or shutil.which("pdftoppm")
        if not resolved:
            raise CertificateProcessingError(
                "Poppler pdftoppm executable is not available in PATH.",
                code="PDF_RENDERER_MISSING",
            )
        return resolved

    def render_page(
        self,
        pdf_path: Path,
        *,
        page_number: int,
        output_dir: Path,
        dpi: int,
        max_width: int,
        max_height: int,
        timeout_seconds: float,
    ) -> Path:
        """Render one PDF page to a PNG image using pdftoppm with strict bounds."""
        executable = self._resolve_executable()
        scale_bound = min(max_width, max_height)
        prefix = output_dir / f"page_{page_number}"
        cmd = [
            executable,
            "-png",
            "-r",
            str(dpi),
            "-f",
            str(page_number),
            "-l",
            str(page_number),
            "-scale-to",
            str(scale_bound),
            str(pdf_path),
            str(prefix),
        ]
        proc = subprocess.Popen(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=(os.name != "nt"),
        )
        try:
            proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_group(proc)
            proc.communicate()
            raise CertificateProcessingError(
                "PDF page rendering exceeded wall-clock timeout.",
                code="PDF_RENDER_TIMEOUT",
            ) from exc

        if proc.returncode != 0:
            raise CertificateProcessingError(
                f"pdftoppm failed with exit code {proc.returncode}.",
                code="PDF_RENDER_FAILED",
            )

        candidates = sorted(output_dir.glob(f"page_{page_number}*.png"))
        if not candidates:
            raise CertificateProcessingError(
                "PDF page rendering produced no PNG output.",
                code="PDF_RENDER_EMPTY",
            )
        rendered_path = candidates[0]
        try:
            with Image.open(rendered_path, formats=["PNG"]) as img:
                width, height = img.size
        except (UnidentifiedImageError, OSError) as exc:
            raise CertificateProcessingError(
                "Rendered PDF page image could not be inspected.",
                code="PDF_RENDER_INVALID",
            ) from exc

        if width > max_width or height > max_height:
            raise CertificateProcessingError(
                "Rendered PDF page exceeded maximum image dimension bounds.",
                code="RENDERED_DIMENSION_EXCEEDED",
            )
        return rendered_path


def _normalize_whitespace(text: str) -> str:
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def _bound_text(text: str, remaining_chars: int) -> tuple[str, bool]:
    if remaining_chars <= 0:
        return "", True
    if len(text) <= remaining_chars:
        return text, False
    return text[:remaining_chars], True


def extract_document_pages(
    file_path: Path,
    validated: ValidatedCertificateInput,
    *,
    policy: CertificateProcessingPolicy,
    ocr_engine: OcrEngine,
    pdf_renderer: PdfRenderer | None = None,
) -> tuple[list[PageExtractionResult], list[str]]:
    """Extract text and confidence per page from a validated PDF or image certificate."""
    warnings: list[str] = []
    if validated.detected_format in {
        CertificateDocumentFormat.PNG,
        CertificateDocumentFormat.JPEG,
    }:
        ocr_out = ocr_engine.recognize_image(
            file_path,
            timeout_seconds=policy.ocr_timeout_per_page_seconds,
        )
        normalized = _normalize_whitespace(ocr_out.text)
        bounded_text, truncated = _bound_text(normalized, policy.max_extracted_chars_per_document)
        if truncated:
            warnings.append("Extracted text truncated to max_extracted_chars_per_document.")
        return (
            [
                PageExtractionResult(
                    page_number=1,
                    method=PageExtractionMethod.OCR_IMAGE,
                    raw_text=bounded_text,
                    char_count=len(bounded_text),
                    mean_confidence=ocr_out.mean_confidence,
                    word_count=ocr_out.word_count,
                    low_confidence_words=ocr_out.low_confidence_words,
                )
            ],
            warnings,
        )

    renderer = pdf_renderer or PopplerPdfRenderer()
    pages_out: list[PageExtractionResult] = []
    doc_start = time.monotonic()
    remaining_chars = policy.max_extracted_chars_per_document

    try:
        with PdfReader(file_path, strict=False) as reader:
            total_pages = min(len(reader.pages), policy.max_pages_per_pdf)
            with tempfile.TemporaryDirectory(prefix="careeros_cert_") as tmp_dir_str:
                tmp_dir = Path(tmp_dir_str)
                for idx in range(total_pages):
                    elapsed = time.monotonic() - doc_start
                    remaining_doc_time = policy.ocr_timeout_per_document_seconds - elapsed
                    if remaining_doc_time <= 0:
                        raise CertificateProcessingError(
                            "Document OCR processing exceeded wall-clock budget.",
                            code="DOCUMENT_OCR_TIMEOUT",
                        )

                    page_number = idx + 1
                    raw_pdf_text = reader.pages[idx].extract_text() or ""
                    normalized_digital = _normalize_whitespace(raw_pdf_text)
                    non_ws_count = sum(1 for ch in normalized_digital if not ch.isspace())

                    if non_ws_count >= policy.sparse_page_min_chars:
                        bounded_text, truncated = _bound_text(normalized_digital, remaining_chars)
                        remaining_chars -= len(bounded_text)
                        if truncated:
                            warnings.append(
                                "Extracted text truncated to max_extracted_chars_per_document."
                            )
                        words = bounded_text.split()
                        pages_out.append(
                            PageExtractionResult(
                                page_number=page_number,
                                method=PageExtractionMethod.DIGITAL_PDF_TEXT,
                                raw_text=bounded_text,
                                char_count=len(bounded_text),
                                mean_confidence=0.98,
                                word_count=len(words),
                                low_confidence_words=0,
                            )
                        )
                        continue

                    page_timeout = min(policy.ocr_timeout_per_page_seconds, remaining_doc_time)
                    rendered_png = renderer.render_page(
                        file_path,
                        page_number=page_number,
                        output_dir=tmp_dir,
                        dpi=policy.render_dpi,
                        max_width=policy.max_rendered_width,
                        max_height=policy.max_rendered_height,
                        timeout_seconds=page_timeout,
                    )
                    ocr_out = ocr_engine.recognize_image(
                        rendered_png,
                        timeout_seconds=page_timeout,
                    )
                    normalized_ocr = _normalize_whitespace(ocr_out.text)
                    bounded_text, truncated = _bound_text(normalized_ocr, remaining_chars)
                    remaining_chars -= len(bounded_text)
                    if truncated:
                        warnings.append(
                            "Extracted text truncated to max_extracted_chars_per_document."
                        )
                    pages_out.append(
                        PageExtractionResult(
                            page_number=page_number,
                            method=PageExtractionMethod.OCR_RENDERED_PDF,
                            raw_text=bounded_text,
                            char_count=len(bounded_text),
                            mean_confidence=ocr_out.mean_confidence,
                            word_count=ocr_out.word_count,
                            low_confidence_words=ocr_out.low_confidence_words,
                        )
                    )
    except CertificateProcessingError:
        raise
    except (PdfReadError, OSError, ValueError) as exc:
        raise CertificateProcessingError(
            "Failed during PDF page text extraction.",
            code="PDF_EXTRACTION_FAILED",
        ) from exc

    return pages_out, warnings
