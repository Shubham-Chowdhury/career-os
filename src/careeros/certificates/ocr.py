"""Isolated offline Tesseract OCR subprocess adapter."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from careeros.errors import CertificateProcessingError


@dataclass(frozen=True, slots=True)
class OcrPageOutput:
    """Normalized OCR text and word-level confidence statistics for one page."""

    text: str
    mean_confidence: float
    word_count: int
    low_confidence_words: int


class OcrEngine(Protocol):
    """Protocol for offline OCR engines (real subprocess or deterministic test double)."""

    def recognize_image(self, image_path: Path, *, timeout_seconds: float) -> OcrPageOutput:
        """Run OCR on a single image file within the given wall-clock timeout."""


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminate subprocess (and its POSIX process group if available) safely."""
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


def parse_tesseract_tsv(tsv_output: str) -> OcrPageOutput:
    """Parse Tesseract TSV output into normalized text and confidence metrics."""
    lines_by_key: dict[tuple[str, str, str], list[str]] = {}
    confidences: list[float] = []
    low_conf_count = 0

    raw_lines = tsv_output.splitlines()
    if not raw_lines:
        return OcrPageOutput(text="", mean_confidence=0.0, word_count=0, low_confidence_words=0)

    for raw_line in raw_lines[1:]:
        cols = raw_line.split("\t")
        if len(cols) < 12:
            continue
        block_num, par_num, line_num = cols[2], cols[3], cols[4]
        conf_raw = cols[10].strip()
        word = cols[11].strip()
        if not word:
            continue

        try:
            conf_val = float(conf_raw)
        except ValueError:
            conf_val = -1.0

        if conf_val >= 0.0:
            normalized_conf = max(0.0, min(1.0, conf_val / 100.0))
            confidences.append(normalized_conf)
            if normalized_conf < 0.85:
                low_conf_count += 1

        key = (block_num, par_num, line_num)
        lines_by_key.setdefault(key, []).append(word)

    reconstructed_lines = [" ".join(words) for words in lines_by_key.values() if words]
    text = "\n".join(reconstructed_lines)
    word_count = sum(len(words) for words in lines_by_key.values())
    mean_confidence = sum(confidences) / len(confidences) if confidences else 0.0
    return OcrPageOutput(
        text=text,
        mean_confidence=round(mean_confidence, 4),
        word_count=word_count,
        low_confidence_words=low_conf_count,
    )


class TesseractSubprocessEngine:
    """Offline Tesseract CLI wrapper with allowlisted arguments and hard timeouts."""

    def __init__(self, executable_path: str | None = None, *, language: str = "eng") -> None:
        if not language.isalpha() or len(language) > 10:
            raise CertificateProcessingError(
                "Invalid Tesseract language code.",
                code="INVALID_OCR_LANGUAGE",
            )
        self._executable_path = executable_path
        self._language = language

    def _resolve_executable(self) -> str:
        resolved = self._executable_path or shutil.which("tesseract")
        if not resolved:
            raise CertificateProcessingError(
                "Tesseract OCR executable is not available in PATH.",
                code="OCR_BINARY_MISSING",
            )
        return resolved

    def recognize_image(self, image_path: Path, *, timeout_seconds: float) -> OcrPageOutput:
        """Execute offline Tesseract OCR on an image with strict subprocess controls."""
        if timeout_seconds <= 0:
            raise CertificateProcessingError(
                "OCR timeout must be positive.",
                code="INVALID_OCR_TIMEOUT",
            )
        executable = self._resolve_executable()
        cmd = [
            executable,
            str(image_path),
            "stdout",
            "-l",
            self._language,
            "--psm",
            "6",
            "tsv",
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
            stdout_data, _stderr_data = proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            proc.communicate()
            raise CertificateProcessingError(
                "Tesseract OCR subprocess exceeded wall-clock timeout.",
                code="OCR_TIMEOUT",
            ) from None

        if proc.returncode != 0:
            raise CertificateProcessingError(
                f"Tesseract OCR exited with non-zero status {proc.returncode}.",
                code="OCR_EXECUTION_FAILED",
            )

        return parse_tesseract_tsv(stdout_data)
