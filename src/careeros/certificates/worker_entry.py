"""Isolated document-processing worker entrypoint executed inside the offline container."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from io import BytesIO
from pathlib import Path
from typing import Any, BinaryIO

from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

_MAX_STDIO_BYTES = 262_144
_MAX_OUTPUT_JSON_BYTES = 1_048_576
_ALLOWED_RUNTIME_CODES = frozenset(
    {
        "OCR_BINARY_MISSING",
        "OCR_EXECUTION_FAILED",
        "PDF_RENDERER_MISSING",
        "PDF_RENDER_FAILED",
        "PDF_RENDER_EMPTY",
        "RENDERED_DIMENSION_EXCEEDED",
    }
)
_SAFE_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LC_ALL": "C.UTF-8",
    "LANG": "C.UTF-8",
}


def _apply_posix_rlimits() -> None:
    try:
        import resource
    except ImportError:
        return
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
        resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))
    except (OSError, ValueError):
        pass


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


def _run_bounded_subprocess(
    cmd: list[str],
    *,
    timeout_seconds: float,
    max_stdout_bytes: int = _MAX_STDIO_BYTES,
) -> tuple[int, bytes]:
    if timeout_seconds <= 0:
        raise TimeoutError("Subprocess deadline already expired.")

    proc = subprocess.Popen(
        cmd,
        shell=False,
        env=_SAFE_ENV,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=(os.name != "nt"),
    )

    out_chunks: list[bytes] = []
    overflow_flag = threading.Event()

    def _drain(stream: Any, collect: bool) -> None:
        total = 0
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            total += len(chunk)
            if total > max_stdout_bytes:
                overflow_flag.set()
                _kill_proc_group(proc)
                break
            if collect:
                out_chunks.append(chunk)

    t_out = threading.Thread(target=_drain, args=(proc.stdout, True), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, False), daemon=True)
    t_out.start()
    t_err.start()

    try:
        rc = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _kill_proc_group(proc)
        proc.wait()
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        raise TimeoutError("Subprocess exceeded wall-clock timeout.") from None
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    t_out.join(timeout=1.0)
    t_err.join(timeout=1.0)
    if overflow_flag.is_set():
        raise MemoryError("Subprocess stdout/stderr exceeded byte limit.")

    return rc, b"".join(out_chunks)


def _parse_tsv(tsv_text: str) -> dict[str, Any]:
    lines_by_key: dict[tuple[str, str, str], list[str]] = {}
    confidences: list[float] = []
    low_conf = 0
    raw_lines = tsv_text.splitlines()
    for raw_line in raw_lines[1:]:
        cols = raw_line.split("\t")
        if len(cols) < 12:
            continue
        word = cols[11].strip()
        if not word:
            continue
        try:
            conf_val = float(cols[10].strip())
        except ValueError:
            conf_val = -1.0
        if conf_val >= 0.0:
            norm = max(0.0, min(1.0, conf_val / 100.0))
            confidences.append(norm)
            if norm < 0.85:
                low_conf += 1
        lines_by_key.setdefault((cols[2], cols[3], cols[4]), []).append(word)

    text = "\n".join(" ".join(words) for words in lines_by_key.values() if words)
    word_count = sum(len(words) for words in lines_by_key.values())
    mean_conf = round(sum(confidences) / len(confidences), 4) if confidences else 0.0
    return {
        "text": text,
        "mean_confidence": mean_conf,
        "word_count": word_count,
        "low_confidence_words": low_conf,
    }


def _run_tesseract(image_path: Path, *, language: str, timeout_seconds: float) -> dict[str, Any]:
    tesseract_bin = shutil.which("tesseract")
    if not tesseract_bin:
        raise RuntimeError("OCR_BINARY_MISSING")
    rc, stdout_bytes = _run_bounded_subprocess(
        [tesseract_bin, str(image_path), "stdout", "-l", language, "--psm", "6", "tsv"],
        timeout_seconds=timeout_seconds,
    )
    if rc != 0:
        raise RuntimeError("OCR_EXECUTION_FAILED")
    return _parse_tsv(stdout_bytes.decode("utf-8", errors="replace"))


def _render_pdf_page(
    pdf_path: Path,
    *,
    page_number: int,
    out_dir: Path,
    dpi: int,
    max_width: int,
    max_height: int,
    timeout_seconds: float,
) -> Path:
    pdftoppm_bin = shutil.which("pdftoppm")
    if not pdftoppm_bin:
        raise RuntimeError("PDF_RENDERER_MISSING")
    prefix = out_dir / f"page_{page_number}"
    scale_bound = min(max_width, max_height)
    rc, _ = _run_bounded_subprocess(
        [
            pdftoppm_bin,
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
        ],
        timeout_seconds=timeout_seconds,
    )
    if rc != 0:
        raise RuntimeError("PDF_RENDER_FAILED")
    candidates = sorted(out_dir.glob(f"page_{page_number}*.png"))
    if not candidates:
        raise RuntimeError("PDF_RENDER_EMPTY")
    rendered = candidates[0]
    with Image.open(rendered, formats=["PNG"]) as img:
        w, h = img.size
    if w > max_width or h > max_height:
        raise RuntimeError("RENDERED_DIMENSION_EXCEEDED")
    return rendered


def _normalize(text: str) -> str:
    return "\n".join(" ".join(line.split()) for line in text.splitlines() if line.strip())


def _process_request(input_dir: Path) -> dict[str, Any]:
    req = json.loads((input_dir / "request.json").read_text(encoding="utf-8"))
    fmt: str = req["detected_format"]
    doc_path = input_dir / f"document.{fmt}"
    data = doc_path.read_bytes()

    max_chars: int = int(req["max_extracted_chars_per_document"])
    page_timeout_cap: float = float(req["ocr_timeout_per_page_seconds"])
    doc_deadline = time.monotonic() + float(req["ocr_timeout_per_document_seconds"])
    language: str = req.get("language", "eng")

    if fmt in {"png", "jpeg"}:
        pillow_fmt = "PNG" if fmt == "png" else "JPEG"
        previous_max_pixels = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = int(req["max_image_pixels"])
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(BytesIO(data), formats=[pillow_fmt]) as img:
                    w, h = img.size
                    img.verify()
                if w <= 0 or h <= 0:
                    return {"status": "quarantined", "code": "INVALID_IMAGE_DIMENSIONS"}
                if w * h > int(req["max_image_pixels"]):
                    return {"status": "quarantined", "code": "IMAGE_PIXEL_LIMIT_EXCEEDED"}
                if w > int(req["max_rendered_width"]) or h > int(req["max_rendered_height"]):
                    return {"status": "quarantined", "code": "IMAGE_DIMENSION_LIMIT_EXCEEDED"}
                with Image.open(BytesIO(data), formats=[pillow_fmt]) as img_load:
                    img_load.load()
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            return {"status": "quarantined", "code": "DECOMPRESSION_BOMB_REJECTED"}
        except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
            return {"status": "quarantined", "code": "MALFORMED_IMAGE"}
        finally:
            Image.MAX_IMAGE_PIXELS = previous_max_pixels

        rem_doc = doc_deadline - time.monotonic()
        if rem_doc <= 0:
            raise TimeoutError("Document deadline already expired.")
        remaining = min(page_timeout_cap, rem_doc)
        ocr_res = _run_tesseract(doc_path, language=language, timeout_seconds=remaining)
        norm = _normalize(ocr_res["text"])
        truncated = len(norm) > max_chars
        bounded = norm[:max_chars]
        return {
            "status": "ok",
            "page_count": 1,
            "image_width": w,
            "image_height": h,
            "truncated": truncated,
            "incomplete_pages": False,
            "pages": [
                {
                    "page_number": 1,
                    "method": "ocr_image",
                    "raw_text": bounded,
                    "char_count": len(bounded),
                    "mean_confidence": ocr_res["mean_confidence"],
                    "word_count": ocr_res["word_count"],
                    "low_confidence_words": ocr_res["low_confidence_words"],
                }
            ],
        }

    try:
        with PdfReader(BytesIO(data), strict=False) as reader:
            if reader.is_encrypted:
                return {"status": "quarantined", "code": "ENCRYPTED_PDF"}
            page_count = len(reader.pages)
            if page_count < 1:
                return {"status": "quarantined", "code": "EMPTY_PDF"}
            if page_count > int(req["max_pages_per_pdf"]):
                return {"status": "quarantined", "code": "PDF_PAGE_LIMIT_EXCEEDED"}

            pages_out: list[dict[str, Any]] = []
            remaining_chars = max_chars
            truncated = False
            incomplete_pages = False
            sparse_min = int(req["sparse_page_min_chars"])

            with tempfile.TemporaryDirectory(prefix="cert_pages_") as tmp_str:
                tmp_dir = Path(tmp_str)
                for idx in range(page_count):
                    if remaining_chars <= 0:
                        truncated = True
                        incomplete_pages = True
                        break
                    now_mono = time.monotonic()
                    if now_mono >= doc_deadline:
                        incomplete_pages = True
                        break

                    # FIX-008: Single shared monotonic deadline for all stages of this page
                    page_deadline = min(doc_deadline, now_mono + page_timeout_cap)

                    raw_text = reader.pages[idx].extract_text() or ""
                    norm_digital = _normalize(raw_text)
                    non_ws = sum(1 for ch in norm_digital if not ch.isspace())
                    if non_ws >= sparse_min:
                        if len(norm_digital) > remaining_chars:
                            truncated = True
                            bounded = norm_digital[:remaining_chars]
                        else:
                            bounded = norm_digital
                        remaining_chars -= len(bounded)
                        pages_out.append(
                            {
                                "page_number": idx + 1,
                                "method": "digital_pdf_text",
                                "raw_text": bounded,
                                "char_count": len(bounded),
                                "mean_confidence": 0.98,
                                "word_count": len(bounded.split()),
                                "low_confidence_words": 0,
                            }
                        )
                        continue

                    render_budget = page_deadline - time.monotonic()
                    if render_budget <= 0:
                        incomplete_pages = True
                        break
                    rendered_png = _render_pdf_page(
                        doc_path,
                        page_number=idx + 1,
                        out_dir=tmp_dir,
                        dpi=int(req["render_dpi"]),
                        max_width=int(req["max_rendered_width"]),
                        max_height=int(req["max_rendered_height"]),
                        timeout_seconds=render_budget,
                    )
                    ocr_budget = page_deadline - time.monotonic()
                    if ocr_budget <= 0:
                        incomplete_pages = True
                        break
                    ocr_res = _run_tesseract(
                        rendered_png,
                        language=language,
                        timeout_seconds=ocr_budget,
                    )
                    norm_ocr = _normalize(ocr_res["text"])
                    if len(norm_ocr) > remaining_chars:
                        truncated = True
                        bounded = norm_ocr[:remaining_chars]
                    else:
                        bounded = norm_ocr
                    remaining_chars -= len(bounded)
                    pages_out.append(
                        {
                            "page_number": idx + 1,
                            "method": "ocr_rendered_pdf",
                            "raw_text": bounded,
                            "char_count": len(bounded),
                            "mean_confidence": ocr_res["mean_confidence"],
                            "word_count": ocr_res["word_count"],
                            "low_confidence_words": ocr_res["low_confidence_words"],
                        }
                    )

            return {
                "status": "ok",
                "page_count": page_count,
                "image_width": None,
                "image_height": None,
                "truncated": truncated,
                "incomplete_pages": incomplete_pages,
                "pages": pages_out,
            }
    except (PdfReadError, OSError, ValueError, TypeError, KeyError, IndexError):
        return {"status": "quarantined", "code": "MALFORMED_PDF"}


def _write_stdout_json(stream: BinaryIO, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _MAX_OUTPUT_JSON_BYTES:
        encoded = json.dumps(
            {"status": "error", "code": "OUTPUT_SIZE_EXCEEDED"},
            separators=(",", ":"),
        ).encode("utf-8")
    stream.write(encoded)
    stream.flush()


def main(
    *,
    input_dir: Path | None = None,
    stdout_stream: BinaryIO | None = None,
) -> int:
    """Worker entrypoint writing a single bounded JSON object to stdout."""
    _apply_posix_rlimits()
    active_input = input_dir or Path("/input")
    out = stdout_stream or sys.stdout.buffer
    try:
        result = _process_request(active_input)
        encoded = json.dumps(result, separators=(",", ":")).encode("utf-8")
        if len(encoded) > _MAX_OUTPUT_JSON_BYTES:
            _write_stdout_json(out, {"status": "error", "code": "OUTPUT_SIZE_EXCEEDED"})
            return 2
        out.write(encoded)
        out.flush()
        return 0
    except TimeoutError:
        _write_stdout_json(out, {"status": "error", "code": "WORKER_TIMEOUT"})
        return 3
    except MemoryError:
        _write_stdout_json(out, {"status": "error", "code": "WORKER_RESOURCE_LIMIT"})
        return 4
    except RuntimeError as exc:
        msg = str(exc)
        code = msg if msg in _ALLOWED_RUNTIME_CODES else "WORKER_RUNTIME_ERROR"
        _write_stdout_json(out, {"status": "error", "code": code})
        return 5
    except Exception:
        _write_stdout_json(out, {"status": "error", "code": "WORKER_FAILED"})
        return 1


if __name__ == "__main__":
    sys.exit(main())
