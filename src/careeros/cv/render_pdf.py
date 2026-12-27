"""Trusted Typst PDF renderer using static packaged template and JSON data (`MOD-06A`)."""

from __future__ import annotations

import hashlib
import importlib.resources as importlib_resources
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from careeros.cv.models import CVTemplateConfig, RendererSafeCVDocument
from careeros.cv.render_models import (
    APPROVED_FONT_FAMILIES,
    DEFAULT_TEMPLATE_RESOURCE,
    FALLBACK_FONT_FAMILY,
    SUPPORTED_TEMPLATE_RESOURCES,
    RenderLimits,
)
from careeros.errors import CVRenderingError

_VERSION_RE = re.compile(r"typst\s+(\d+\.\d+\.\d+)")
_DEFAULT_FONT_PATHS: tuple[str, ...] = ("/usr/share/fonts",)


def load_packaged_typst_template(
    template_resource: str = DEFAULT_TEMPLATE_RESOURCE,
) -> tuple[str, str]:
    """Load a trusted static Typst template from package resources (CWD-independent)."""
    if template_resource not in SUPPORTED_TEMPLATE_RESOURCES:
        raise CVRenderingError(
            "Requested Typst template resource is not in SUPPORTED_TEMPLATE_RESOURCES.",
            code="TEMPLATE_NOT_FOUND",
        )
    try:
        resource = importlib_resources.files("careeros.cv.templates").joinpath(template_resource)
        content = resource.read_text(encoding="utf-8")
    except (OSError, FileNotFoundError, ModuleNotFoundError):
        raise CVRenderingError(
            "Packaged Typst template resource is missing.",
            code="TEMPLATE_NOT_FOUND",
        ) from None
    digest = f"sha256:{hashlib.sha256(content.encode('utf-8')).hexdigest()}"
    return content, digest


def detect_typst_version(typst_bin: str, *, timeout_seconds: int = 10) -> str:
    """Return installed Typst semantic version or fail closed."""
    try:
        proc = subprocess.run(
            [typst_bin, "--version"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CVRenderingError(
            "Typst version check failed.",
            code="TYPST_VERSION_ERROR",
        ) from None
    if proc.returncode != 0:
        raise CVRenderingError(
            "Typst version command returned non-zero status.",
            code="TYPST_VERSION_ERROR",
        )
    match = _VERSION_RE.search(proc.stdout.lower())
    if match is None:
        raise CVRenderingError(
            "Unable to parse Typst version string.",
            code="TYPST_VERSION_ERROR",
        )
    return match.group(1)


def resolve_approved_font_family(
    requested: str,
    *,
    allow_fallback: bool = True,
) -> tuple[str, list[str]]:
    """Restrict typography to approved offline font families with explicit fallback warning."""
    warnings: list[str] = []
    normalized = requested.strip()
    if normalized in APPROVED_FONT_FAMILIES:
        if normalized == "Inter" and allow_fallback and not _system_font_installed("Inter"):
            warnings.append(f"font_fallback:{normalized}->{FALLBACK_FONT_FAMILY}")
            return FALLBACK_FONT_FAMILY, warnings
        return normalized, warnings
    if not allow_fallback:
        raise CVRenderingError(
            "Requested font family is not on the approved allowlist.",
            code="FONT_NOT_APPROVED",
        )
    warnings.append(f"font_fallback:{normalized}->{FALLBACK_FONT_FAMILY}")
    return FALLBACK_FONT_FAMILY, warnings


def _system_font_installed(font_name: str) -> bool:
    fc_list = shutil.which("fc-list")
    if fc_list is None:
        return False
    try:
        proc = subprocess.run(
            [fc_list, font_name, "family"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and font_name.lower() in proc.stdout.lower()


def build_typst_data_payload(
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
    *,
    font_family_used: str,
) -> dict[str, object]:
    """Construct pure JSON data payload containing zero internal IDs or audit fields."""
    return {
        "contact": {
            "full_name": view.contact.full_name,
            "headline": view.contact.headline,
            "emails": list(view.contact.emails),
            "phone": view.contact.phone,
            "links": dict(view.contact.links),
        },
        "template": {
            "paper_size": template.paper_size,
            "margin_mm": template.margin_mm,
            "font_family": font_family_used,
            "font_size_pt": template.font_size_pt,
            "line_spacing": template.line_spacing,
            "bullet_marker": template.bullet_marker,
            "heading_style": template.heading_style,
        },
        "sections": [
            {
                "section": sec.section.value,
                "heading": sec.heading,
                "entries": [
                    {
                        "title": ent.title,
                        "subtitle": ent.subtitle,
                        "date_range": ent.date_range,
                        "description": ent.description,
                        "url": ent.url,
                        "extra_urls": list(ent.extra_urls),
                        "tags": list(ent.tags),
                        "status_badge": ent.status_badge,
                        "bullets": [{"text": b.text} for b in ent.bullets],
                    }
                    for ent in sec.entries
                ],
            }
            for sec in view.sections
        ],
    }


def render_pdf_bytes(
    view: RendererSafeCVDocument,
    template: CVTemplateConfig,
    *,
    limits: RenderLimits | None = None,
    typst_bin: str | None = None,
    allow_font_fallback: bool = True,
    template_resource: str = DEFAULT_TEMPLATE_RESOURCE,
) -> tuple[bytes, str, str, list[str]]:
    """Compile PDF bytes via Typst using isolated temp dir and static packaged template.

    Returns (pdf_bytes, typst_version, font_family_used, warnings).
    """
    eff_limits = limits or RenderLimits()
    resolved_bin = typst_bin or shutil.which("typst")
    if not resolved_bin:
        raise CVRenderingError(
            "Typst executable is not available in PATH.",
            code="TYPST_MISSING",
        )

    typst_version = detect_typst_version(resolved_bin)
    template_src, _ = load_packaged_typst_template(template_resource)
    font_used, warnings = resolve_approved_font_family(
        template.font_family, allow_fallback=allow_font_fallback
    )

    payload = build_typst_data_payload(view, template, font_family_used=font_used)
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_json) > eff_limits.max_input_json_bytes:
        raise CVRenderingError(
            "Renderer JSON payload exceeded size limit.",
            code="RENDER_INPUT_LIMIT",
        )

    with tempfile.TemporaryDirectory(prefix="careeros_typst_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        tmpl_path = tmp_dir / template_resource
        data_path = tmp_dir / "data.json"
        out_path = tmp_dir / "output.pdf"

        tmpl_path.write_text(template_src, encoding="utf-8")
        data_path.write_bytes(raw_json)

        cmd = [
            resolved_bin,
            "compile",
            "--root",
            str(tmp_dir),
            "--format",
            "pdf",
        ]
        for fpath in _DEFAULT_FONT_PATHS:
            if Path(fpath).is_dir():
                cmd.extend(["--font-path", fpath])
        cmd.extend([str(tmpl_path), str(out_path)])

        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                cwd=str(tmp_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=eff_limits.render_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise CVRenderingError(
                "Typst PDF compilation timed out.",
                code="PDF_RENDER_TIMEOUT",
            ) from None
        except OSError:
            raise CVRenderingError(
                "Typst PDF compilation failed to launch.",
                code="PDF_RENDER_ERROR",
            ) from None

        if proc.returncode != 0:
            raise CVRenderingError(
                "Typst PDF compilation failed.",
                code="PDF_COMPILE_FAILED",
            )
        if not out_path.is_file():
            raise CVRenderingError(
                "Typst exited without producing a PDF file.",
                code="PDF_EMPTY_OUTPUT",
            )
        size = out_path.stat().st_size
        if size == 0:
            raise CVRenderingError(
                "Typst produced an empty PDF file.",
                code="PDF_EMPTY_OUTPUT",
            )
        if size > eff_limits.max_pdf_bytes:
            raise CVRenderingError(
                "Generated PDF exceeded maximum allowed size.",
                code="PDF_OUTPUT_LIMIT",
            )
        pdf_bytes = out_path.read_bytes()

    return pdf_bytes, typst_version, font_used, warnings
