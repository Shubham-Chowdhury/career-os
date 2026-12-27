"""Production portfolio content migration builder for React/Vite/Tailwind (`T-802`)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import PurePosixPath
from typing import Literal

from pydantic import Field, StrictInt, StrictStr

from careeros.errors import ReleaseError
from careeros.knowledge.entities import Sha256Digest
from careeros.models.common import StrictBaseModel
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    DEFAULT_PUBLIC_CV_PATH,
    PORTFOLIO_SCHEMA_VERSION,
    AdapterConfig,
    PortfolioContent,
)
from careeros.portfolio.patching import validate_safe_relative_content_path


def _sha256_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


class PortfolioMigrationSpec(StrictBaseModel):
    """Allowlisted structured-content migration targets (zero presentation writes)."""

    content_path: StrictStr = DEFAULT_CONTENT_PATH
    cv_pdf_path: StrictStr = DEFAULT_PUBLIC_CV_PATH
    cv_docx_path: StrictStr = "public/cv/resume.docx"
    cv_manifest_path: StrictStr = "public/cv/cv-manifest.json"
    stack_framework: Literal["react_vite_tailwind"] = "react_vite_tailwind"
    allow_presentation_writes: Literal[False] = False


class PortfolioMigrationBundle(StrictBaseModel):
    """Deterministic, presentation-safe portfolio content & CV migration bundle."""

    schema_version: Literal["1.0.0"] = PORTFOLIO_SCHEMA_VERSION
    stack_framework: Literal["react_vite_tailwind"] = "react_vite_tailwind"
    text_files: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    binary_files: dict[StrictStr, bytes] = Field(default_factory=dict)
    content_digest: Sha256Digest
    migration_digest: Sha256Digest
    project_count: StrictInt = Field(ge=0)
    certification_count: StrictInt = Field(ge=0)
    skill_count: StrictInt = Field(ge=0)


def build_portfolio_migration_bundle(
    *,
    config: AdapterConfig,
    content: PortfolioContent,
    generated_at: datetime,
    template_id: str,
    template_digest: str,
    pdf_bytes: bytes | None = None,
    docx_bytes: bytes | None = None,
    spec: PortfolioMigrationSpec | None = None,
) -> PortfolioMigrationBundle:
    """Build deterministic allowlisted JSON + CV migration files without touching UI code."""
    if content.schema_version != PORTFOLIO_SCHEMA_VERSION:
        raise ReleaseError(
            "PortfolioContent schema_version mismatch.",
            code="PORTFOLIO_SCHEMA_MISMATCH",
        )
    pdf_path = PurePosixPath(config.public_cv_path)
    if pdf_path.suffix.lower() != ".pdf":
        raise ReleaseError("Expected a PDF migration target.", code="UNSAFE_PORTFOLIO_PATH")
    expected = PortfolioMigrationSpec(
        content_path=config.content_path,
        cv_pdf_path=config.public_cv_path,
        cv_docx_path=pdf_path.with_suffix(".docx").as_posix(),
        cv_manifest_path=pdf_path.with_name("cv-manifest.json").as_posix(),
    )
    active_spec = spec or expected
    paths = (
        active_spec.content_path,
        active_spec.cv_pdf_path,
        active_spec.cv_docx_path,
        active_spec.cv_manifest_path,
    )
    presentation_paths = {path.casefold() for path in config.presentation_paths}
    if (
        active_spec != expected
        or len({path.casefold() for path in paths}) != len(paths)
        or PurePosixPath(active_spec.content_path).suffix.lower() != ".json"
        or any(path.casefold() in presentation_paths for path in paths)
    ):
        raise ReleaseError(
            "Migration targets must match distinct, adapter-owned structured paths.",
            code="UNSAFE_PORTFOLIO_PATH",
        )
    allowlisted = set(paths)
    for rel_path in paths:
        ok, reason = validate_safe_relative_content_path(rel_path, allowlisted_paths=allowlisted)
        if not ok:
            raise ReleaseError(
                f"Unsafe portfolio migration path rejected: {reason}.",
                code="UNSAFE_PORTFOLIO_PATH",
            )

    content_json = json.dumps(
        content.model_dump(mode="json"),
        sort_keys=True,
        indent=2,
    )
    content_digest = _sha256_bytes(content_json.encode("utf-8"))

    manifest_payload: dict[str, object] = {
        "schema_version": PORTFOLIO_SCHEMA_VERSION,
        "generated_at": generated_at.isoformat(),
        "template_id": template_id,
        "template_digest": template_digest,
        "content_digest": content_digest,
        "pdf_path": active_spec.cv_pdf_path if pdf_bytes is not None else None,
        "pdf_sha256": _sha256_bytes(pdf_bytes) if pdf_bytes is not None else None,
        "docx_path": active_spec.cv_docx_path if docx_bytes is not None else None,
        "docx_sha256": _sha256_bytes(docx_bytes) if docx_bytes is not None else None,
    }
    manifest_json = json.dumps(manifest_payload, sort_keys=True, indent=2)

    text_files: dict[str, str] = {
        active_spec.content_path: content_json + "\n",
        active_spec.cv_manifest_path: manifest_json + "\n",
    }
    binary_files: dict[str, bytes] = {}
    if pdf_bytes is not None:
        binary_files[active_spec.cv_pdf_path] = pdf_bytes
    if docx_bytes is not None:
        binary_files[active_spec.cv_docx_path] = docx_bytes

    digest_input = {
        "text_hashes": {k: _sha256_bytes(v.encode("utf-8")) for k, v in sorted(text_files.items())},
        "binary_hashes": {k: _sha256_bytes(v) for k, v in sorted(binary_files.items())},
    }
    migration_digest = _sha256_bytes(
        json.dumps(digest_input, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )

    return PortfolioMigrationBundle(
        stack_framework=active_spec.stack_framework,
        text_files=text_files,
        binary_files=binary_files,
        content_digest=content_digest,
        migration_digest=migration_digest,
        project_count=len(content.projects),
        certification_count=len(content.certifications),
        skill_count=len(content.skills),
    )
