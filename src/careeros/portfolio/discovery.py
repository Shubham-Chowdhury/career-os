"""Framework-independent portfolio adapter discovery and safe JSON extraction (`MOD-06B`)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from careeros.portfolio.models import (
    PORTFOLIO_SCHEMA_VERSION,
    AdapterConfig,
    AdapterManifest,
    AdapterStatus,
    PortfolioContent,
)


def _sha256_file(path: Path) -> str:
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def _parse_strict_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object rejecting duplicate keys and non-finite numeric constants."""

    def _reject_nonfinite(constant: str) -> Any:
        raise ValueError(f"Non-finite JSON constant rejected: {constant}")

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key rejected: '{k}'.")
            obj[k] = v
        return obj

    parsed = json.loads(
        raw_text,
        parse_constant=_reject_nonfinite,
        object_pairs_hook=_reject_duplicate_keys,
    )
    if not isinstance(parsed, dict):
        raise ValueError("Portfolio content root must be a JSON object.")
    return parsed


def discover_portfolio_adapter(
    repo_root: Path,
    config: AdapterConfig | None = None,
) -> AdapterManifest:
    """Discover structured content interface without executing JS/TS/React code."""
    cfg = config or AdapterConfig()
    issues: list[str] = []

    if not repo_root.exists() or not repo_root.is_dir():
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.MISSING_CONTENT_FILE,
            issues=["repo_root_missing"],
        )

    presentation_digests: dict[str, str] = {}
    for p_rel in sorted(cfg.presentation_paths):
        p_full = repo_root / p_rel
        if p_full.is_file() and not p_full.is_symlink():
            presentation_digests[p_rel] = _sha256_file(p_full)

    content_file = repo_root / cfg.content_path
    if content_file.is_symlink():
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=["content_file_is_symlink"],
        )

    if not content_file.is_file():
        # Detect hardcoded TSX portfolio (e.g. Portfolio-v2 src/components/Projects.tsx)
        tsx_projects = repo_root / "src" / "components" / "Projects.tsx"
        if tsx_projects.is_file():
            return AdapterManifest(
                adapter_id=cfg.adapter_id,
                status=AdapterStatus.UNSUPPORTED_HARDCODED_TSX,
                framework_detected="react_vite_hardcoded_tsx",
                presentation_digests=presentation_digests,
                issues=[
                    "hardcoded_tsx_component_detected",
                    "owner_approved_content_decoupling_required",
                ],
            )
        # Detect moved content file by basename elsewhere under src/
        target_name = Path(cfg.content_path).name
        src_dir = repo_root / "src"
        moved_hits = (
            [
                str(p.relative_to(repo_root).as_posix())
                for p in src_dir.rglob(target_name)
                if p.is_file()
            ]
            if src_dir.is_dir()
            else []
        )
        if moved_hits:
            return AdapterManifest(
                adapter_id=cfg.adapter_id,
                status=AdapterStatus.MOVED_CONTENT_FILE,
                presentation_digests=presentation_digests,
                issues=[f"content_file_moved:{moved_hits[0]}"],
            )
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.MISSING_CONTENT_FILE,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=["content_file_not_found"],
        )

    if content_file.stat().st_size > cfg.max_content_bytes:
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=["content_file_exceeds_size_limit"],
        )

    try:
        raw_text = content_file.read_text(encoding="utf-8", errors="strict")
        parsed = _parse_strict_json_object(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=["content_json_invalid_or_duplicate_keys"],
        )

    schema_ver = parsed.get("schema_version")
    if schema_ver != PORTFOLIO_SCHEMA_VERSION:
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.CONTRACT_CHANGED,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[f"unsupported_schema_version:{schema_ver}"],
        )

    try:
        PortfolioContent.model_validate(parsed)
    except ValidationError:
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=["content_schema_validation_failed"],
        )

    pkg_json = repo_root / "package.json"
    detected_fw = "react_vite_json" if pkg_json.is_file() else "generic_json"
    return AdapterManifest(
        adapter_id=cfg.adapter_id,
        status=AdapterStatus.READY,
        framework_detected=detected_fw,
        content_path=cfg.content_path,
        public_cv_path=cfg.public_cv_path,
        build_command=cfg.build_command,
        presentation_digests=presentation_digests,
        issues=issues,
    )


def extract_portfolio_content(
    repo_root: Path,
    config: AdapterConfig | None = None,
) -> tuple[PortfolioContent, str]:
    """Safely extract and validate current PortfolioContent (`B`) and file SHA-256."""
    cfg = config or AdapterConfig()
    content_file = repo_root / cfg.content_path
    if content_file.is_symlink() or not content_file.is_file():
        raise ValueError("Portfolio content file is missing or unsafe.")
    if content_file.stat().st_size > cfg.max_content_bytes:
        raise ValueError("Portfolio content file exceeds configured byte limit.")
    raw_bytes = content_file.read_bytes()
    file_sha = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    parsed = _parse_strict_json_object(raw_bytes.decode("utf-8", errors="strict"))
    content = PortfolioContent.model_validate(parsed)
    return content, file_sha
