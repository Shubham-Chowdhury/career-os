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
from careeros.portfolio.patching import _has_symlink_ancestor

_MAX_MOVED_SEARCH_FILES = 500


def _read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    """Read at most max_bytes + 1 directly from open handle (avoids stat-then-read TOCTOU)."""
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("File exceeds configured byte limit.")
    return data


def _sha256_bounded_file(path: Path, max_bytes: int) -> str:
    return f"sha256:{hashlib.sha256(_read_bounded_bytes(path, max_bytes)).hexdigest()}"


def _parse_strict_json_object(raw_text: str) -> dict[str, Any]:
    """Parse a JSON object rejecting duplicate keys and non-finite numeric constants."""

    def _reject_nonfinite(constant: str) -> Any:
        raise ValueError(f"Non-finite JSON constant rejected: {constant}")

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("Duplicate JSON key rejected.")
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


def _is_react_vite_repo(repo_root: Path, max_bytes: int) -> bool:
    pkg_json = repo_root / "package.json"
    if not pkg_json.is_file() or pkg_json.is_symlink():
        return False
    try:
        data = _parse_strict_json_object(
            _read_bounded_bytes(pkg_json, min(max_bytes, 131_072)).decode("utf-8", errors="strict")
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return False
    deps = data.get("dependencies")
    dev_deps = data.get("devDependencies")
    has_react = isinstance(deps, dict) and "react" in deps
    has_vite = (isinstance(dev_deps, dict) and "vite" in dev_deps) or (
        isinstance(deps, dict) and "vite" in deps
    )
    return has_react and has_vite


def discover_portfolio_adapter(
    repo_root: Path,
    config: AdapterConfig | None = None,
) -> AdapterManifest:
    """Discover structured content interface without executing JS/TS/React code (F-063)."""
    cfg = config or AdapterConfig()
    issues: list[str] = []

    if repo_root.is_symlink():
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            issues=["repo_root_is_symlink"],
        )
    if not repo_root.exists() or not repo_root.is_dir():
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.MISSING_CONTENT_FILE,
            issues=["repo_root_missing"],
        )

    root_resolved = repo_root.resolve()
    presentation_digests: dict[str, str] = {}
    for p_rel in sorted(cfg.presentation_paths):
        p_full = root_resolved / p_rel
        if _has_symlink_ancestor(p_full, root_resolved):
            return AdapterManifest(
                adapter_id=cfg.adapter_id,
                status=AdapterStatus.INVALID_CONTENT,
                issues=[*issues, "presentation_path_is_symlink"],
            )
        if p_full.is_file():
            try:
                presentation_digests[p_rel] = _sha256_bounded_file(p_full, cfg.max_content_bytes)
            except (OSError, ValueError):
                issues.append("presentation_file_unreadable_or_oversized")

    content_file = root_resolved / cfg.content_path
    if _has_symlink_ancestor(content_file, root_resolved):
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[*issues, "content_file_is_symlink"],
        )

    if not content_file.is_file():
        tsx_projects = root_resolved / "src" / "components" / "Projects.tsx"
        if tsx_projects.is_file() and not _has_symlink_ancestor(tsx_projects, root_resolved):
            return AdapterManifest(
                adapter_id=cfg.adapter_id,
                status=AdapterStatus.UNSUPPORTED_HARDCODED_TSX,
                framework_detected="react_vite_hardcoded_tsx",
                presentation_digests=presentation_digests,
                issues=[
                    *issues,
                    "hardcoded_tsx_component_detected",
                    "owner_approved_content_decoupling_required",
                ],
            )
        target_name = Path(cfg.content_path).name
        src_dir = root_resolved / "src"
        moved_hits: list[str] = []
        if src_dir.is_dir() and not src_dir.is_symlink():
            for idx, p in enumerate(src_dir.rglob(target_name)):
                if idx >= _MAX_MOVED_SEARCH_FILES:
                    break
                if p.is_file() and not _has_symlink_ancestor(p, root_resolved):
                    moved_hits.append(str(p.relative_to(root_resolved).as_posix()))
        if moved_hits:
            return AdapterManifest(
                adapter_id=cfg.adapter_id,
                status=AdapterStatus.MOVED_CONTENT_FILE,
                presentation_digests=presentation_digests,
                issues=[*issues, f"content_file_moved:{moved_hits[0]}"],
            )
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.MISSING_CONTENT_FILE,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[*issues, "content_file_not_found"],
        )

    try:
        raw_bytes = _read_bounded_bytes(content_file, cfg.max_content_bytes)
        raw_text = raw_bytes.decode("utf-8", errors="strict")
        parsed = _parse_strict_json_object(raw_text)
    except ValueError:
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[*issues, "content_json_invalid_or_oversized"],
        )
    except (OSError, UnicodeDecodeError):
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[*issues, "content_file_unreadable"],
        )

    schema_ver = parsed.get("schema_version")
    if schema_ver != PORTFOLIO_SCHEMA_VERSION:
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.CONTRACT_CHANGED,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[*issues, "unsupported_schema_version"],
        )

    try:
        PortfolioContent.model_validate(parsed)
    except ValidationError:
        return AdapterManifest(
            adapter_id=cfg.adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            content_path=cfg.content_path,
            presentation_digests=presentation_digests,
            issues=[*issues, "content_schema_validation_failed"],
        )

    detected_fw = (
        "react_vite_json"
        if _is_react_vite_repo(root_resolved, cfg.max_content_bytes)
        else "generic_json"
    )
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
    if repo_root.is_symlink() or not repo_root.is_dir():
        raise ValueError("Portfolio repository root is missing or unsafe.")
    root_resolved = repo_root.resolve()
    content_file = root_resolved / cfg.content_path
    if _has_symlink_ancestor(content_file, root_resolved) or not content_file.is_file():
        raise ValueError("Portfolio content file is missing or unsafe.")
    raw_bytes = _read_bounded_bytes(content_file, cfg.max_content_bytes)
    file_sha = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    parsed = _parse_strict_json_object(raw_bytes.decode("utf-8", errors="strict"))
    content = PortfolioContent.model_validate(parsed)
    return content, file_sha
