"""Safe content-only candidate patch planning and isolated atomic application (`MOD-06B`)."""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path, PurePosixPath

from careeros.portfolio.models import (
    AdapterConfig,
    BaselineSnapshot,
    CandidatePatchPlan,
    ChangePlan,
    PatchFileOperation,
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_FORBIDDEN_PREFIXES: tuple[str, ...] = (".git", ".github")
_FORBIDDEN_EXTENSIONS: tuple[str, ...] = (
    ".css",
    ".scss",
    ".tsx",
    ".ts",
    ".jsx",
    ".js",
    ".mjs",
    ".cjs",
    ".html",
    ".svg",
    ".exe",
    ".bin",
    ".sh",
)
_FORBIDDEN_BASENAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "tsconfig.json",
        "vite.config.ts",
        "vite.config.js",
        "tailwind.config.js",
        "tailwind.config.ts",
    }
)


def _has_symlink_ancestor(path: Path, stop_at: Path) -> bool:
    """Return True if any path segment strictly between stop_at and path is a symlink."""
    cur = path
    while cur != stop_at and cur != cur.parent:
        if cur.is_symlink():
            return True
        cur = cur.parent
    return False


def validate_safe_relative_content_path(
    raw_path: str,
    *,
    allowlisted_paths: set[str],
) -> tuple[bool, str | None]:
    """Validate an allowlisted repository-relative structured content path."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        return False, "invalid_patch_path"
    if _WINDOWS_DRIVE_RE.match(raw_path):
        return False, "windows_drive_path_rejected"
    if raw_path.startswith("/"):
        return False, "absolute_patch_path_rejected"
    posix = PurePosixPath(raw_path)
    if posix.is_absolute() or ".." in posix.parts or "." in posix.parts:
        return False, "path_traversal_rejected"
    if not posix.parts or posix.parts[0].lower() in _FORBIDDEN_PREFIXES:
        return False, "forbidden_repo_metadata_path"
    if posix.name.lower() in _FORBIDDEN_BASENAMES:
        return False, "immutable_manifest_path_rejected"
    if posix.suffix.lower() in _FORBIDDEN_EXTENSIONS:
        return False, "immutable_presentation_extension_rejected"

    allow_low = {p.lower(): p for p in allowlisted_paths}
    if raw_path.lower() not in allow_low:
        return False, "path_not_in_allowlist"
    if allow_low[raw_path.lower()] != raw_path:
        return False, "path_case_collision_rejected"
    return True, None


def plan_content_patch(
    *,
    config: AdapterConfig,
    baseline: BaselineSnapshot,
    change_plan: ChangePlan,
    current_content_digest: str,
    current_source_revision: str,
    current_ownership_digest: str,
    current_file_digest: str | None = None,
    allow_create_new_file: bool = False,
) -> CandidatePatchPlan:
    """Create a content-only CandidatePatchPlan requiring explicit current file digest (FIX-004)."""
    blockers: list[str] = []
    candidate_id = f"cand_{change_plan.plan_digest.removeprefix('sha256:')[:16]}"

    if baseline.adapter_id != config.adapter_id:
        blockers.append("adapter_id_mismatch")
    if baseline.content.compute_digest() != baseline.content_digest:
        blockers.append("baseline_content_digest_tampered")
    if change_plan.merged_content.compute_digest() != change_plan.merged_digest:
        blockers.append("change_plan_merged_digest_tampered")
    recomputed_plan_digest = ChangePlan.compute_plan_digest(
        baseline_digest=change_plan.baseline_digest,
        current_digest=change_plan.current_digest,
        proposal_digest=change_plan.proposal_digest,
        merged_digest=change_plan.merged_digest,
        status=change_plan.status,
    )
    if recomputed_plan_digest != change_plan.plan_digest:
        blockers.append("change_plan_digest_tampered")
    if change_plan.baseline_digest != baseline.content_digest:
        blockers.append("change_plan_baseline_mismatch")
    if change_plan.current_digest != current_content_digest:
        blockers.append("stale_current_content_digest")
    if change_plan.status == "blocked":
        blockers.extend(change_plan.blockers or ["change_plan_blocked"])
    if change_plan.status == "awaiting_approval":
        blockers.append("change_plan_awaiting_approval")
    if not current_source_revision.strip():
        blockers.append("missing_current_source_revision")
    if current_ownership_digest != baseline.ownership_policy_digest:
        blockers.append("ownership_policy_digest_changed")

    allowlist = {config.content_path}
    path_ok, path_err = validate_safe_relative_content_path(
        config.content_path, allowlisted_paths=allowlist
    )
    if not path_ok and path_err is not None:
        blockers.append(path_err)

    if blockers:
        return CandidatePatchPlan(
            status="blocked",
            adapter_id=config.adapter_id,
            source_revision=current_source_revision,
            baseline_digest=baseline.content_digest,
            ownership_policy_digest=current_ownership_digest,
            plan_digest=change_plan.plan_digest,
            candidate_id=candidate_id,
            operations=[],
            blockers=sorted(set(blockers)),
        )

    if change_plan.status == "no_op":
        return CandidatePatchPlan(
            status="no_op",
            adapter_id=config.adapter_id,
            source_revision=current_source_revision,
            baseline_digest=baseline.content_digest,
            ownership_policy_digest=current_ownership_digest,
            plan_digest=change_plan.plan_digest,
            candidate_id=candidate_id,
            operations=[],
            blockers=[],
        )

    payload_bytes = change_plan.merged_content.canonical_json().encode("utf-8")
    new_sha = f"sha256:{hashlib.sha256(payload_bytes).hexdigest()}"
    # FIX-004: Never fall back to baseline.file_digests for existing-file modifications
    if current_file_digest is None and not allow_create_new_file:
        return CandidatePatchPlan(
            status="blocked",
            adapter_id=config.adapter_id,
            source_revision=current_source_revision,
            baseline_digest=baseline.content_digest,
            ownership_policy_digest=current_ownership_digest,
            plan_digest=change_plan.plan_digest,
            candidate_id=candidate_id,
            operations=[],
            blockers=["missing_current_file_digest"],
        )
    op = PatchFileOperation(
        relative_path=config.content_path,
        operation="write_json",
        expected_current_digest=current_file_digest,
        new_sha256=new_sha,
        content_bytes_len=len(payload_bytes),
    )
    return CandidatePatchPlan(
        status="ready",
        adapter_id=config.adapter_id,
        source_revision=current_source_revision,
        baseline_digest=baseline.content_digest,
        ownership_policy_digest=current_ownership_digest,
        plan_digest=change_plan.plan_digest,
        candidate_id=candidate_id,
        operations=[op],
        blockers=[],
    )


def apply_patch_in_isolated_dir(
    *,
    isolated_root: Path,
    config: AdapterConfig,
    patch_plan: CandidatePatchPlan,
    change_plan: ChangePlan,
) -> dict[str, str]:
    """Preflight and apply a ready content-only patch atomically in a single-writer temp dir.

    Note: Single-file os.replace does not provide multi-file Git publication atomicity;
    cross-file/remote concurrency belongs to the later release manager (`T-702`).
    """
    if patch_plan.status == "no_op":
        return {}
    if patch_plan.status != "ready":
        raise ValueError(f"Cannot apply non-ready patch plan (status={patch_plan.status}).")
    if patch_plan.adapter_id != config.adapter_id:
        raise ValueError("Patch plan adapter identity mismatch.")
    if patch_plan.plan_digest != change_plan.plan_digest:
        raise ValueError("Patch plan digest does not match ChangePlan.")
    if change_plan.status != "ready_to_apply":
        raise ValueError("ChangePlan must be ready_to_apply before patching.")
    if change_plan.merged_content.compute_digest() != change_plan.merged_digest:
        raise ValueError("ChangePlan merged content digest mismatch.")
    recomputed_pd = ChangePlan.compute_plan_digest(
        baseline_digest=change_plan.baseline_digest,
        current_digest=change_plan.current_digest,
        proposal_digest=change_plan.proposal_digest,
        merged_digest=change_plan.merged_digest,
        status=change_plan.status,
    )
    if recomputed_pd != change_plan.plan_digest:
        raise ValueError("ChangePlan digest verification failed.")
    if len(patch_plan.operations) != 1:
        raise ValueError("Expected exactly one content-only patch operation.")
    if isolated_root.is_symlink():
        raise ValueError("Refusing to write inside symlink repository root.")

    root_resolved = isolated_root.resolve()
    allowlist = {config.content_path}
    seen_paths: set[str] = set()
    staged_payloads: list[tuple[PatchFileOperation, Path, bytes, str]] = []

    # Preflight ALL operations before mutating any file (F-057)
    for op in patch_plan.operations:
        norm_key = op.relative_path.lower()
        if norm_key in seen_paths:
            raise ValueError("Duplicate patch target path detected.")
        seen_paths.add(norm_key)

        ok, err = validate_safe_relative_content_path(op.relative_path, allowlisted_paths=allowlist)
        if not ok:
            raise ValueError(f"Rejected unsafe patch path: {err}")

        target = root_resolved / op.relative_path
        if _has_symlink_ancestor(target, root_resolved):
            raise ValueError("Refusing to traverse or write through symlink path.")
        try:
            target.resolve().relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError("Patch target escapes isolated root directory.") from exc

        # Enforce stale-write protection against actual current target bytes (F-057)
        if op.expected_current_digest is None:
            if target.exists():
                raise ValueError("Unexpected file already exists at patch target.")
        else:
            if not target.is_file():
                raise ValueError("Expected existing target file disappeared before patch.")
            with target.open("rb") as handle:
                curr_bytes = handle.read(config.max_content_bytes + 1)
            if len(curr_bytes) > config.max_content_bytes:
                raise ValueError("Current target file exceeds byte limit.")
            actual_curr_sha = f"sha256:{hashlib.sha256(curr_bytes).hexdigest()}"
            if actual_curr_sha != op.expected_current_digest:
                raise ValueError("Stale target file digest; refusing to overwrite manual edits.")

        payload_bytes = change_plan.merged_content.canonical_json().encode("utf-8")
        if len(payload_bytes) != op.content_bytes_len:
            raise ValueError("Patch payload byte length mismatch.")
        actual_sha = f"sha256:{hashlib.sha256(payload_bytes).hexdigest()}"
        if actual_sha != op.new_sha256:
            raise ValueError("Patch payload digest mismatch.")

        staged_payloads.append((op, target, payload_bytes, actual_sha))

    written: dict[str, str] = {}
    for op, target, payload_bytes, actual_sha in staged_payloads:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".careeros_port_")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(str(tmp_path), str(target))
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
        written[op.relative_path] = actual_sha

    return written
