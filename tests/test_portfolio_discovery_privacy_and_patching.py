"""Groups B, C, F, G, I, and J tests for portfolio discovery, privacy, patching, and CLI."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime
from io import StringIO
from pathlib import Path

import pytest

from careeros.cli import main as cli_main
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.entities import ApprovalRecord
from careeros.knowledge.enums import ProvenanceSource, PublicationDestination
from careeros.knowledge.privacy import record_content_digest
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.portfolio.discovery import discover_portfolio_adapter, extract_portfolio_content
from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    DEFAULT_PUBLIC_CV_PATH,
    AdapterConfig,
    AdapterStatus,
    PortfolioContent,
    PortfolioProject,
    PortfolioPublicCV,
)
from careeros.portfolio.ownership import compute_ownership_policy_digest
from careeros.portfolio.patching import (
    apply_patch_in_isolated_dir,
    plan_content_patch,
    validate_safe_relative_content_path,
)
from careeros.portfolio.service import reconcile_portfolio_candidate, validate_portfolio_content
from careeros.portfolio.synthetic import build_synthetic_portfolio_baseline


def test_group_f_adapter_discovery_and_hardcoded_tsx_fail_closed(tmp_path: Path) -> None:
    cfg = AdapterConfig()

    # Missing repo root
    miss_root = discover_portfolio_adapter(tmp_path / "nope", cfg)
    assert miss_root.status == AdapterStatus.MISSING_CONTENT_FILE

    # Hardcoded TSX portfolio (Portfolio-v2 style) fails closed
    tsx_repo = tmp_path / "tsx_repo"
    (tsx_repo / "src" / "components").mkdir(parents=True)
    (tsx_repo / "src" / "components" / "Projects.tsx").write_text(
        "export const realProjects = [];", encoding="utf-8"
    )
    tsx_man = discover_portfolio_adapter(tsx_repo, cfg)
    assert tsx_man.status == AdapterStatus.UNSUPPORTED_HARDCODED_TSX
    assert "hardcoded_tsx_component_detected" in tsx_man.issues

    # Moved content file detected
    moved_repo = tmp_path / "moved_repo"
    (moved_repo / "src" / "alt").mkdir(parents=True)
    (moved_repo / "src" / "alt" / "portfolio-content.json").write_text("{}", encoding="utf-8")
    moved_man = discover_portfolio_adapter(moved_repo, cfg)
    assert moved_man.status == AdapterStatus.MOVED_CONTENT_FILE

    # Invalid JSON / duplicate keys rejected
    bad_repo = tmp_path / "bad_repo"
    cfile = bad_repo / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)
    cfile.write_text('{"schema_version":"1.0.0","schema_version":"1.0.0"}', encoding="utf-8")
    bad_man = discover_portfolio_adapter(bad_repo, cfg)
    assert bad_man.status == AdapterStatus.INVALID_CONTENT

    # Contract/schema version mismatch
    ver_repo = tmp_path / "ver_repo"
    vfile = ver_repo / DEFAULT_CONTENT_PATH
    vfile.parent.mkdir(parents=True)
    vfile.write_text('{"schema_version":"2.0.0"}', encoding="utf-8")
    ver_man = discover_portfolio_adapter(ver_repo, cfg)
    assert ver_man.status == AdapterStatus.CONTRACT_CHANGED

    # Valid React/Vite JSON portfolio
    ok_repo = tmp_path / "ok_repo"
    ofile = ok_repo / DEFAULT_CONTENT_PATH
    ofile.parent.mkdir(parents=True)
    (ok_repo / "package.json").write_text(
        '{"name":"portfolio","dependencies":{"react":"19.0.0"},"devDependencies":{"vite":"6.0.0"}}',
        encoding="utf-8",
    )
    sample = build_synthetic_portfolio_baseline().content
    ofile.write_text(sample.canonical_json(), encoding="utf-8")
    ok_man = discover_portfolio_adapter(ok_repo, cfg)
    assert ok_man.status == AdapterStatus.READY
    assert ok_man.framework_detected == "react_vite_json"

    extracted, sha = extract_portfolio_content(ok_repo, cfg)
    assert extracted.compute_digest() == sample.compute_digest()
    assert sha.startswith("sha256:")


def test_group_g_patch_path_security_and_isolated_apply(tmp_path: Path) -> None:
    allow = {DEFAULT_CONTENT_PATH}
    bad_paths = [
        "../escape.json",
        "/etc/passwd",
        "C:\\Windows\\System32\\x.json",
        ".git/config",
        ".github/workflows/ci.yml",
        "package.json",
        "src/components/Projects.tsx",
        "src/index.css",
        "src/data/PORTFOLIO-CONTENT.json",
        "src/data/other.json",
    ]
    for bp in bad_paths:
        ok, err = validate_safe_relative_content_path(bp, allowlisted_paths=allow)
        assert not ok and err is not None, bp

    ok, err = validate_safe_relative_content_path(DEFAULT_CONTENT_PATH, allowlisted_paths=allow)
    assert ok and err is None

    # Stale revision & digest rejected
    base = build_synthetic_portfolio_baseline()
    cfg = AdapterConfig()
    c_upd = base.content.model_copy(
        update={
            "projects": [
                base.content.projects[0].model_copy(update={"summary": "Updated."}),
                base.content.projects[1],
            ]
        }
    )
    plan = plan_three_way_changes(baseline_a=base, current_b=base.content, proposal_c=c_upd)
    stale_patch = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=f"sha256:{'0' * 64}",
        current_source_revision="stale_rev",
        current_ownership_digest=base.ownership_policy_digest,
    )
    assert stale_patch.status == "blocked"
    assert "stale_current_content_digest" in stale_patch.blockers

    # Ready patch applies atomically inside isolated directory (file initially absent)
    ready_patch = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=base.content_digest,
        current_source_revision=base.source_revision,
        current_ownership_digest=compute_ownership_policy_digest(),
        current_file_digest=None,
        allow_create_new_file=True,
    )
    assert ready_patch.status == "ready"
    iso_dir = tmp_path / "isolated"
    iso_file = iso_dir / DEFAULT_CONTENT_PATH
    iso_file.parent.mkdir(parents=True)
    iso_file.write_text("stale", encoding="utf-8")
    stale_apply_patch = ready_patch.model_copy(
        update={
            "operations": [
                ready_patch.operations[0].model_copy(
                    update={"expected_current_digest": f"sha256:{'b' * 64}"}
                )
            ]
        }
    )
    # Stale target file digest fails closed without overwriting human edits
    with pytest.raises(ValueError, match="Stale target file digest"):
        apply_patch_in_isolated_dir(
            isolated_root=iso_dir, config=cfg, patch_plan=stale_apply_patch, change_plan=plan
        )
    assert iso_file.read_text(encoding="utf-8") == "stale"

    # Matching current file digest applies atomically
    real_sha = f"sha256:{hashlib.sha256(iso_file.read_bytes()).hexdigest()}"
    matched_patch = plan_content_patch(
        config=cfg,
        baseline=base,
        change_plan=plan,
        current_content_digest=base.content_digest,
        current_source_revision="rev_current_002",
        current_ownership_digest=compute_ownership_policy_digest(),
        current_file_digest=real_sha,
    )
    written = apply_patch_in_isolated_dir(
        isolated_root=iso_dir, config=cfg, patch_plan=matched_patch, change_plan=plan
    )
    assert DEFAULT_CONTENT_PATH in written
    assert iso_file.is_file()


def test_group_b_c_i_composition_privacy_and_integration(tmp_path: Path) -> None:
    snap = build_synthetic_cv_snapshot()
    # Without PUBLIC_PORTFOLIO approvals, nothing private leaks (fail-closed)
    comp_none = compose_public_portfolio_content(snap, evaluation_date=date(2026, 12, 20))
    assert comp_none.status == "ready" and comp_none.content is not None
    assert comp_none.content.projects == []

    # Add explicit PUBLIC_PORTFOLIO approval for public project only
    pub_proj = next(p for p in snap.projects if p.id == "proj_cvpub01")
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    port_appr = ApprovalRecord(
        id="appr_port01",
        target_id=pub_proj.id,
        target_digest=record_content_digest(pub_proj),
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        decision="approved",
        approved_at=ts,
        approver="owner",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    snap_port = snap.model_copy(update={"approvals": [*snap.approvals, port_appr]})
    pub_cv = PortfolioPublicCV(
        artifact_id="cvpub_demo01",
        sha256=f"sha256:{'a' * 64}",
        version="1.0.0",
    )
    # Unverified caller-supplied public_cv is blocked (F-064)
    comp_unv_cv = compose_public_portfolio_content(
        snap_port,
        evaluation_date=date(2026, 12, 20),
        public_cv=pub_cv,
        allowed_download_path=pub_cv.download_path,
    )
    assert comp_unv_cv.status == "blocked"
    assert "public_cv_missing_render_authorization" in comp_unv_cv.blockers

    # Explicit PUBLIC_PORTFOLIO approvals for project + its claim allow composition
    pub_claim = next(c for c in snap.claims if c.entity_id == "proj_cvpub01")
    claim_appr = ApprovalRecord(
        id="appr_portc1",
        target_id=pub_claim.id,
        target_digest=record_content_digest(pub_claim),
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        decision="approved",
        approved_at=ts,
        approver="owner",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    snap_port_full = snap_port.model_copy(update={"approvals": [*snap_port.approvals, claim_appr]})
    comp = compose_public_portfolio_content(
        snap_port_full,
        evaluation_date=date(2026, 12, 20),
    )
    assert comp.status == "ready" and comp.content is not None
    assert [p.id for p in comp.content.projects] == ["proj_cvpub01"]
    valid_ok, errs = validate_portfolio_content(comp.content)
    assert valid_ok is True and errs == []

    # Secret / unsafe URL validation catches leaks
    bad_content = PortfolioContent(
        projects=[
            PortfolioProject(
                id="proj_leak01",
                title="Leaky Project",
                summary="Contains ev_secret01 internal ID.",
                github_url="javascript:alert(1)",
            )
        ]
    )
    ok_bad, errs_bad = validate_portfolio_content(bad_content)
    assert not ok_bad
    assert "secret_or_internal_id_leak" in errs_bad
    assert "unsafe_project_github_url:proj_leak01" in errs_bad

    # End-to-end service integration against isolated repo fixture
    repo_dir = tmp_path / "portfolio_repo"
    cfile = repo_dir / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)
    base = build_synthetic_portfolio_baseline()
    cfile.write_text(base.content.canonical_json(), encoding="utf-8")
    change_plan, patch_plan, svc_errs = reconcile_portfolio_candidate(
        snapshot=snap_port_full,
        repo_root=repo_dir,
        baseline=base,
        evaluation_date=date(2026, 12, 20),
        current_source_revision="rev_current_002",
    )
    assert svc_errs == []
    assert change_plan is not None and patch_plan is not None


def test_group_j_cli_portfolio_commands(tmp_path: Path) -> None:
    out_d, err_d = StringIO(), StringIO()
    assert cli_main(["portfolio", "demo"], stdout=out_d, stderr=err_d) == 0
    demo = json.loads(out_d.getvalue())
    assert demo["status"] == "ok"
    assert demo["synthetic_demo"] is True
    assert demo["plan_status"] == "awaiting_approval"
    assert demo["patch_status"] == "blocked"
    assert demo["live_portfolio_modified"] is False

    repo_dir = tmp_path / "cli_repo"
    cfile = repo_dir / DEFAULT_CONTENT_PATH
    cfile.parent.mkdir(parents=True)
    cfile.write_text(
        build_synthetic_portfolio_baseline().content.canonical_json(), encoding="utf-8"
    )

    out_i, err_i = StringIO(), StringIO()
    assert (
        cli_main(["portfolio", "inspect", "--repo-root", str(repo_dir)], stdout=out_i, stderr=err_i)
        == 0
    )
    assert json.loads(out_i.getvalue())["status"] == "ready"

    # A. Valid portfolio with public CV metadata + exact matching allowlist -> valid
    out_v, err_v = StringIO(), StringIO()
    assert (
        cli_main(
            [
                "portfolio",
                "validate",
                "--repo-root",
                str(repo_dir),
                "--allowed-cv-download-path",
                DEFAULT_PUBLIC_CV_PATH,
            ],
            stdout=out_v,
            stderr=err_v,
        )
        == 0
    )
    assert json.loads(out_v.getvalue())["status"] == "valid"

    # B. Same portfolio without allowlist -> invalid (fail-closed)
    out_na, err_na = StringIO(), StringIO()
    assert (
        cli_main(
            ["portfolio", "validate", "--repo-root", str(repo_dir)],
            stdout=out_na,
            stderr=err_na,
        )
        == 0
    )
    na_res = json.loads(out_na.getvalue())
    assert na_res["status"] == "invalid"
    assert "unsafe_public_cv_path" in na_res["errors"]

    # C. Same portfolio with mismatching allowlist -> invalid
    out_mm, err_mm = StringIO(), StringIO()
    assert (
        cli_main(
            [
                "portfolio",
                "validate",
                "--repo-root",
                str(repo_dir),
                "--allowed-cv-download-path",
                "public/cv/other.pdf",
            ],
            stdout=out_mm,
            stderr=err_mm,
        )
        == 0
    )
    mm_res = json.loads(out_mm.getvalue())
    assert mm_res["status"] == "invalid"
    assert "unsafe_public_cv_path" in mm_res["errors"]

    # D. Portfolio without public CV metadata and without allowlist -> valid
    no_cv_dir = tmp_path / "cli_no_cv"
    nc_file = no_cv_dir / DEFAULT_CONTENT_PATH
    nc_file.parent.mkdir(parents=True)
    nc_file.write_text(
        build_synthetic_portfolio_baseline()
        .content.model_copy(update={"public_cv": None})
        .canonical_json(),
        encoding="utf-8",
    )
    out_nc, err_nc = StringIO(), StringIO()
    assert (
        cli_main(
            ["portfolio", "validate", "--repo-root", str(no_cv_dir)],
            stdout=out_nc,
            stderr=err_nc,
        )
        == 0
    )
    assert json.loads(out_nc.getvalue())["status"] == "valid"

    # E. Unsafe path cannot be authorized by passing the same unsafe value as allowlist
    unsafe_dir = tmp_path / "cli_unsafe_cv"
    uf_file = unsafe_dir / DEFAULT_CONTENT_PATH
    uf_file.parent.mkdir(parents=True)
    uf_content = build_synthetic_portfolio_baseline().content.model_copy(
        update={
            "public_cv": PortfolioPublicCV(
                artifact_id="cvpub_u01",
                download_path="../evil.pdf",
                sha256=f"sha256:{'a' * 64}",
            )
        }
    )
    uf_file.write_text(uf_content.canonical_json(), encoding="utf-8")
    out_uf, err_uf = StringIO(), StringIO()
    assert (
        cli_main(
            [
                "portfolio",
                "validate",
                "--repo-root",
                str(unsafe_dir),
                "--allowed-cv-download-path",
                "../evil.pdf",
            ],
            stdout=out_uf,
            stderr=err_uf,
        )
        == 0
    )
    uf_res = json.loads(out_uf.getvalue())
    assert uf_res["status"] == "invalid"
    assert "unsafe_public_cv_path" in uf_res["errors"]
