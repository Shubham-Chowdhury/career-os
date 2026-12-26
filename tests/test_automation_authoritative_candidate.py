"""Groups A-J tests for authoritative candidate prep & CV_RELEASE core QA (`016-C`)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

from careeros.automation.candidate import (
    build_synthetic_authoritative_collector,
    build_synthetic_initial_vault_bundle,
    create_synthetic_portfolio_repo,
    prepare_authoritative_candidate,
)
from careeros.automation.pipeline import run_integrated_synthetic_pipeline
from careeros.collectors.github import GitHubCollector
from careeros.collectors.models import DiscoveryPolicy, GitHubTokenCredential, TokenScheme
from careeros.collectors.transport import HttpResponse as CollectorHttpResponse
from careeros.collectors.transport import RateLimitedGitHubClient
from careeros.cv.models import (
    ContactDisclosurePolicy,
    CVAudience,
    CVGenerationRequest,
    CVGenerationResult,
)
from careeros.cv.render_models import CVRenderResult
from careeros.errors import ReleaseError
from careeros.knowledge.enums import PublicationDestination
from careeros.portfolio.models import (
    DEFAULT_CONTENT_PATH,
    AdapterConfig,
    AdapterManifest,
    AdapterStatus,
    ChangePlan,
    PortfolioCompositionResult,
    PortfolioContent,
)
from careeros.qa.models import (
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QAGateStatus,
    QAStatus,
    verify_trusted_qa_report,
)
from careeros.vault.models import VaultStateBundle
from careeros.vault.store import FileVaultStorage, InMemoryVaultStorage

_T0 = datetime(2026, 12, 26, 2, 0, tzinfo=UTC)
_HEAD_SHA = "a" * 40
_PORTFOLIO_REV = "rev_port_c_001"
_POLICY = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])


class _FailingRouter:
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> CollectorHttpResponse:
        del method, headers, timeout_seconds, max_response_bytes
        if "repos?per_page=100" in url:
            return CollectorHttpResponse(status_code=500, body=b'{"message":"Server Error"}')
        return CollectorHttpResponse(status_code=404, body=b'{"message":"Not Found"}')


def _failing_collector() -> GitHubCollector:
    policy = DiscoveryPolicy(owner="example-synth", include_public=True, collect_releases=False)
    client = RateLimitedGitHubClient.from_policy(
        transport=_FailingRouter(),
        credential=GitHubTokenCredential(
            "ghp_synthetic_cand_fail", scheme=TokenScheme.FINE_GRAINED_PAT
        ),
        policy=policy,
        sleeper=lambda _: None,
    )
    return GitHubCollector(client=client, policy=policy)


def _setup_vault_and_repo(tmp_path: Path) -> tuple[FileVaultStorage, Path]:
    vault_dir = tmp_path / "vault"
    storage = FileVaultStorage(vault_dir)
    initial = build_synthetic_initial_vault_bundle(now=_T0, run_id="run_cand_init")
    storage.commit_bundle(initial, expected_revision="0")
    repo_dir = create_synthetic_portfolio_repo(tmp_path / "portfolio", PortfolioContent())
    return storage, repo_dir


def test_groups_a_b_c_d_authoritative_candidate_cv_release_qa(tmp_path: Path) -> None:
    storage, repo_dir = _setup_vault_and_repo(tmp_path)
    render_dir = tmp_path / "render_out"
    res = prepare_authoritative_candidate(
        run_id="run_cand_ok_001",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        portfolio_source_revision=_PORTFOLIO_REV,
        render_output_dir=render_dir,
        for_production=False,
    )
    assert res.status == "ready_for_browser_qa", res.blockers
    assert res.handoff is not None
    assert res.qa_report is not None
    assert res.pdf_bytes is not None and res.docx_bytes is not None
    assert res.portfolio_content is not None
    assert res.patch_plan is not None and res.change_plan is not None
    assert res.production_publishing_enabled is False
    assert res.external_mutation_performed is False
    assert res.release_receipts_issued is False

    # Group A & B: exact persisted vault snapshot identity across all stages
    reloaded, rev_handle = storage.load_bundle()
    assert res.handoff.vault_revision == rev_handle.revision_id
    assert res.handoff.snapshot_digest == reloaded.knowledge.compute_digest()
    assert res.handoff.portfolio_source_revision == _PORTFOLIO_REV
    assert res.handoff.portfolio_source_revision != res.handoff.vault_revision
    assert res.qa_report.bindings.snapshot_digest == res.handoff.snapshot_digest

    # Group C: real hosted Typst PDF & DOCX artifact bytes match handoff digests
    actual_pdf_sha = f"sha256:{hashlib.sha256(res.pdf_bytes).hexdigest()}"
    actual_docx_sha = f"sha256:{hashlib.sha256(res.docx_bytes).hexdigest()}"
    assert res.pdf_bytes.startswith(b"%PDF-")
    assert res.handoff.cv_pdf_digest == actual_pdf_sha
    assert res.handoff.cv_docx_digest == actual_docx_sha
    assert res.handoff.portfolio_content_digest == res.portfolio_content.compute_digest()
    assert res.handoff.patch_plan_digest == res.patch_plan.plan_digest
    assert res.handoff.change_plan_digest == res.change_plan.plan_digest

    # Group D: all 7 core QA gates PASS with CV_RELEASE; browser gates remain NOT_RUN
    gate_map = {g.gate_id: g for g in res.qa_report.gates}
    for gid in REQUIRED_CORE_GATE_IDS:
        assert gate_map[gid].status == QAGateStatus.PASS, (gid, gate_map[gid].finding_codes)
    for gid in REQUIRED_BROWSER_GATE_IDS:
        assert gate_map[gid].status == QAGateStatus.NOT_RUN
    assert res.qa_report.status == QAStatus.CORE_PASSED
    assert res.qa_report.core_qa_passed is True
    assert res.qa_report.release_ready is False
    assert res.handoff.release_ready is False
    assert res.handoff.browser_qa_status == "not_run"

    # Group H: browser NOT_RUN prevents release authorization via verify_trusted_qa_report()
    ok_auth, auth_errs = verify_trusted_qa_report(
        res.qa_report,
        expected_bindings=res.qa_report.bindings,
        expected_candidate_id="cand_001",
        allow_synthetic=True,
    )
    assert not ok_auth
    assert "release_qa_incomplete" in auth_errs
    assert "required_gate_not_passing" in auth_errs

    # Group J: authoritative synthetic portfolio repo was NOT mutated
    repo_json = (repo_dir / DEFAULT_CONTENT_PATH).read_text(encoding="utf-8")
    assert repo_json == PortfolioContent().canonical_json()


def test_group_c_temp_dir_render_scope_without_explicit_output_dir(tmp_path: Path) -> None:
    storage, repo_dir = _setup_vault_and_repo(tmp_path)
    res = prepare_authoritative_candidate(
        run_id="run_cand_tmp_001",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        render_output_dir=None,
        for_production=False,
    )
    assert res.status == "ready_for_browser_qa", res.blockers
    assert res.pdf_bytes is not None and res.docx_bytes is not None
    assert res.pdf_bytes.startswith(b"%PDF-")


def test_group_e_incomplete_reconciliation_blocks_candidate(tmp_path: Path) -> None:
    storage, repo_dir = _setup_vault_and_repo(tmp_path)
    res = prepare_authoritative_candidate(
        run_id="run_cand_inc_001",
        vault_storage=storage,
        collector=_failing_collector(),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res.status == "blocked"
    assert "reconciliation_incomplete" in res.blockers
    assert res.handoff is None


def test_group_f_cv_generation_and_render_failures_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import careeros.automation.candidate as cand_mod

    storage, repo_dir = _setup_vault_and_repo(tmp_path)

    def _bad_gen(*_args: object, **_kwargs: object) -> CVGenerationResult:
        return CVGenerationResult(
            status="blocked",
            audience=CVAudience.PUBLIC,
            destination=PublicationDestination.PUBLIC_CV,
            blockers=["forced_cv_gen_block"],
        )

    monkeypatch.setattr(cand_mod, "generate_cv_candidate", _bad_gen)
    res_gen = prepare_authoritative_candidate(
        run_id="run_cand_f_gen",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_gen.status == "blocked"
    assert "forced_cv_gen_block" in res_gen.blockers

    monkeypatch.undo()

    def _bad_render(*_args: object, **_kwargs: object) -> CVRenderResult:
        return CVRenderResult(
            status="blocked",
            audience=CVAudience.PUBLIC,
            destination=PublicationDestination.PUBLIC_CV,
            template_id="default",
            template_version="1.0.0",
            template_digest=f"sha256:{'0' * 64}",
            blockers=["forced_render_fail"],
            rendered_at=_T0,
        )

    monkeypatch.setattr(cand_mod, "render_cv_documents", _bad_render)
    res_rnd = prepare_authoritative_candidate(
        run_id="run_cand_f_rnd",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_rnd.status == "blocked"
    assert "forced_render_fail" in res_rnd.blockers


def test_group_f_missing_or_tampered_artifact_bytes_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import careeros.automation.candidate as cand_mod

    storage, repo_dir = _setup_vault_and_repo(tmp_path)
    orig_render = cand_mod._render_pdf_and_docx

    def _missing_bytes(
        *,
        snapshot: VaultStateBundle,
        cv_req: CVGenerationRequest,
        cv_res_obj: object,
        owner_contact_policy: ContactDisclosurePolicy,
        eval_time: datetime,
        out_dir: Path,
    ) -> tuple[CVRenderResult, bytes | None, bytes | None]:
        res, _pdf, docx = orig_render(
            snapshot=snapshot,
            cv_req=cv_req,
            cv_res_obj=cv_res_obj,
            owner_contact_policy=owner_contact_policy,
            eval_time=eval_time,
            out_dir=out_dir,
        )
        return res, None, docx

    monkeypatch.setattr(cand_mod, "_render_pdf_and_docx", _missing_bytes)
    res_miss = prepare_authoritative_candidate(
        run_id="run_cand_f_miss",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_miss.status == "blocked"
    assert "cv_artifact_bytes_missing" in res_miss.blockers

    def _tampered_bytes(
        *,
        snapshot: VaultStateBundle,
        cv_req: CVGenerationRequest,
        cv_res_obj: object,
        owner_contact_policy: ContactDisclosurePolicy,
        eval_time: datetime,
        out_dir: Path,
    ) -> tuple[CVRenderResult, bytes | None, bytes | None]:
        res, pdf, docx = orig_render(
            snapshot=snapshot,
            cv_req=cv_req,
            cv_res_obj=cv_res_obj,
            owner_contact_policy=owner_contact_policy,
            eval_time=eval_time,
            out_dir=out_dir,
        )
        return res, (pdf or b"") + b"tampered", docx

    monkeypatch.setattr(cand_mod, "_render_pdf_and_docx", _tampered_bytes)
    res_tamp = prepare_authoritative_candidate(
        run_id="run_cand_f_tamp",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_tamp.status == "blocked"
    assert "cv_artifact_digest_mismatch" in res_tamp.blockers


def test_group_g_portfolio_composition_and_adapter_failures_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import careeros.automation.candidate as cand_mod

    storage, repo_dir = _setup_vault_and_repo(tmp_path)

    def _bad_port(*_args: object, **_kwargs: object) -> PortfolioCompositionResult:
        return PortfolioCompositionResult(
            status="blocked", content=None, blockers=["forced_port_block"]
        )

    monkeypatch.setattr(cand_mod, "compose_public_portfolio_content", _bad_port)
    res_comp = prepare_authoritative_candidate(
        run_id="run_cand_g_comp",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_comp.status == "blocked"
    assert "forced_port_block" in res_comp.blockers

    monkeypatch.undo()

    def _bad_adapter(*_args: object, **_kwargs: object) -> AdapterManifest:
        return AdapterManifest(
            adapter_id=AdapterConfig().adapter_id,
            status=AdapterStatus.INVALID_CONTENT,
            issues=["forced_adapter_fail"],
        )

    monkeypatch.setattr(cand_mod, "discover_portfolio_adapter", _bad_adapter)
    res_adp = prepare_authoritative_candidate(
        run_id="run_cand_g_adp",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_adp.status == "blocked"
    assert "forced_adapter_fail" in res_adp.blockers

    monkeypatch.undo()

    def _bad_change_plan(*_args: object, **_kwargs: object) -> ChangePlan:
        sha = f"sha256:{'1' * 64}"
        return ChangePlan(
            status="blocked",
            baseline_digest=sha,
            current_digest=sha,
            proposal_digest=sha,
            merged_digest=sha,
            merged_content=PortfolioContent(),
            plan_digest=sha,
            blockers=["forced_change_conflict"],
        )

    monkeypatch.setattr(cand_mod, "plan_three_way_changes", _bad_change_plan)
    res_cp = prepare_authoritative_candidate(
        run_id="run_cand_g_cp",
        vault_storage=storage,
        collector=build_synthetic_authoritative_collector(_HEAD_SHA),
        portfolio_repo_root=repo_dir,
        owner_contact_policy=_POLICY,
        now=_T0,
        for_production=False,
    )
    assert res_cp.status == "blocked"
    assert "forced_change_conflict" in res_cp.blockers


def test_group_i_j_fixture_demo_distinction_and_production_disabled(tmp_path: Path) -> None:
    storage = InMemoryVaultStorage(
        build_synthetic_initial_vault_bundle(now=_T0, run_id="run_cand_prod_init")
    )
    repo_dir = create_synthetic_portfolio_repo(tmp_path / "portfolio_prod", PortfolioContent())

    # Group J: production execution unconditionally rejected
    with pytest.raises(ReleaseError) as exc:
        prepare_authoritative_candidate(
            run_id="run_cand_prod_001",
            vault_storage=storage,
            collector=build_synthetic_authoritative_collector(_HEAD_SHA),
            portfolio_repo_root=repo_dir,
            owner_contact_policy=_POLICY,
            now=_T0,
            for_production=True,
        )
    assert exc.value.code == "PRODUCTION_PUBLISHING_DISABLED"

    # Group I: legacy fixture-only demo remains explicitly separate (cp7_status pending)
    legacy = run_integrated_synthetic_pipeline(
        run_id="run_legacy_sep_001",
        now=_T0,
        render_cv_artifacts=False,
    )
    assert legacy.summary["cp7_status"] == "pending_hosted_verification"
    assert legacy.summary["browser_qa_status"] == "not_run"
    assert legacy.summary["core_qa_release_ready"] is False
