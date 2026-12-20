"""Deterministic synthetic fixtures and CLI demo for Portfolio Adapter (`MOD-06B`)."""

from __future__ import annotations

from datetime import UTC, datetime

from careeros.portfolio.merge import plan_three_way_changes
from careeros.portfolio.models import (
    AdapterConfig,
    BaselineSnapshot,
    PortfolioCertification,
    PortfolioContent,
    PortfolioProject,
    PortfolioPublicCV,
    PortfolioSkill,
)
from careeros.portfolio.ownership import compute_ownership_policy_digest
from careeros.portfolio.patching import plan_content_patch


def build_synthetic_portfolio_baseline() -> BaselineSnapshot:
    """Build deterministic synthetic published baseline (`A`)."""
    ts = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    content = PortfolioContent(
        projects=[
            PortfolioProject(
                id="proj_alpha",
                title="Alpha Telemetry",
                category="Featured",
                summary="Baseline telemetry summary.",
                technologies=["Python"],
                github_url="https://github.com/synth-owner/alpha",
                image_ref="/images/alpha-v1.png",
                featured=True,
                display_order=0,
            ),
            PortfolioProject(
                id="proj_beta",
                title="Beta Scheduler",
                category="Engineering",
                summary="Baseline scheduler summary.",
                technologies=["TypeScript"],
                github_url="https://github.com/synth-owner/beta",
                image_ref="/images/beta-v1.png",
                featured=False,
                display_order=1,
            ),
        ],
        certifications=[],
        skills=[
            PortfolioSkill(
                id="skill_py01",
                name="Python",
                category="Languages",
                project_ids=["proj_alpha"],
            )
        ],
        public_cv=PortfolioPublicCV(
            artifact_id="cvpub_001",
            sha256=f"sha256:{'a' * 64}",
            version="1.0.0",
        ),
        custom_sections={"notes": "Owner custom section."},
    )
    return BaselineSnapshot(
        adapter_id="adp_json_content_v1",
        source_revision="rev_base_001",
        content=content,
        content_digest=content.compute_digest(),
        file_digests={"src/data/portfolio-content.json": f"sha256:{'b' * 64}"},
        presentation_digests={"src/App.tsx": f"sha256:{'c' * 64}"},
        ownership_policy_digest=compute_ownership_policy_digest(),
        recorded_at=ts,
    )


def run_synthetic_portfolio_demo() -> dict[str, object]:
    """Run zero-network synthetic portfolio reconciliation demo (no private data)."""
    baseline = build_synthetic_portfolio_baseline()
    cfg = AdapterConfig()

    # Current B: owner replaced alpha image & edited alpha summary (creates conflict)
    current_b = PortfolioContent(
        projects=[
            baseline.content.projects[1].model_copy(deep=True),  # manual reorder
            baseline.content.projects[0].model_copy(
                update={
                    "summary": "Owner handcrafted alpha summary.",
                    "image_ref": "/images/alpha-owner.png",
                }
            ),
        ],
        certifications=[],
        skills=list(baseline.content.skills),
        public_cv=baseline.content.public_cv,
        custom_sections={"notes": "Owner custom section."},
    )

    # Proposal C: updates beta cleanly, adds gamma + cert, conflicts on alpha summary
    proposal_c = PortfolioContent(
        projects=[
            baseline.content.projects[0].model_copy(
                update={"summary": "CareerOS proposed alpha summary."}
            ),
            baseline.content.projects[1].model_copy(
                update={"summary": "Updated scheduler summary from evidence."}
            ),
            PortfolioProject(
                id="proj_gamma",
                title="Gamma Pipeline",
                category="Engineering",
                summary="New eligible project.",
                technologies=["Python", "SQL"],
                github_url="https://github.com/synth-owner/gamma",
                featured=False,
                display_order=2,
            ),
        ],
        certifications=[
            PortfolioCertification(
                id="cert_cloud01",
                title="Synthetic Cloud Architect",
                issuer="Synthetic Institute",
                issue_date="2026-11-01",
                verification_url="https://verify.example.com/cloud01",
                status="active",
            )
        ],
        skills=list(baseline.content.skills),
        public_cv=baseline.content.public_cv,
    )

    plan = plan_three_way_changes(
        baseline_a=baseline,
        current_b=current_b,
        proposal_c=proposal_c,
        current_presentation_digests=baseline.presentation_digests,
    )
    patch_plan = plan_content_patch(
        config=cfg,
        baseline=baseline,
        change_plan=plan,
        current_content_digest=baseline.content_digest,
        current_source_revision=baseline.source_revision,
        current_ownership_digest=baseline.ownership_policy_digest,
    )
    return {
        "status": "ok",
        "synthetic_demo": True,
        "plan_status": plan.status,
        "patch_status": patch_plan.status,
        "conflict_reasons": sorted({c.reason.value for c in plan.conflicts}),
        "applied_count": sum(1 for ch in plan.changes if ch.action == "apply"),
        "preserved_owner_count": sum(1 for ch in plan.changes if ch.action == "keep_owner"),
        "live_portfolio_modified": False,
    }
