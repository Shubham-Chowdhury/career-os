"""Nine-dimensional deterministic project scoring (`MOD-05`, `docs/AI_ML_STRATEGY.md`)."""

from __future__ import annotations

import math
import re

from careeros.ranking.models import (
    DimensionAssessment,
    EvidenceConfidence,
    ProjectFeatureVector,
    ProjectScore,
    RankingPolicy,
    RankingReasonCode,
    ScoringDimension,
)

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


def _make_assessment(
    *,
    dim: ScoringDimension,
    score: int,
    weight: int,
    evidence_ids: list[str],
    confidence: EvidenceConfidence,
    reason_code: str,
    missing_signals: list[str] | None = None,
    applied_caps: list[str] | None = None,
) -> DimensionAssessment:
    clamped = max(0, min(100, score))
    bp = clamped * weight
    return DimensionAssessment(
        dimension=dim,
        normalised_score=clamped,
        weight=weight,
        weighted_contribution_bp=bp,
        weighted_contribution=bp / 100.0,
        supporting_evidence_ids=list(evidence_ids),
        confidence=confidence,
        reason_code=reason_code,
        missing_signals=list(missing_signals or []),
        applied_caps=list(applied_caps or []),
    )


def _score_technical_complexity(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.structural_signals and fv.verified_feature_count == 0:
        return _make_assessment(
            dim=ScoringDimension.TECHNICAL_COMPLEXITY,
            score=0,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="MISSING_AST_OR_STRUCTURAL_EVIDENCE",
            missing_signals=["structural_complexity"],
        )
    if not fv.structural_signals:
        score = min(30, 15 + fv.verified_feature_count * 5)
        return _make_assessment(
            dim=ScoringDimension.TECHNICAL_COMPLEXITY,
            score=score,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.PARTIAL,
            reason_code="VERIFIED_FEATURES_ONLY",
            missing_signals=["ast_depth_or_architecture"],
        )
    sig_set = set(fv.structural_signals)
    if sig_set & {"distributed", "algorithmic", "async_concurrency"}:
        base = 66 + min(34, len(sig_set) * 8 + fv.verified_feature_count * 4)
    elif "multi_module" in sig_set or "db_or_api" in sig_set:
        base = 35 + min(30, len(sig_set) * 10 + fv.verified_feature_count * 4)
    else:
        base = 30
    return _make_assessment(
        dim=ScoringDimension.TECHNICAL_COMPLEXITY,
        score=min(100, base),
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.VERIFIED,
        reason_code="STRUCTURAL_COMPLEXITY_EVIDENCED",
    )


def _score_career_relevance(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.career_goals:
        return _make_assessment(
            dim=ScoringDimension.CAREER_RELEVANCE,
            score=50,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="NEUTRAL_EMPTY_CAREER_GOALS",
            missing_signals=["career_goals"],
        )
    if not fv.skills:
        return _make_assessment(
            dim=ScoringDimension.CAREER_RELEVANCE,
            score=0,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="MISSING_VERIFIED_SKILLS",
            missing_signals=["verified_skills"],
        )
    skill_tokens = {tok for s in fv.skills for tok in _TOKEN_RE.findall(s.lower())}
    goal_tokens = {tok for g in fv.career_goals for tok in _TOKEN_RE.findall(g.lower())}
    if not skill_tokens or not goal_tokens:
        return _make_assessment(
            dim=ScoringDimension.CAREER_RELEVANCE,
            score=0,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.PARTIAL,
            reason_code="NO_TOKEN_OVERLAP",
        )
    jaccard = len(skill_tokens & goal_tokens) / len(skill_tokens | goal_tokens)
    score = int(round(jaccard * 100))
    return _make_assessment(
        dim=ScoringDimension.CAREER_RELEVANCE,
        score=score,
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.VERIFIED,
        reason_code="JACCARD_SKILL_GOAL_MATCH",
    )


def _score_engineering_quality(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.quality_config_signals and not fv.quality_checks_verified:
        return _make_assessment(
            dim=ScoringDimension.ENGINEERING_QUALITY,
            score=25,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="UNKNOWN_MANIFEST_DEFAULT_25",
            missing_signals=["quality_configs"],
        )
    base = min(75, len(fv.quality_config_signals) * 20)
    if fv.quality_checks_verified:
        score = min(100, base + 25)
        conf = EvidenceConfidence.VERIFIED
        reason = "QUALITY_CHECKS_VERIFIED"
        caps: list[str] = []
    else:
        score = min(75, max(25, base))
        conf = EvidenceConfidence.PARTIAL
        reason = "QUALITY_CONFIG_PRESENT_UNVERIFIED_EXECUTION"
        caps = ["unverified_quality_execution_cap_75"]
    return _make_assessment(
        dim=ScoringDimension.ENGINEERING_QUALITY,
        score=score,
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=conf,
        reason_code=reason,
        applied_caps=caps,
    )


def _score_usefulness(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.usefulness_signals and not fv.has_demo_url:
        return _make_assessment(
            dim=ScoringDimension.USEFULNESS,
            score=0,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="MISSING_USEFULNESS_EVIDENCE",
            missing_signals=["usefulness_signals"],
        )
    sigs = set(fv.usefulness_signals)
    if sigs & {"cli_entrypoint", "library_utility", "web_app"}:
        base = 50 + min(20, len(sigs) * 10)
    else:
        base = 30
    if fv.has_demo_url:
        score = min(100, base + 30)
        return _make_assessment(
            dim=ScoringDimension.USEFULNESS,
            score=score,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.VERIFIED,
            reason_code="FUNCTIONAL_TOOL_WITH_DEMO_URL",
        )
    return _make_assessment(
        dim=ScoringDimension.USEFULNESS,
        score=min(70, base),
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.PARTIAL,
        reason_code="FUNCTIONAL_TOOL_NO_DEMO_CAP_70",
        applied_caps=["missing_demo_url_cap_70"],
    )


def _score_originality(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if fv.is_fork:
        if fv.original_diff_pct is not None and fv.original_diff_pct <= 20:
            return _make_assessment(
                dim=ScoringDimension.ORIGINALITY,
                score=min(30, max(10, fv.original_diff_pct)),
                weight=weight,
                evidence_ids=fv.evidence_ids,
                confidence=EvidenceConfidence.VERIFIED,
                reason_code="TUTORIAL_OR_FORK_CAP_30",
                applied_caps=["tutorial_or_fork_cap_30"],
            )
        if fv.original_diff_pct is not None:
            return _make_assessment(
                dim=ScoringDimension.ORIGINALITY,
                score=min(85, 30 + (fv.original_diff_pct // 2)),
                weight=weight,
                evidence_ids=fv.evidence_ids,
                confidence=EvidenceConfidence.PARTIAL,
                reason_code="FORK_WITH_ORIGINAL_DIFF",
            )
        return _make_assessment(
            dim=ScoringDimension.ORIGINALITY,
            score=30,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.PARTIAL,
            reason_code="FORK_UNKNOWN_DIFF_CAP_30",
            missing_signals=["original_diff_pct"],
            applied_caps=["tutorial_or_fork_cap_30"],
        )
    if not fv.evidence_ids:
        return _make_assessment(
            dim=ScoringDimension.ORIGINALITY,
            score=50,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="UNKNOWN_PROVENANCE_NEUTRAL_50",
            missing_signals=["originality_provenance"],
        )
    return _make_assessment(
        dim=ScoringDimension.ORIGINALITY,
        score=100,
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.VERIFIED,
        reason_code="ORIGINAL_NON_FORK_PROJECT",
    )


def _score_maturity(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if fv.commit_span_days is None and not fv.has_releases and not fv.maintained:
        return _make_assessment(
            dim=ScoringDimension.MATURITY,
            score=20,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="MISSING_COMMIT_HISTORY_DEFAULT_20",
            missing_signals=["commit_span_days"],
        )
    span = fv.commit_span_days or 0
    if span <= 1 and not fv.has_releases:
        return _make_assessment(
            dim=ScoringDimension.MATURITY,
            score=20,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.PARTIAL,
            reason_code="SINGLE_COMMIT_IMPORT_20",
        )
    span_score = int(round(min(70.0, math.log1p(span) * 14.0)))
    bonus = (20 if fv.has_releases else 0) + (10 if fv.maintained else 0)
    return _make_assessment(
        dim=ScoringDimension.MATURITY,
        score=min(100, max(20, span_score + bonus)),
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.VERIFIED,
        reason_code="COMMIT_SPAN_AND_RELEASES_EVIDENCED",
    )


def _score_individual_contribution(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.has_individual_attribution or fv.individual_commit_share_pct is None:
        return _make_assessment(
            dim=ScoringDimension.INDIVIDUAL_CONTRIBUTION,
            score=0,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="MISSING_INDIVIDUAL_COMMIT_ATTRIBUTION",
            missing_signals=["individual_commit_share_pct"],
        )
    return _make_assessment(
        dim=ScoringDimension.INDIVIDUAL_CONTRIBUTION,
        score=fv.individual_commit_share_pct,
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.PARTIAL,
        reason_code="COMMIT_SHARE_PROXY_ONLY",
    )


def _score_testing_and_deployment(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.has_tests:
        return _make_assessment(
            dim=ScoringDimension.TESTING_AND_DEPLOYMENT,
            score=0,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="NO_TEST_EVIDENCE",
            missing_signals=["has_tests"],
        )
    if fv.has_ci:
        return _make_assessment(
            dim=ScoringDimension.TESTING_AND_DEPLOYMENT,
            score=100,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.VERIFIED,
            reason_code="TESTS_AND_CI_PRESENT",
        )
    return _make_assessment(
        dim=ScoringDimension.TESTING_AND_DEPLOYMENT,
        score=50,
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.PARTIAL,
        reason_code="TESTS_PRESENT_NO_CI_CAP_50",
        applied_caps=["missing_ci_cap_50"],
    )


def _score_documentation(fv: ProjectFeatureVector, weight: int) -> DimensionAssessment:
    if not fv.has_readme:
        return _make_assessment(
            dim=ScoringDimension.DOCUMENTATION,
            score=0,
            weight=weight,
            evidence_ids=[],
            confidence=EvidenceConfidence.UNKNOWN,
            reason_code="MISSING_README_EVIDENCE",
            missing_signals=["readme_documentation"],
        )
    if not fv.readme_sections:
        return _make_assessment(
            dim=ScoringDimension.DOCUMENTATION,
            score=25,
            weight=weight,
            evidence_ids=fv.evidence_ids,
            confidence=EvidenceConfidence.PARTIAL,
            reason_code="README_PRESENT_SECTIONS_UNKNOWN",
            missing_signals=["readme_sections"],
        )
    score = min(100, len(fv.readme_sections) * 25)
    return _make_assessment(
        dim=ScoringDimension.DOCUMENTATION,
        score=score,
        weight=weight,
        evidence_ids=fv.evidence_ids,
        confidence=EvidenceConfidence.VERIFIED,
        reason_code="README_SECTIONS_EVIDENCED",
    )


def score_project(fv: ProjectFeatureVector, policy: RankingPolicy) -> ProjectScore:
    """Compute deterministic, exact basis-point nine-dimensional score for a project."""
    w = policy.weights.as_int_map()
    dimensions = [
        _score_technical_complexity(fv, w[ScoringDimension.TECHNICAL_COMPLEXITY]),
        _score_career_relevance(fv, w[ScoringDimension.CAREER_RELEVANCE]),
        _score_engineering_quality(fv, w[ScoringDimension.ENGINEERING_QUALITY]),
        _score_usefulness(fv, w[ScoringDimension.USEFULNESS]),
        _score_originality(fv, w[ScoringDimension.ORIGINALITY]),
        _score_maturity(fv, w[ScoringDimension.MATURITY]),
        _score_individual_contribution(fv, w[ScoringDimension.INDIVIDUAL_CONTRIBUTION]),
        _score_testing_and_deployment(fv, w[ScoringDimension.TESTING_AND_DEPLOYMENT]),
        _score_documentation(fv, w[ScoringDimension.DOCUMENTATION]),
    ]
    total_bp = sum(d.weighted_contribution_bp for d in dimensions)
    caps = sorted({cap for d in dimensions for cap in d.applied_caps})
    reasons: list[RankingReasonCode] = []
    if fv.evidence_completeness < 0.5:
        reasons.append(RankingReasonCode.INSUFFICIENT_EVIDENCE)
    rel_dim = next(d for d in dimensions if d.dimension == ScoringDimension.CAREER_RELEVANCE)
    return ProjectScore(
        project_id=fv.project_id,
        total_score_bp=total_bp,
        total_score=total_bp / 100.0,
        career_relevance_score=rel_dim.normalised_score,
        dimensions=dimensions,
        evidence_completeness=fv.evidence_completeness,
        applied_caps=caps,
        reason_codes=reasons,
    )
