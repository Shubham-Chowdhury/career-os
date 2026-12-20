"""Evidence-based project ranking and featured selection (`MOD-05`, `T-503`)."""

from careeros.ranking.eligibility import evaluate_project_eligibility
from careeros.ranking.features import extract_project_features
from careeros.ranking.metrics import compute_ndcg_at_k, compute_replacement_churn
from careeros.ranking.models import (
    DEFAULT_SCORING_WEIGHTS,
    DimensionAssessment,
    EligibilityDecision,
    EvidenceConfidence,
    ProjectFeatureVector,
    ProjectScore,
    PublicFeaturedProject,
    PublicRankingProjection,
    RankingPolicy,
    RankingReasonCode,
    RankingResult,
    ScoringDimension,
    ScoringWeights,
    SelectionDecision,
    SimilarityAssessment,
)
from careeros.ranking.scoring import score_project
from careeros.ranking.selection import select_featured_projects
from careeros.ranking.service import (
    build_public_ranking_projection,
    rank_and_select_projects,
    run_synthetic_ranking_demo,
)
from careeros.ranking.similarity import assess_project_duplicates, compute_readme_jaccard

__all__ = [
    "DEFAULT_SCORING_WEIGHTS",
    "DimensionAssessment",
    "EligibilityDecision",
    "EvidenceConfidence",
    "ProjectFeatureVector",
    "ProjectScore",
    "PublicFeaturedProject",
    "PublicRankingProjection",
    "RankingPolicy",
    "RankingReasonCode",
    "RankingResult",
    "ScoringDimension",
    "ScoringWeights",
    "SelectionDecision",
    "SimilarityAssessment",
    "assess_project_duplicates",
    "build_public_ranking_projection",
    "compute_ndcg_at_k",
    "compute_readme_jaccard",
    "compute_replacement_churn",
    "evaluate_project_eligibility",
    "extract_project_features",
    "rank_and_select_projects",
    "run_synthetic_ranking_demo",
    "score_project",
    "select_featured_projects",
]
