"""Deterministic non-transitive duplicate suppression & README similarity (`MOD-05`)."""

from __future__ import annotations

from careeros.ranking.models import ProjectFeatureVector, SimilarityAssessment


def compute_readme_jaccard(tokens_a: list[str], tokens_b: list[str]) -> float:
    """Compute bounded Jaccard similarity over normalised README tokens."""
    set_a = set(tokens_a)
    set_b = set(tokens_b)
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)


def assess_project_duplicates(
    ordered_eligible_ids: list[str],
    vectors: dict[str, ProjectFeatureVector],
    *,
    similarity_threshold: float = 0.85,
    max_comparisons: int = 2_000,
) -> tuple[list[SimilarityAssessment], set[str], bool]:
    """Identify duplicates strictly against active (non-suppressed) representatives.

    Prevents transitive suppression chains (A suppresses B, B suppresses C when A !~ C).
    Returns (assessments, suppressed_ids, budget_exhausted).
    """
    assessments: list[SimilarityAssessment] = []
    suppressed: set[str] = set()
    active_representatives: list[str] = []
    comparisons = 0

    for id_b in ordered_eligible_ids:
        fv_b = vectors[id_b]
        is_suppressed = False
        for id_a in active_representatives:
            if comparisons >= max_comparisons:
                return assessments, suppressed, True
            comparisons += 1
            fv_a = vectors[id_a]

            if fv_a.group_id and fv_b.group_id and fv_a.group_id == fv_b.group_id:
                suppressed.add(id_b)
                assessments.append(
                    SimilarityAssessment(
                        project_a_id=id_a,
                        project_b_id=id_b,
                        similarity=1.0,
                        basis="group_id",
                        is_duplicate=True,
                        suppressed_project_id=id_b,
                    )
                )
                is_suppressed = True
                break

            sim = compute_readme_jaccard(fv_a.readme_tokens, fv_b.readme_tokens)
            is_dup = sim > similarity_threshold
            assessments.append(
                SimilarityAssessment(
                    project_a_id=id_a,
                    project_b_id=id_b,
                    similarity=round(sim, 6),
                    basis="readme_tokens",
                    is_duplicate=is_dup,
                    suppressed_project_id=id_b if is_dup else None,
                )
            )
            if is_dup:
                suppressed.add(id_b)
                is_suppressed = True
                break

        if not is_suppressed:
            active_representatives.append(id_b)

    return assessments, suppressed, False
