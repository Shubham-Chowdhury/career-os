"""Deterministic duplicate suppression and README similarity (`MOD-05`)."""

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
) -> tuple[list[SimilarityAssessment], set[str]]:
    """Identify duplicate groups by exact group_id or README similarity > threshold.

    Higher-ranked project (earlier in ordered_eligible_ids) is retained;
    lower-ranked duplicates are added to suppressed_ids.
    """
    assessments: list[SimilarityAssessment] = []
    suppressed: set[str] = set()

    for i, id_a in enumerate(ordered_eligible_ids):
        fv_a = vectors[id_a]
        for id_b in ordered_eligible_ids[i + 1 :]:
            fv_b = vectors[id_b]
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
                continue

            sim = compute_readme_jaccard(fv_a.readme_tokens, fv_b.readme_tokens)
            is_dup = sim > similarity_threshold
            if is_dup:
                suppressed.add(id_b)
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

    return assessments, suppressed
