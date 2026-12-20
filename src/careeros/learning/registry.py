"""Model lifecycle registry: candidate -> promoted -> rolled_back (`T-504`)."""

from __future__ import annotations

from datetime import datetime

from careeros.errors import LearningError
from careeros.knowledge.entities import ApprovalRecord, ModelVersion
from careeros.knowledge.enums import PrivacyClassification, ProvenanceSource
from careeros.learning.models import (
    ARTIFACT_SCHEMA_VERSION,
    CandidateModelArtifact,
    EvaluationMetricsReport,
    ModelLifecycleRecord,
)


def create_candidate_lifecycle_record(
    artifact: CandidateModelArtifact,
    evaluation: EvaluationMetricsReport,
    *,
    created_at: datetime,
) -> ModelLifecycleRecord:
    """Register a validated, finalized candidate ModelVersion awaiting owner approval."""
    if not artifact.verify_digest():
        raise LearningError("Cannot register candidate with invalid artifact digest.")
    if artifact.artifact_schema_version != ARTIFACT_SCHEMA_VERSION:
        raise LearningError("Unsupported model artifact schema version.")
    if not evaluation.verify_evaluation_digest():
        raise LearningError("Evaluation report failed digest verification.")
    if artifact.evaluation_metrics != evaluation:
        raise LearningError("Candidate artifact evaluation_metrics does not match evaluation.")
    if (
        evaluation.model_id != artifact.model_id
        or evaluation.dataset_digest != artifact.dataset_digest
    ):
        raise LearningError("Evaluation provenance does not match candidate artifact.")

    metrics_dict: dict[str, float] = {}
    if evaluation.ndcg_at_4 is not None:
        metrics_dict["ndcg_at_4"] = float(evaluation.ndcg_at_4)
    if evaluation.pairwise_accuracy is not None:
        metrics_dict["pairwise_accuracy"] = float(evaluation.pairwise_accuracy)
    if evaluation.classification_accuracy is not None:
        metrics_dict["classification_accuracy"] = float(evaluation.classification_accuracy)

    mv = ModelVersion(
        id=artifact.model_id,
        algorithm=artifact.algorithm,
        trained_at=artifact.trained_at,
        dataset_digest=artifact.dataset_digest,
        status="candidate",
        eval_metrics=metrics_dict,
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.SYSTEM,
        created_at=created_at,
        updated_at=created_at,
    )
    return ModelLifecycleRecord(
        model_version=mv,
        artifact_digest=artifact.artifact_digest,
        approval_id=None,
        status="candidate",
        evaluation_passed=evaluation.eligible_for_promotion,
    )


def promote_candidate(
    record: ModelLifecycleRecord,
    artifact: CandidateModelArtifact,
    approval: ApprovalRecord | None,
    *,
    updated_at: datetime,
) -> ModelLifecycleRecord:
    """Promote a validated candidate ONLY with passing evaluation and exact digest approval."""
    if not artifact.verify_digest():
        raise LearningError("Candidate artifact failed integrity verification.")
    if artifact.artifact_schema_version != ARTIFACT_SCHEMA_VERSION:
        raise LearningError("Unsupported candidate artifact schema version.")
    if record.model_version.id != artifact.model_id:
        raise LearningError("Lifecycle ModelVersion.id does not match candidate model_id.")
    if record.model_version.dataset_digest != artifact.dataset_digest:
        raise LearningError("Lifecycle dataset_digest does not match candidate artifact.")
    if record.artifact_digest != artifact.artifact_digest:
        raise LearningError("Lifecycle record digest does not match candidate artifact.")
    if record.status != "candidate" or record.model_version.status != "candidate":
        raise LearningError("Only candidate models can be promoted.")
    if not record.evaluation_passed or artifact.evaluation_metrics is None:
        raise LearningError("Candidate failed evaluation and cannot be promoted.")
    if not artifact.evaluation_metrics.eligible_for_promotion:
        raise LearningError("Candidate is not eligible for promotion.")
    if approval is None or approval.archived:
        raise LearningError("Explicit non-archived owner ApprovalRecord is required.")
    if approval.privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
        raise LearningError("ApprovalRecord must be PUBLIC_APPROVED.")
    if approval.decision != "approved":
        raise LearningError("ApprovalRecord decision is not approved.")
    if (
        approval.target_id != artifact.model_id
        or approval.target_digest != artifact.artifact_digest
    ):
        raise LearningError("ApprovalRecord does not match candidate model_id and artifact_digest.")

    promoted_mv = record.model_version.model_copy(
        update={"status": "promoted", "updated_at": updated_at}
    )
    return ModelLifecycleRecord(
        model_version=promoted_mv,
        artifact_digest=record.artifact_digest,
        approval_id=approval.id,
        status="promoted",
        evaluation_passed=True,
    )


def rollback_model(
    record: ModelLifecycleRecord,
    *,
    updated_at: datetime,
) -> ModelLifecycleRecord:
    """Roll back a promoted model and restore deterministic baseline ranking."""
    if record.status != "promoted":
        raise LearningError("Only promoted models can be rolled back.")
    rolled_mv = record.model_version.model_copy(
        update={"status": "rolled_back", "updated_at": updated_at}
    )
    return ModelLifecycleRecord(
        model_version=rolled_mv,
        artifact_digest=record.artifact_digest,
        approval_id=record.approval_id,
        status="rolled_back",
        evaluation_passed=record.evaluation_passed,
    )
