"""Deterministic materialization of collected GitHub evidence into KnowledgeSnapshot."""

import hashlib
from datetime import datetime

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.collectors.models import GitHubCollectionResult
from careeros.errors import KnowledgeValidationError
from careeros.knowledge.entities import EvidenceRecord, RepositoryRecord
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot


def _stable_repo_id(node_id: str) -> str:
    return f"repo_{hashlib.sha256(node_id.encode('utf-8')).hexdigest()[:12]}"


def _stable_evidence_id(node_id: str, commit_sha: str) -> str:
    return f"ev_{hashlib.sha256(f'{node_id}:{commit_sha}'.encode('utf-8')).hexdigest()[:12]}"


def materialize_collection_into_knowledge(
    knowledge: KnowledgeSnapshot,
    result: GitHubCollectionResult,
    *,
    now: datetime,
) -> KnowledgeSnapshot:
    """Persist collected repository evidence and metadata into KnowledgeSnapshot without AI."""
    repos_by_node: dict[str, RepositoryRecord] = {
        r.github_node_id: r for r in knowledge.repositories
    }
    obs_by_node = {o.node_id: o for o in result.observations}
    evidence_by_id: dict[str, EvidenceRecord] = {ev.id: ev for ev in knowledge.evidence}

    for node_id, ev in sorted(result.fetched_evidence.items()):
        obs = obs_by_node.get(node_id)
        existing_repo = repos_by_node.get(node_id)
        repo_id = existing_repo.id if existing_repo is not None else _stable_repo_id(node_id)
        privacy_tier = (
            existing_repo.privacy_tier
            if existing_repo is not None
            else PrivacyClassification.UNKNOWN
        )
        visibility = obs.visibility.value if obs is not None else "private"
        default_branch = obs.default_branch if obs is not None else "main"
        is_fork = obs.fork if obs is not None else False
        is_archived = obs.archived if obs is not None else False
        created_at = existing_repo.created_at if existing_repo is not None else now

        repos_by_node[node_id] = RepositoryRecord(
            id=repo_id,
            github_node_id=node_id,
            name=ev.full_name,
            visibility=visibility,
            default_branch=default_branch,
            last_commit_sha=ev.commit_sha,
            url=ev.html_url,
            fork=is_fork,
            languages=dict(ev.languages),
            privacy_tier=privacy_tier,
            ai_disclosure_allowed=False,
            provenance=ProvenanceSource.GITHUB_API,
            archived=is_archived,
            created_at=created_at,
            updated_at=now,
        )

        ev_id = _stable_evidence_id(node_id, ev.commit_sha)
        existing_ev = evidence_by_id.get(ev_id)
        scope = (
            ContributionScope.INDIVIDUAL_CONTRIBUTION
            if ev.contribution_evidence.owner_matched_commits > 0
            else ContributionScope.PROJECT_IMPLEMENTATION
        )
        evidence_by_id[ev_id] = EvidenceRecord(
            id=ev_id,
            source_type=EvidenceSourceType.GITHUB_REPOSITORY,
            stable_source_id=node_id,
            source_digest=ev.content_digest,
            observed_at=now,
            extraction_method="github_rest_collector",
            verification_state=VerificationState.EXTRACTED,
            contribution_scope=scope,
            privacy_tier=privacy_tier,
            ai_disclosure_allowed=False,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=existing_ev.created_at if existing_ev is not None else now,
            updated_at=now,
        )

    for node_id, meta in sorted(result.metadata_results.items()):
        if node_id in result.fetched_evidence:
            continue
        existing_repo = repos_by_node.get(node_id)
        if existing_repo is None:
            continue
        obs = obs_by_node.get(node_id)
        repos_by_node[node_id] = existing_repo.model_copy(
            update={
                "name": meta.full_name,
                "url": meta.html_url,
                "visibility": obs.visibility.value if obs is not None else existing_repo.visibility,
                "default_branch": obs.default_branch
                if obs is not None
                else existing_repo.default_branch,
                "archived": obs.archived if obs is not None else existing_repo.archived,
                "updated_at": now,
            }
        )

    for node_id, refresh in sorted(result.mutable_refreshes.items()):
        existing_repo = repos_by_node.get(node_id)
        if existing_repo is not None:
            repos_by_node[node_id] = existing_repo.model_copy(
                update={"languages": dict(refresh.languages), "updated_at": now}
            )
            ev_id = _stable_evidence_id(node_id, refresh.commit_sha)
            if ev_id in evidence_by_id:
                scope = (
                    ContributionScope.INDIVIDUAL_CONTRIBUTION
                    if refresh.contribution_evidence.owner_matched_commits > 0
                    else ContributionScope.PROJECT_IMPLEMENTATION
                )
                evidence_by_id[ev_id] = evidence_by_id[ev_id].model_copy(
                    update={"contribution_scope": scope, "observed_at": now, "updated_at": now}
                )

    for blocked_id in sorted(result.blocked_node_ids):
        existing_repo = repos_by_node.get(blocked_id)
        if existing_repo is not None and (
            existing_repo.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
        ):
            repos_by_node[blocked_id] = existing_repo.model_copy(
                update={
                    "privacy_tier": PrivacyClassification.RESTRICTED,
                    "updated_at": now,
                }
            )

    try:
        payload = knowledge.model_dump(mode="python", warnings="error")
        payload["repositories"] = [
            repos_by_node[k].model_dump(mode="python", warnings="error")
            for k in sorted(repos_by_node)
        ]
        payload["evidence"] = [
            evidence_by_id[k].model_dump(mode="python", warnings="error")
            for k in sorted(evidence_by_id)
        ]
        return KnowledgeSnapshot.model_validate(payload)
    except (ValidationError, PydanticSerializationError) as exc:
        raise KnowledgeValidationError(
            "Materialized knowledge snapshot failed validation."
        ) from exc
