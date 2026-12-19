"""Deterministic materialization of collected GitHub evidence into KnowledgeSnapshot."""

import hashlib
import re
from datetime import datetime

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.change_detection import Availability, ChangeReason
from careeros.collectors.models import GitHubCollectionResult
from careeros.errors import KnowledgeValidationError
from careeros.knowledge.entities import EvidenceRecord, RepositoryRecord, VerifiedClaim
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot

_SECRET_PATTERN = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"AKIA[0-9A-Z]{16}|x-access-token:[^\s@]+|Bearer\s+[A-Za-z0-9._-]+)"
)


def _stable_repo_id(node_id: str) -> str:
    return f"repo_{hashlib.sha256(node_id.encode()).hexdigest()[:12]}"


def _stable_evidence_id(node_id: str, commit_sha: str) -> str:
    return f"ev_{hashlib.sha256(f'{node_id}:{commit_sha}'.encode()).hexdigest()[:12]}"


def _sanitise_excerpt(raw_bytes: bytes | None) -> str | None:
    if not raw_bytes:
        return None
    text = raw_bytes.decode("utf-8", errors="replace")
    cleaned = _SECRET_PATTERN.sub("[REDACTED]", text)
    compact = " ".join(cleaned.split())
    if not compact:
        return None
    return compact[:497] + "..." if len(compact) > 500 else compact


def materialize_collection_into_knowledge(
    knowledge: KnowledgeSnapshot,
    result: GitHubCollectionResult,
    *,
    now: datetime,
) -> KnowledgeSnapshot:
    """Persist collected repository evidence and metadata into KnowledgeSnapshot without AI."""
    try:
        knowledge = KnowledgeSnapshot.model_validate(
            knowledge.model_dump(mode="python", warnings="error")
        )
    except (ValidationError, PydanticSerializationError):
        raise KnowledgeValidationError(
            "Invalid knowledge snapshot supplied to materializer."
        ) from None

    repos_by_node: dict[str, RepositoryRecord] = {
        r.github_node_id: r for r in knowledge.repositories
    }
    obs_by_node = {o.node_id: o for o in result.observations}
    evidence_by_id: dict[str, EvidenceRecord] = {ev.id: ev for ev in knowledge.evidence}
    claims_by_id: dict[str, VerifiedClaim] = {c.id: c for c in knowledge.claims}

    for node_id, ev in sorted(result.fetched_evidence.items()):
        obs = obs_by_node.get(node_id)
        existing_repo = repos_by_node.get(node_id)
        repo_id = existing_repo.id if existing_repo is not None else _stable_repo_id(node_id)
        visibility = obs.visibility.value if obs is not None else "private"
        default_branch = obs.default_branch if obs is not None else "main"
        is_fork = obs.fork if obs is not None else False
        is_archived = obs.archived if obs is not None else False
        created_at = existing_repo.created_at if existing_repo is not None else now
        privacy_tier = (
            existing_repo.privacy_tier
            if existing_repo is not None
            else PrivacyClassification.UNKNOWN
        )
        if visibility != "public" and privacy_tier == PrivacyClassification.PUBLIC_APPROVED:
            privacy_tier = PrivacyClassification.PRIVATE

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
            availability_status="observed",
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
        readme_path = next((p for p in sorted(ev.fetched_files) if "readme" in p.lower()), None)
        readme_bytes = ev.fetched_files.get(readme_path) if readme_path else None
        source_file_digest = (
            f"sha256:{hashlib.sha256(readme_bytes).hexdigest()}"
            if readme_bytes is not None
            else None
        )
        is_public_approved = privacy_tier == PrivacyClassification.PUBLIC_APPROVED
        excerpt = _sanitise_excerpt(readme_bytes) if is_public_approved else None
        manifest_facts = {
            path: "present" for path in sorted(ev.fetched_files) if path != readme_path
        }

        # Mark prior commit evidence for this repo as historical (F-032)
        invalidated_ev_ids: set[str] = set()
        for old_id, old_ev in list(evidence_by_id.items()):
            if old_ev.stable_source_id == node_id and old_id != ev_id and old_ev.is_current:
                evidence_by_id[old_id] = old_ev.model_copy(
                    update={"is_current": False, "superseded_by": ev_id, "updated_at": now}
                )
                if old_ev.source_digest != ev.content_digest:
                    invalidated_ev_ids.add(old_id)

        if invalidated_ev_ids:
            for cid, claim in list(claims_by_id.items()):
                if claim.owner_confirmed or claim.locked:
                    continue
                if set(claim.evidence_ids) & invalidated_ev_ids:
                    claims_by_id[cid] = claim.model_copy(
                        update={"verification_state": VerificationState.UNKNOWN, "updated_at": now}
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
            excerpt=excerpt,
            source_commit_sha=ev.commit_sha,
            source_file_digest=source_file_digest,
            source_path=readme_path,
            analysis_policy_digest=ev.analysis_policy_digest,
            release_tag=ev.release_tag,
            manifest_facts=manifest_facts,
            retrieval_required=(not bool(ev.fetched_files) or not is_public_approved),
            is_current=True,
            privacy_tier=privacy_tier,
            ai_disclosure_allowed=False,
            provenance=ProvenanceSource.GITHUB_API,
            created_at=existing_ev.created_at if existing_ev is not None else now,
            updated_at=now,
        )

    for node_id, meta in sorted(result.metadata_results.items()):
        if node_id in result.fetched_evidence:
            continue
        obs = obs_by_node.get(node_id)
        existing_repo = repos_by_node.get(node_id)
        if existing_repo is None:
            # F-031: Materialize newly discovered empty repositories without fake commit SHAs
            visibility = obs.visibility.value if obs is not None else "private"
            repos_by_node[node_id] = RepositoryRecord(
                id=_stable_repo_id(node_id),
                github_node_id=node_id,
                name=meta.full_name,
                visibility=visibility,
                default_branch=obs.default_branch if obs is not None else "main",
                last_commit_sha=None,
                url=meta.html_url,
                fork=obs.fork if obs is not None else False,
                languages={},
                availability_status="observed",
                privacy_tier=PrivacyClassification.UNKNOWN,
                ai_disclosure_allowed=False,
                provenance=ProvenanceSource.GITHUB_API,
                archived=obs.archived if obs is not None else False,
                created_at=now,
                updated_at=now,
            )
            continue

        new_vis = obs.visibility.value if obs is not None else existing_repo.visibility
        new_tier = existing_repo.privacy_tier
        if new_vis != "public" and new_tier == PrivacyClassification.PUBLIC_APPROVED:
            new_tier = PrivacyClassification.PRIVATE
        repos_by_node[node_id] = existing_repo.model_copy(
            update={
                "name": meta.full_name,
                "url": meta.html_url,
                "visibility": new_vis,
                "default_branch": (
                    obs.default_branch if obs is not None else existing_repo.default_branch
                ),
                "last_commit_sha": None if meta.is_empty else existing_repo.last_commit_sha,
                "archived": obs.archived if obs is not None else existing_repo.archived,
                "availability_status": "observed",
                "privacy_tier": new_tier,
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
                    update={
                        "contribution_scope": scope,
                        "analysis_policy_digest": refresh.analysis_policy_digest,
                        "release_tag": refresh.release_tag,
                        "observed_at": now,
                        "updated_at": now,
                    }
                )

    # F-033 & FIX-007: Separate availability status from owner-approved privacy classification
    confirmed_missing: set[str] = set()
    sync_avail: dict[str, Availability] = {}
    if result.reconciliation is not None:
        sync_avail = {
            e.observation.node_id: e.availability for e in result.reconciliation.state.entries
        }
        if result.complete_inventory:
            confirmed_missing = {
                c.node_id
                for c in result.reconciliation.changes
                if ChangeReason.MISSING in c.reasons
            }

    for blocked_id in sorted(result.blocked_node_ids):
        existing_repo = repos_by_node.get(blocked_id)
        if existing_repo is None:
            continue
        if (
            blocked_id in confirmed_missing
            or sync_avail.get(blocked_id) == Availability.ARCHIVED_OR_MISSING
        ):
            new_avail = "missing"
        elif blocked_id in result.inaccessible_node_ids:
            new_avail = "inaccessible"
        elif existing_repo.archived:
            new_avail = "archived"
        elif (
            not result.complete_inventory
            or blocked_id not in obs_by_node
            or sync_avail.get(blocked_id) == Availability.UNCONFIRMED
        ):
            new_avail = "unconfirmed"
        else:
            new_avail = existing_repo.availability_status
        if new_avail != existing_repo.availability_status:
            repos_by_node[blocked_id] = existing_repo.model_copy(
                update={"availability_status": new_avail, "updated_at": now}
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
        payload["claims"] = [
            claims_by_id[k].model_dump(mode="python", warnings="error")
            for k in sorted(claims_by_id)
        ]
        return KnowledgeSnapshot.model_validate(payload)
    except (ValidationError, PydanticSerializationError) as exc:
        raise KnowledgeValidationError(
            "Materialized knowledge snapshot failed validation."
        ) from exc
