"""Evidence-backed feature extraction for eligible projects (`MOD-05`)."""

from __future__ import annotations

import json
import re
from datetime import datetime

from careeros.knowledge.entities import (
    EvidenceRecord,
    ProjectFeature,
    ProjectRecord,
    RepositoryRecord,
    SkillRecord,
)
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    VerificationState,
)
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.models import ProjectFeatureVector

_VERIFIED_STATES = frozenset(
    {
        VerificationState.OWNER_CONFIRMED,
        VerificationState.SOURCE_SUPPORTED,
        VerificationState.ISSUER_VERIFIED,
    }
)
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_ALLOWED_STRUCTURAL = frozenset(
    {"multi_module", "async_concurrency", "db_or_api", "algorithmic", "distributed"}
)
_ALLOWED_QUALITY_CFG = frozenset({"linter", "type_checker", "formatter", "error_handling"})
_ALLOWED_USEFULNESS = frozenset({"cli_entrypoint", "library_utility", "web_app", "documented_use"})
_ALLOWED_README_SECTIONS = frozenset({"overview", "setup", "usage", "architecture"})
_MAX_README_CHARS = 8_000
_KNOWN_TEST_STATUSES = frozenset(
    {"pass", "passed", "passing", "success", "fail", "failed", "failing", "error"}
)
_SemanticKey = tuple[
    str,
    ProvenanceSource,
    str,
    VerificationState,
    ContributionScope,
    EvidenceSourceType,
    str,
    str,
    str,
    str,
]


def _parse_int(raw: str | None, *, min_val: int = 0, max_val: int = 1_000_000) -> int | None:
    if raw is None:
        return None
    try:
        val = int(raw.strip())
    except ValueError:
        return None
    if val < min_val or val > max_val:
        return None
    return val


def _parse_csv_tokens(raw: str | None, allowed: frozenset[str] | None = None) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        cleaned = part.strip().lower()
        if not cleaned or cleaned in seen:
            continue
        if allowed is not None and cleaned not in allowed:
            continue
        seen.add(cleaned)
        out.append(cleaned)
    return sorted(out)


def _is_evidence_eligible(
    ev: EvidenceRecord,
    *,
    evaluation_time: datetime | None,
) -> bool:
    if ev.archived or not ev.is_current:
        return False
    if ev.privacy_tier != PrivacyClassification.PUBLIC_APPROVED:
        return False
    if ev.verification_state not in _VERIFIED_STATES:
        return False
    if evaluation_time is not None and ev.observed_at > evaluation_time:
        return False
    return True


def _matches_commit_provenance(
    ev: EvidenceRecord,
    repos_by_node: dict[str, RepositoryRecord],
) -> bool:
    if ev.source_commit_sha is None:
        return True
    repo = repos_by_node.get(ev.stable_source_id)
    if repo is None:
        return True
    if repo.last_commit_sha is None:
        return False
    return ev.source_commit_sha.lower() == repo.last_commit_sha.lower()


def _semantic_alias_key(ev: EvidenceRecord) -> _SemanticKey:
    mf_json = json.dumps(ev.manifest_facts, sort_keys=True, separators=(",", ":"))
    return (
        ev.source_digest,
        ev.provenance,
        ev.stable_source_id,
        ev.verification_state,
        ev.contribution_scope,
        ev.source_type,
        (ev.source_path or "").strip(),
        (ev.source_commit_sha or "").lower(),
        ev.source_file_digest or "",
        mf_json,
    )


def _collect_project_evidence(
    project: ProjectRecord,
    snapshot: KnowledgeSnapshot,
    repos: list[RepositoryRecord],
    *,
    max_evidence: int,
    evaluation_time: datetime | None,
) -> tuple[list[EvidenceRecord], dict[str, str]]:
    """Collect project-owned eligible evidence with conservative semantic aliasing."""
    repos_by_node = {r.github_node_id: r for r in repos}
    owned_records: list[EvidenceRecord] = []
    for raw_ev in sorted(snapshot.evidence, key=lambda e: e.id):
        if raw_ev.stable_source_id not in repos_by_node and raw_ev.stable_source_id != project.id:
            continue
        if not _is_evidence_eligible(raw_ev, evaluation_time=evaluation_time):
            continue
        if not _matches_commit_provenance(raw_ev, repos_by_node):
            continue
        owned_records.append(raw_ev)

    # Detect semantic conflicts across ALL owned records BEFORE applying max_evidence cap
    digest_keys: dict[str, set[_SemanticKey]] = {}
    for ev in owned_records:
        digest_keys.setdefault(ev.source_digest, set()).add(_semantic_alias_key(ev))
    conflicting_digests = {d for d, keys in digest_keys.items() if len(keys) > 1}

    canonical_by_key: dict[_SemanticKey, EvidenceRecord] = {}
    selected: list[EvidenceRecord] = []
    alias_to_canonical: dict[str, str] = {}

    for ev in owned_records:
        if ev.source_digest in conflicting_digests:
            continue
        key = _semantic_alias_key(ev)
        if key in canonical_by_key:
            canon = canonical_by_key[key]
            alias_to_canonical[ev.id] = canon.id
            continue
        if len(selected) >= max_evidence:
            continue
        canonical_by_key[key] = ev
        alias_to_canonical[ev.id] = ev.id
        selected.append(ev)

    return selected, alias_to_canonical


def extract_project_features(
    project: ProjectRecord,
    snapshot: KnowledgeSnapshot,
    *,
    max_evidence_per_project: int = 64,
    evaluation_time: datetime | None = None,
) -> ProjectFeatureVector:
    """Extract bounded, sanitised, evidence-backed features for one eligible project."""
    repos_by_id: dict[str, RepositoryRecord] = {r.id: r for r in snapshot.repositories}
    repos = [repos_by_id[rid] for rid in project.repo_ids if rid in repos_by_id]
    evidence, alias_map = _collect_project_evidence(
        project,
        snapshot,
        repos,
        max_evidence=max_evidence_per_project,
        evaluation_time=evaluation_time,
    )
    ev_id_set = {e.id for e in evidence}

    def _has_project_evidence(eids: list[str]) -> bool:
        return any(alias_map.get(eid) in ev_id_set for eid in eids)

    skills_by_id: dict[str, SkillRecord] = {
        s.id: s
        for s in snapshot.skills
        if not s.archived and s.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    }
    skill_names: list[str] = []
    language_skills: list[str] = []
    for sid in sorted(set(project.skill_ids)):
        sk = skills_by_id.get(sid)
        if sk is None:
            continue
        if _has_project_evidence(sk.evidence_ids):
            skill_names.append(sk.name)
            if sk.category in {"language", "framework"}:
                language_skills.append(sk.name.strip().lower())

    lang_bytes: dict[str, int] = {}
    for repo in repos:
        for lang, count in repo.languages.items():
            norm = lang.strip().lower()
            if norm and count > 0:
                lang_bytes[norm] = lang_bytes.get(norm, 0) + count

    primary_stack: str | None = None
    if lang_bytes:
        primary_stack = min(lang_bytes.items(), key=lambda item: (-item[1], item[0]))[0]
    elif language_skills:
        primary_stack = sorted(language_skills)[0]

    career_goals = [
        goal
        for prof in snapshot.profiles
        if not prof.archived and prof.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
        for goal in prof.career_goals
    ]

    verified_features: list[ProjectFeature] = [
        f
        for f in snapshot.project_features
        if (
            f.project_id == project.id
            and not f.archived
            and f.verified
            and f.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
            and _has_project_evidence(f.evidence_ids)
        )
    ]

    structural: set[str] = set()
    for feat in verified_features:
        if feat.complexity_signal:
            structural.update(_parse_csv_tokens(feat.complexity_signal, _ALLOWED_STRUCTURAL))

    quality_cfg: set[str] = set()
    quality_verified = False
    usefulness: set[str] = set()
    readme_sections: set[str] = set()
    readme_tokens: set[str] = set()
    has_readme = False
    has_tests = False
    has_ci = False
    commit_span_days: int | None = None
    has_releases = False
    maintained = False

    fork_node_ids = {r.github_node_id for r in repos if r.fork}
    fork_diffs_by_node: dict[str, int] = {}
    non_fork_diffs: list[int] = []

    expected_repo_nodes = {r.github_node_id for r in repos}
    repo_commit_counts: dict[str, tuple[int, int]] = {}
    conflicting_commit_repos: set[str] = set()
    single_repo_share: int | None = None
    conflicting_single_share = False

    for ev in evidence:
        mf = ev.manifest_facts
        structural.update(_parse_csv_tokens(mf.get("structural_signals"), _ALLOWED_STRUCTURAL))
        quality_cfg.update(_parse_csv_tokens(mf.get("quality_configs"), _ALLOWED_QUALITY_CFG))
        if mf.get("quality_checks_passed", "").lower() == "true":
            quality_verified = True
        usefulness.update(_parse_csv_tokens(mf.get("usefulness_signals"), _ALLOWED_USEFULNESS))
        test_st = mf.get("test_status", "").strip().lower()
        if mf.get("has_tests", "").lower() == "true" or test_st in _KNOWN_TEST_STATUSES:
            has_tests = True
        if mf.get("has_ci", "").lower() == "true":
            has_ci = True
        if ev.release_tag or mf.get("has_releases", "").lower() == "true":
            has_releases = True
        if mf.get("maintained", "").lower() == "true":
            maintained = True
        if mf.get("has_readme", "").lower() == "true" or mf.get("readme_sections"):
            has_readme = True
        readme_sections.update(
            _parse_csv_tokens(mf.get("readme_sections"), _ALLOWED_README_SECTIONS)
        )

        # Only trusted README-specific evidence may populate readme_tokens
        trusted_readme_text = mf.get("readme_text")
        if (
            not trusted_readme_text
            and ev.source_type == EvidenceSourceType.REPOSITORY_FILE
            and (ev.source_path or "").strip().lower().endswith("readme.md")
        ):
            trusted_readme_text = ev.excerpt
        if trusted_readme_text:
            bounded_readme = trusted_readme_text[:_MAX_README_CHARS].lower()
            readme_tokens.update(_TOKEN_RE.findall(bounded_readme)[:200])

        diff_val = _parse_int(mf.get("original_diff_pct"), min_val=0, max_val=100)
        if diff_val is not None:
            if ev.stable_source_id in fork_node_ids:
                prev_diff = fork_diffs_by_node.get(ev.stable_source_id)
                fork_diffs_by_node[ev.stable_source_id] = (
                    diff_val if prev_diff is None else min(prev_diff, diff_val)
                )
            else:
                non_fork_diffs.append(diff_val)

        span_val = _parse_int(mf.get("commit_span_days"), min_val=0, max_val=36_500)
        if span_val is not None:
            commit_span_days = (
                span_val if commit_span_days is None else max(commit_span_days, span_val)
            )

        if (
            ev.contribution_scope == ContributionScope.INDIVIDUAL_CONTRIBUTION
            and ev.stable_source_id in expected_repo_nodes
        ):
            owner_c = _parse_int(mf.get("owner_commits"), min_val=0)
            total_c = _parse_int(mf.get("total_commits"), min_val=1)
            if owner_c is not None and total_c is not None and owner_c <= total_c:
                prev_pair = repo_commit_counts.get(ev.stable_source_id)
                if prev_pair is not None and prev_pair != (owner_c, total_c):
                    conflicting_commit_repos.add(ev.stable_source_id)
                else:
                    repo_commit_counts[ev.stable_source_id] = (owner_c, total_c)
            elif len(expected_repo_nodes) == 1:
                share_val = _parse_int(mf.get("owner_commit_share_pct"), min_val=0, max_val=100)
                if share_val is not None:
                    if single_repo_share is not None and single_repo_share != share_val:
                        conflicting_single_share = True
                    else:
                        single_repo_share = share_val

    original_diff_pct: int | None = None
    if fork_node_ids:
        if len(fork_diffs_by_node) == len(fork_node_ids):
            original_diff_pct = min(fork_diffs_by_node.values())
    elif non_fork_diffs:
        original_diff_pct = min(non_fork_diffs)

    has_indiv_attr = False
    indiv_share: int | None = None
    if not conflicting_commit_repos and expected_repo_nodes:
        if set(repo_commit_counts.keys()) == expected_repo_nodes:
            sum_owner = sum(o for o, _ in repo_commit_counts.values())
            sum_total = sum(t for _, t in repo_commit_counts.values())
            if sum_total > 0:
                has_indiv_attr = True
                indiv_share = (sum_owner * 100) // sum_total
        elif (
            len(expected_repo_nodes) == 1
            and single_repo_share is not None
            and not conflicting_single_share
        ):
            has_indiv_attr = True
            indiv_share = single_repo_share

    missing_signals: list[str] = []
    observed_dimensions = 0
    if structural or verified_features:
        observed_dimensions += 1
    else:
        missing_signals.append("structural_complexity")
    if skill_names and career_goals:
        observed_dimensions += 1
    else:
        missing_signals.append("career_goal_or_skill_evidence")
    if quality_cfg or quality_verified:
        observed_dimensions += 1
    else:
        missing_signals.append("engineering_quality_evidence")
    if usefulness or project.demo_url:
        observed_dimensions += 1
    else:
        missing_signals.append("usefulness_evidence")
    if repos or original_diff_pct is not None:
        observed_dimensions += 1
    else:
        missing_signals.append("originality_provenance")
    if commit_span_days is not None or has_releases:
        observed_dimensions += 1
    else:
        missing_signals.append("commit_history_or_releases")
    if has_indiv_attr:
        observed_dimensions += 1
    else:
        missing_signals.append("individual_contribution_attribution")
    if has_tests or has_ci:
        observed_dimensions += 1
    else:
        missing_signals.append("testing_or_ci_evidence")
    if has_readme:
        observed_dimensions += 1
    else:
        missing_signals.append("readme_documentation")

    return ProjectFeatureVector(
        project_id=project.id,
        updated_at=project.updated_at,
        group_id=project.group_id,
        primary_stack=primary_stack,
        skills=sorted(set(skill_names)),
        career_goals=sorted(set(career_goals)),
        evidence_ids=[e.id for e in evidence],
        readme_tokens=sorted(readme_tokens)[:200],
        has_readme=has_readme,
        readme_sections=sorted(readme_sections),
        has_tests=has_tests,
        has_ci=has_ci,
        is_fork=bool(fork_node_ids),
        original_diff_pct=original_diff_pct,
        commit_span_days=commit_span_days,
        has_releases=has_releases,
        maintained=maintained,
        verified_feature_count=len(verified_features),
        structural_signals=sorted(structural),
        quality_config_signals=sorted(quality_cfg),
        quality_checks_verified=quality_verified,
        usefulness_signals=sorted(usefulness),
        has_demo_url=bool(project.demo_url),
        individual_commit_share_pct=indiv_share,
        has_individual_attribution=has_indiv_attr,
        evidence_completeness=round(observed_dimensions / 9.0, 4),
        missing_signals=missing_signals,
    )
