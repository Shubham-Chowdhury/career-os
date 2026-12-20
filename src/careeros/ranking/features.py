"""Evidence-backed feature extraction for eligible projects (`MOD-05`)."""

from __future__ import annotations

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
    PrivacyClassification,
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


def _collect_project_evidence(
    project: ProjectRecord,
    snapshot: KnowledgeSnapshot,
    repos: list[RepositoryRecord],
    *,
    max_evidence: int,
    evaluation_time: datetime | None,
) -> list[EvidenceRecord]:
    ev_by_id: dict[str, EvidenceRecord] = {e.id: e for e in snapshot.evidence}
    repo_node_ids = {r.github_node_id for r in repos}
    candidate_ids: list[str] = []

    for feat in snapshot.project_features:
        if feat.project_id == project.id and not feat.archived and feat.verified:
            candidate_ids.extend(feat.evidence_ids)
    for skill_id in project.skill_ids:
        for skill in snapshot.skills:
            if skill.id == skill_id and not skill.archived:
                candidate_ids.extend(skill.evidence_ids)
    for claim in snapshot.claims:
        if claim.entity_id == project.id and not claim.archived:
            candidate_ids.extend(claim.evidence_ids)
    for ev in snapshot.evidence:
        if ev.stable_source_id in repo_node_ids or ev.stable_source_id == project.id:
            candidate_ids.append(ev.id)

    selected: list[EvidenceRecord] = []
    seen_ids: set[str] = set()
    seen_digests: set[str] = set()
    for eid in sorted(set(candidate_ids)):
        ev = ev_by_id.get(eid)
        if ev is None or ev.id in seen_ids:
            continue
        if not _is_evidence_eligible(ev, evaluation_time=evaluation_time):
            continue
        if ev.source_digest in seen_digests:
            continue
        seen_ids.add(ev.id)
        seen_digests.add(ev.source_digest)
        selected.append(ev)
        if len(selected) >= max_evidence:
            break
    return selected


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
    evidence = _collect_project_evidence(
        project,
        snapshot,
        repos,
        max_evidence=max_evidence_per_project,
        evaluation_time=evaluation_time,
    )

    skills_by_id: dict[str, SkillRecord] = {
        s.id: s
        for s in snapshot.skills
        if not s.archived and s.privacy_tier == PrivacyClassification.PUBLIC_APPROVED
    }
    ev_id_set = {e.id for e in evidence}
    skill_names: list[str] = []
    language_skills: list[str] = []
    for sid in sorted(set(project.skill_ids)):
        sk = skills_by_id.get(sid)
        if sk is None:
            continue
        if any(eid in ev_id_set for eid in sk.evidence_ids):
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
            and any(eid in ev_id_set for eid in f.evidence_ids)
        )
    ]

    structural: set[str] = set()
    for feat in verified_features:
        if feat.complexity_signal:
            for tok in _parse_csv_tokens(feat.complexity_signal, _ALLOWED_STRUCTURAL):
                structural.add(tok)

    quality_cfg: set[str] = set()
    quality_verified = False
    usefulness: set[str] = set()
    readme_sections: set[str] = set()
    readme_tokens: set[str] = set()
    has_readme = False
    has_tests = False
    has_ci = False
    original_diff_pct: int | None = None
    commit_span_days: int | None = None
    has_releases = False
    maintained = False
    indiv_share: int | None = None
    has_indiv_attr = False

    for ev in evidence:
        mf = ev.manifest_facts
        structural.update(_parse_csv_tokens(mf.get("structural_signals"), _ALLOWED_STRUCTURAL))
        quality_cfg.update(_parse_csv_tokens(mf.get("quality_configs"), _ALLOWED_QUALITY_CFG))
        if mf.get("quality_checks_passed", "").lower() == "true":
            quality_verified = True
        usefulness.update(_parse_csv_tokens(mf.get("usefulness_signals"), _ALLOWED_USEFULNESS))
        if mf.get("has_tests", "").lower() == "true" or "test_status" in mf:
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
        raw_readme = mf.get("readme_text") or ev.excerpt or ""
        if raw_readme:
            readme_tokens.update(_TOKEN_RE.findall(raw_readme.lower())[:200])
        diff_val = _parse_int(mf.get("original_diff_pct"), min_val=0, max_val=100)
        if diff_val is not None:
            original_diff_pct = (
                diff_val if original_diff_pct is None else max(original_diff_pct, diff_val)
            )
        span_val = _parse_int(mf.get("commit_span_days"), min_val=0, max_val=36_500)
        if span_val is not None:
            commit_span_days = (
                span_val if commit_span_days is None else max(commit_span_days, span_val)
            )

        if ev.contribution_scope == ContributionScope.INDIVIDUAL_CONTRIBUTION:
            share_val = _parse_int(mf.get("owner_commit_share_pct"), min_val=0, max_val=100)
            if share_val is not None:
                has_indiv_attr = True
                indiv_share = share_val if indiv_share is None else max(indiv_share, share_val)
            else:
                owner_c = _parse_int(mf.get("owner_commits"), min_val=0)
                total_c = _parse_int(mf.get("total_commits"), min_val=1)
                if owner_c is not None and total_c is not None and owner_c <= total_c:
                    has_indiv_attr = True
                    pct = (owner_c * 100) // total_c
                    indiv_share = pct if indiv_share is None else max(indiv_share, pct)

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
        is_fork=any(r.fork for r in repos),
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
