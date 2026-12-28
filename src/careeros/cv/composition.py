"""Evidence-backed CV content composition & locked-content enforcement (`MOD-06A`)."""

from __future__ import annotations

from careeros.cv.eligibility import (
    evaluate_certificate_status,
    evaluate_claim_eligibility,
    evaluate_project_eligibility,
    index_approvals_by_target,
    is_evidence_eligible_for_audience,
    is_record_eligible_for_audience,
    is_safe_https_url,
)
from careeros.cv.models import (
    CVBullet,
    CVEntry,
    CVGenerationRequest,
    CVSection,
    CVSectionKind,
)
from careeros.intelligence.grounding import build_authoritative_fact_registry
from careeros.intelligence.models import (
    ApprovedEvidenceFact,
    ApprovedProjectContext,
    CandidateAssertion,
    GroundedInferenceResult,
    InferenceRequest,
    IntelligenceTaskType,
    ProviderKind,
)
from careeros.knowledge.education_dates import EducationDate, education_date_iso
from careeros.knowledge.enums import ContributionScope, PrivacyClassification
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.ranking.models import RankingResult

_HEADING_MAP: dict[CVSectionKind, str] = {
    CVSectionKind.SUMMARY: "Professional Summary",
    CVSectionKind.EDUCATION: "Education",
    CVSectionKind.SKILLS: "Technical Skills",
    CVSectionKind.PROJECTS: "Selected Projects",
    CVSectionKind.EXPERIENCE: "Experience",
    CVSectionKind.CERTIFICATIONS: "Certifications",
    CVSectionKind.ACHIEVEMENTS: "Achievements",
    CVSectionKind.COMPETITIONS: "Competitions & Hackathons",
    CVSectionKind.PUBLICATIONS: "Research & Publications",
}


def _format_heading(kind: CVSectionKind, style: str) -> str:
    base = _HEADING_MAP[kind]
    return base.upper() if style == "uppercase" else base


def _format_date_range(start: EducationDate, end: EducationDate | None) -> str:
    return f"{education_date_iso(start)} - {education_date_iso(end) if end else 'Present'}"


def compose_cv_sections(
    snapshot: KnowledgeSnapshot,
    request: CVGenerationRequest,
    *,
    ranking_result: RankingResult | None = None,
    grounded_results: list[GroundedInferenceResult] | None = None,
) -> tuple[list[CVSection], list[str], list[str]]:
    """Compose ordered, evidence-backed CV sections with locked-content verification."""
    approvals = index_approvals_by_target(snapshot.approvals)
    repos_by_id = {r.id: r for r in snapshot.repositories}
    evidence_by_id = {e.id: e for e in snapshot.evidence}
    skills_by_id = {s.id: s for s in snapshot.skills}
    grounded_by_target: dict[str, list[tuple[ProviderKind, CandidateAssertion]]] = {}
    for g in grounded_results or []:
        for claim_cand in g.validated_claims:
            tgt = claim_cand.target_project_id or claim_cand.subject_id
            if tgt:
                grounded_by_target.setdefault(tgt, []).append((g.metadata.provider, claim_cand))

    excluded_reasons: list[str] = []
    blockers: list[str] = []
    sections_by_kind: dict[CVSectionKind, CVSection] = {}
    hidden = set(request.template.hidden_sections)

    def _register_section(
        kind: CVSectionKind,
        entries: list[CVEntry],
        *,
        priority: int,
        force_mandatory: bool = False,
    ) -> None:
        if not entries:
            return
        is_mand = force_mandatory or kind in request.budget.mandatory_sections
        if kind in hidden:
            if is_mand or any(e.mandatory or e.locked for e in entries):
                blockers.append(f"hidden_mandatory_or_locked_section:{kind.value}")
            return
        sections_by_kind[kind] = CVSection(
            section=kind,
            heading=_format_heading(kind, request.template.heading_style),
            mandatory=is_mand,
            priority=priority,
            entries=entries,
        )

    def _check_lock(bullet: CVBullet) -> None:
        if not bullet.locked:
            return
        expected = request.locked_bullet_digests.get(bullet.bullet_id)
        if expected is not None and expected != bullet.compute_locked_digest():
            blockers.append(f"locked_content_digest_mismatch:{bullet.bullet_id}")

    # 1. Projects (ordered by RankingResult if provided, while always rechecking eligibility)
    proj_by_id = {p.id: p for p in snapshot.projects}
    ordered_proj_ids: list[str] = []
    if ranking_result is not None:
        ordered_proj_ids.extend(ranking_result.selected_featured_ids)
        for pid in ranking_result.eligible_ranked_ids:
            if pid not in ordered_proj_ids:
                ordered_proj_ids.append(pid)
    for p in sorted(snapshot.projects, key=lambda x: (x.display_order or 999, x.id)):
        if p.id not in ordered_proj_ids:
            ordered_proj_ids.append(p.id)

    proj_entries: list[CVEntry] = []
    for idx, pid in enumerate(ordered_proj_ids):
        proj = proj_by_id.get(pid)
        if proj is None:
            continue
        ok, appr, repo_urls, reason = evaluate_project_eligibility(
            proj,
            snapshot=snapshot,
            audience=request.audience,
            approvals_by_target=approvals,
            repos_by_id=repos_by_id,
            evidence_by_id=evidence_by_id,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            # If a locked claim belongs to an unauthorized project, block candidate!
            if any(c.entity_id == proj.id and c.locked and not c.archived for c in snapshot.claims):
                blockers.append(f"unauthorized_locked_project_content:{proj.id}")
            continue

        eligible_skill_names: list[str] = []
        for sid in proj.skill_ids:
            sk = skills_by_id.get(sid)
            if sk is None or sk.archived:
                continue
            sk_ok, _, _ = is_record_eligible_for_audience(
                sk,
                record_id=sk.id,
                privacy_tier=sk.privacy_tier,
                archived=sk.archived,
                audience=request.audience,
                approvals_by_target=approvals,
            )
            if sk_ok:
                eligible_skill_names.append(sk.name)

        bullets: list[CVBullet] = []
        # VerifiedClaims for this project (strict destination + evidence eligibility)
        for claim in snapshot.claims:
            if claim.entity_id != proj.id or claim.archived:
                continue
            claim_ok, ev_ids, claim_reason = evaluate_claim_eligibility(
                claim,
                audience=request.audience,
                approvals_by_target=approvals,
                evidence_by_id=evidence_by_id,
            )
            if not claim_ok:
                if claim_reason:
                    excluded_reasons.append(claim_reason)
                if claim.locked:
                    blockers.append(f"unauthorized_locked_claim:{claim.id}")
                continue
            bul = CVBullet(
                bullet_id=f"bul_{claim.id}",
                text=claim.text,
                locked=claim.locked,
                locked_digest=(
                    CVBullet(
                        bullet_id=f"bul_{claim.id}",
                        text=claim.text,
                        source_entity_id=proj.id,
                        selection_reason="lock",
                    ).compute_locked_digest()
                    if claim.locked
                    else None
                ),
                mandatory=claim.locked or proj.pinned,
                priority=90 if claim.locked else 75,
                source_entity_id=proj.id,
                claim_ids=[claim.id],
                evidence_ids=ev_ids,
                technologies=eligible_skill_names,
                selection_reason="verified_claim",
            )
            _check_lock(bul)
            bullets.append(bul)

        # GroundedInferenceResult assertions validated against current-snapshot fact registry
        proj_ev_ids = {
            eid
            for c in snapshot.claims
            if c.entity_id == proj.id and not c.archived
            for eid in c.evidence_ids
            if (ev := evidence_by_id.get(eid)) is not None
            and is_evidence_eligible_for_audience(ev, audience=request.audience)
        } | {
            eid
            for f in snapshot.project_features
            if f.project_id == proj.id and not f.archived and f.verified
            for eid in f.evidence_ids
            if (ev := evidence_by_id.get(eid)) is not None
            and is_evidence_eligible_for_audience(ev, audience=request.audience)
        }
        eligible_ev_map = {
            eid: ApprovedEvidenceFact(
                evidence_id=eid,
                source_type=evidence_by_id[eid].source_type.value,
                stable_source_id=evidence_by_id[eid].stable_source_id,
                source_digest=evidence_by_id[eid].source_digest,
                contribution_scope=evidence_by_id[eid].contribution_scope,
                technologies=eligible_skill_names,
            )
            for eid in sorted(proj_ev_ids)
        }
        if eligible_ev_map:
            all_ind = all(
                ev.contribution_scope == ContributionScope.INDIVIDUAL_CONTRIBUTION
                for ev in eligible_ev_map.values()
            )
            proj_ctx = ApprovedProjectContext(
                project_id=proj.id,
                title=proj.title[:160],
                summary=proj.summary[:400] if proj.summary else None,
                contribution_scope=(
                    ContributionScope.INDIVIDUAL_CONTRIBUTION
                    if all_ind
                    else ContributionScope.PROJECT_IMPLEMENTATION
                ),
                technologies=eligible_skill_names,
                public_repo_urls=repo_urls,
                evidence_ids=sorted(eligible_ev_map),
            )
            reg_bullets = build_authoritative_fact_registry(
                InferenceRequest(
                    task_type=IntelligenceTaskType.CAREER_BULLET_GENERATION,
                    approved_evidence=list(eligible_ev_map.values()),
                    approved_projects=[proj_ctx],
                ),
                eligible_ev_map,
            )
            reg_summary = build_authoritative_fact_registry(
                InferenceRequest(
                    task_type=IntelligenceTaskType.PROJECT_ANALYSIS,
                    approved_evidence=list(eligible_ev_map.values()),
                    approved_projects=[proj_ctx],
                ),
                eligible_ev_map,
            )
            auth_registry = [*reg_bullets, *reg_summary]
        else:
            auth_registry = []

        for fact_idx, (g_provider, fact) in enumerate(grounded_by_target.get(proj.id, [])):
            if (
                fact.subject_id is not None
                and fact.target_project_id is not None
                and fact.subject_id != fact.target_project_id
            ):
                excluded_reasons.append(f"conflicting_subject_assertion:{fact.assertion_id}")
                continue
            if not fact.evidence_ids or not all(
                eid in eligible_ev_map for eid in fact.evidence_ids
            ):
                excluded_reasons.append(f"ineligible_grounded_assertion:{fact.assertion_id}")
                continue
            if g_provider == ProviderKind.GEMINI_FREE and not all(
                evidence_by_id[eid].ai_disclosure_allowed
                and evidence_by_id[eid].privacy_tier == PrivacyClassification.PUBLIC_APPROVED
                for eid in fact.evidence_ids
            ):
                excluded_reasons.append(f"ai_disclosure_denied_assertion:{fact.assertion_id}")
                continue
            matched = next(
                (
                    af
                    for af in auth_registry
                    if af.subject_id == proj.id
                    and af.fact_type == fact.fact_type
                    and set(fact.evidence_ids).issubset(af.evidence_ids)
                    and (fact.factual_value is None or fact.factual_value == af.factual_value)
                    and fact.contribution_scope == af.contribution_scope
                    and all(t.casefold() in af.technologies for t in fact.technologies)
                    and fact.text == af.rendered_text
                    and not (
                        fact.fact_type == "personal_contribution"
                        and af.contribution_scope != ContributionScope.INDIVIDUAL_CONTRIBUTION
                    )
                ),
                None,
            )
            if matched is None:
                excluded_reasons.append(f"ungrounded_or_stale_assertion:{fact.assertion_id}")
                continue
            bullet_text = fact.text.strip()
            if len(bullet_text) < 3 or any(bullet_text == b.text for b in bullets):
                continue
            bullets.append(
                CVBullet(
                    bullet_id=f"bul_{proj.id}_g{fact_idx}",
                    text=bullet_text,
                    locked=False,
                    mandatory=False,
                    priority=65,
                    source_entity_id=proj.id,
                    evidence_ids=list(fact.evidence_ids),
                    technologies=list(fact.technologies),
                    selection_reason="grounded_inference_fact",
                )
            )

        # Deterministic fallback from verified ProjectFeature (requires feature + evidence auth)
        if not bullets:
            for feat in snapshot.project_features:
                if feat.project_id != proj.id or feat.archived or not feat.verified:
                    continue
                feat_ok, _, feat_reason = is_record_eligible_for_audience(
                    feat,
                    record_id=feat.id,
                    privacy_tier=feat.privacy_tier,
                    archived=feat.archived,
                    audience=request.audience,
                    approvals_by_target=approvals,
                )
                if not feat_ok:
                    if feat_reason:
                        excluded_reasons.append(feat_reason)
                    continue
                if not feat.evidence_ids or not all(
                    (ev := evidence_by_id.get(eid)) is not None
                    and is_evidence_eligible_for_audience(ev, audience=request.audience)
                    for eid in feat.evidence_ids
                ):
                    excluded_reasons.append(f"ineligible_feature_evidence:{feat.id}")
                    continue
                bullets.append(
                    CVBullet(
                        bullet_id=f"bul_{feat.id}",
                        text=f"Implemented {feat.name}.",
                        locked=False,
                        mandatory=False,
                        priority=60,
                        source_entity_id=proj.id,
                        evidence_ids=list(feat.evidence_ids),
                        technologies=eligible_skill_names,
                        selection_reason="deterministic_verified_feature",
                    )
                )

        if not bullets:
            excluded_reasons.append(f"no_verified_bullets:{proj.id}")
            continue

        proj_url = proj.demo_url if is_safe_https_url(proj.demo_url) else None
        if proj_url is None and repo_urls:
            proj_url = repo_urls[0]
        extra_urls = [u for u in repo_urls if u != proj_url]
        proj_entries.append(
            CVEntry(
                entry_id=f"ent_{proj.id}",
                section=CVSectionKind.PROJECTS,
                title=proj.title,
                description=proj.summary,
                url=proj_url,
                extra_urls=extra_urls,
                tags=eligible_skill_names,
                bullets=bullets,
                locked=any(b.locked for b in bullets),
                mandatory=proj.pinned or any(b.locked for b in bullets),
                priority=max(10, 95 - idx * 5),
                source_entity_id=proj.id,
                evidence_ids=sorted({eid for b in bullets for eid in b.evidence_ids}),
                claim_ids=sorted({cid for b in bullets for cid in b.claim_ids}),
                approval_id=appr.id if appr else None,
                selection_reason="ranked_and_verified",
            )
        )
    _register_section(CVSectionKind.PROJECTS, proj_entries, priority=90)

    # 2. Education
    edu_entries: list[CVEntry] = []
    for edu in snapshot.educations:
        ok, appr, reason = is_record_eligible_for_audience(
            edu,
            record_id=edu.id,
            privacy_tier=edu.privacy_tier,
            archived=edu.archived,
            audience=request.audience,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            continue
        edu_entries.append(
            CVEntry(
                entry_id=f"ent_{edu.id}",
                section=CVSectionKind.EDUCATION,
                title=edu.degree,
                subtitle=edu.institution,
                date_range=_format_date_range(edu.start_date, edu.end_date),
                tags=list(edu.coursework),
                mandatory=True,
                priority=90,
                source_entity_id=edu.id,
                approval_id=appr.id if appr else None,
                selection_reason="verified_education",
            )
        )
    _register_section(CVSectionKind.EDUCATION, edu_entries, priority=95, force_mandatory=True)

    # 3. Skills (must have current evidence or belong to eligible project)
    skill_entries: list[CVEntry] = []
    grouped_skills: dict[str, list[str]] = {}
    skill_ev_ids: dict[str, list[str]] = {}
    for sk in snapshot.skills:
        ok, _, reason = is_record_eligible_for_audience(
            sk,
            record_id=sk.id,
            privacy_tier=sk.privacy_tier,
            archived=sk.archived,
            audience=request.audience,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            continue
        valid_ev = [
            eid
            for eid in sk.evidence_ids
            if (ev := evidence_by_id.get(eid)) is not None
            and is_evidence_eligible_for_audience(ev, audience=request.audience)
        ]
        if not valid_ev:
            excluded_reasons.append(f"ungrounded_skill:{sk.id}")
            continue
        grouped_skills.setdefault(sk.category, []).append(sk.name)
        skill_ev_ids.setdefault(sk.category, []).extend(valid_ev)

    for cat in sorted(grouped_skills):
        skill_entries.append(
            CVEntry(
                entry_id=f"ent_skill_{cat}",
                section=CVSectionKind.SKILLS,
                title=cat.title(),
                description=", ".join(sorted(set(grouped_skills[cat]))),
                tags=sorted(set(grouped_skills[cat])),
                mandatory=CVSectionKind.SKILLS in request.budget.mandatory_sections,
                priority=85,
                source_entity_id=f"skill_cat_{cat}",
                evidence_ids=sorted(set(skill_ev_ids[cat])),
                selection_reason="verified_skills",
            )
        )
    _register_section(CVSectionKind.SKILLS, skill_entries, priority=90)

    # 4. Experience
    exp_entries: list[CVEntry] = []
    for exp in snapshot.experiences:
        ok, appr, reason = is_record_eligible_for_audience(
            exp,
            record_id=exp.id,
            privacy_tier=exp.privacy_tier,
            archived=exp.archived,
            audience=request.audience,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            if exp.locked and not exp.archived:
                blockers.append(f"unauthorized_locked_experience:{exp.id}")
            continue
        bullets = [
            CVBullet(
                bullet_id=f"bul_{exp.id}_{i}",
                text=btext,
                locked=exp.locked,
                mandatory=exp.locked,
                priority=85 if exp.locked else 70,
                source_entity_id=exp.id,
                selection_reason="verified_experience",
            )
            for i, btext in enumerate(exp.bullets)
        ]
        exp_entries.append(
            CVEntry(
                entry_id=f"ent_{exp.id}",
                section=CVSectionKind.EXPERIENCE,
                title=exp.role,
                subtitle=exp.organization,
                date_range=_format_date_range(exp.start_date, exp.end_date),
                bullets=bullets,
                locked=exp.locked,
                mandatory=exp.locked,
                priority=80,
                source_entity_id=exp.id,
                approval_id=appr.id if appr else None,
                selection_reason="verified_experience",
            )
        )
    _register_section(CVSectionKind.EXPERIENCE, exp_entries, priority=85)

    # 5. Certifications (deduplicated by (title.lower(), issuer.lower()))
    cert_entries: list[CVEntry] = []
    seen_certs: set[tuple[str, str]] = set()
    ref_date = request.generated_at.date()
    for cert in sorted(snapshot.certifications, key=lambda c: (c.issue_date, c.id), reverse=True):
        ok, appr, badge, reason = evaluate_certificate_status(
            cert,
            audience=request.audience,
            approvals_by_target=approvals,
            evidence_by_id=evidence_by_id,
            reference_date=ref_date,
            allow_expired=request.allow_expired_certifications,
            allow_low_confidence_owner_confirmed=(
                request.allow_low_confidence_owner_confirmed_certs
            ),
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            continue
        dedup_key = (cert.title.strip().lower(), cert.issuer.strip().lower())
        if dedup_key in seen_certs:
            excluded_reasons.append(f"duplicate_certificate:{cert.id}")
            continue
        seen_certs.add(dedup_key)
        cert_url = cert.verification_url if is_safe_https_url(cert.verification_url) else None
        cert_entries.append(
            CVEntry(
                entry_id=f"ent_{cert.id}",
                section=CVSectionKind.CERTIFICATIONS,
                title=cert.title,
                subtitle=cert.issuer,
                date_range=cert.issue_date.isoformat(),
                url=cert_url,
                status_badge=badge,
                priority=70,
                source_entity_id=cert.id,
                evidence_ids=list(cert.evidence_ids),
                approval_id=appr.id if appr else None,
                selection_reason="verified_certificate",
            )
        )
    _register_section(CVSectionKind.CERTIFICATIONS, cert_entries, priority=70)

    # 6. Achievements, Competitions, Publications
    ach_entries: list[CVEntry] = []
    for ach in snapshot.achievements:
        ok, appr, reason = is_record_eligible_for_audience(
            ach,
            record_id=ach.id,
            privacy_tier=ach.privacy_tier,
            archived=ach.archived,
            audience=request.audience,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            continue
        ach_entries.append(
            CVEntry(
                entry_id=f"ent_{ach.id}",
                section=CVSectionKind.ACHIEVEMENTS,
                title=ach.title,
                subtitle=ach.issuer,
                date_range=ach.achieved_date.isoformat(),
                description=ach.description,
                priority=55,
                source_entity_id=ach.id,
                evidence_ids=list(ach.evidence_ids),
                approval_id=appr.id if appr else None,
                selection_reason="verified_achievement",
            )
        )
    _register_section(CVSectionKind.ACHIEVEMENTS, ach_entries, priority=55)

    comp_entries: list[CVEntry] = []
    for comp in snapshot.competitions:
        ok, appr, reason = is_record_eligible_for_audience(
            comp,
            record_id=comp.id,
            privacy_tier=comp.privacy_tier,
            archived=comp.archived,
            audience=request.audience,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            continue
        comp_entries.append(
            CVEntry(
                entry_id=f"ent_{comp.id}",
                section=CVSectionKind.COMPETITIONS,
                title=comp.event_name,
                subtitle=comp.placement,
                date_range=comp.event_date.isoformat(),
                priority=50,
                source_entity_id=comp.id,
                evidence_ids=list(comp.evidence_ids),
                approval_id=appr.id if appr else None,
                selection_reason="verified_competition",
            )
        )
    _register_section(CVSectionKind.COMPETITIONS, comp_entries, priority=50)

    pub_entries: list[CVEntry] = []
    for pub in snapshot.publications:
        ok, appr, reason = is_record_eligible_for_audience(
            pub,
            record_id=pub.id,
            privacy_tier=pub.privacy_tier,
            archived=pub.archived,
            audience=request.audience,
            approvals_by_target=approvals,
        )
        if not ok:
            if reason:
                excluded_reasons.append(reason)
            continue
        pub_url = pub.doi_or_url if is_safe_https_url(pub.doi_or_url) else None
        pub_entries.append(
            CVEntry(
                entry_id=f"ent_{pub.id}",
                section=CVSectionKind.PUBLICATIONS,
                title=pub.title,
                subtitle=pub.venue,
                date_range=str(pub.year),
                url=pub_url,
                priority=60,
                source_entity_id=pub.id,
                approval_id=appr.id if appr else None,
                selection_reason="verified_publication",
            )
        )
    _register_section(CVSectionKind.PUBLICATIONS, pub_entries, priority=60)

    # Order sections deterministically according to template.section_order
    ordered_sections: list[CVSection] = []
    for kind in request.template.section_order:
        if kind in sections_by_kind:
            ordered_sections.append(sections_by_kind.pop(kind))
    for kind in sorted(sections_by_kind, key=lambda k: k.value):
        ordered_sections.append(sections_by_kind[kind])

    return ordered_sections, sorted(set(excluded_reasons)), sorted(set(blockers))
