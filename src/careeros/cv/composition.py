"""Evidence-backed CV content composition & locked-content enforcement (`MOD-06A`)."""

from __future__ import annotations

from datetime import date

from careeros.cv.eligibility import (
    evaluate_certificate_status,
    evaluate_project_eligibility,
    index_approvals_by_target,
    is_evidence_valid,
    is_record_eligible_for_audience,
    is_safe_https_url,
)
from careeros.cv.models import (
    CVAudience,
    CVBullet,
    CVEntry,
    CVGenerationRequest,
    CVSection,
    CVSectionKind,
)
from careeros.intelligence.models import CandidateAssertion, GroundedInferenceResult
from careeros.knowledge.entities import EvidenceRecord, VerifiedClaim
from careeros.knowledge.enums import VerificationState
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
_DISALLOWED_CLAIM_STATES = frozenset({VerificationState.DISPUTED, VerificationState.REVOKED})


def _valid_claim_evidence(
    claim: VerifiedClaim,
    evidence_by_id: dict[str, EvidenceRecord],
) -> list[str]:
    if claim.archived or claim.verification_state in _DISALLOWED_CLAIM_STATES:
        return []
    valid_ids = [
        eid
        for eid in claim.evidence_ids
        if (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
    ]
    if valid_ids:
        return valid_ids
    if claim.owner_confirmed and claim.verification_state == VerificationState.OWNER_CONFIRMED:
        return []
    return []


def _format_heading(kind: CVSectionKind, style: str) -> str:
    base = _HEADING_MAP[kind]
    return base.upper() if style == "uppercase" else base


def _format_date_range(start: date, end: date | None) -> str:
    return f"{start.isoformat()} - {end.isoformat() if end else 'Present'}"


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
    grounded_by_target: dict[str, list[CandidateAssertion]] = {}
    for g in grounded_results or []:
        for claim_cand in g.validated_claims:
            tgt = claim_cand.target_project_id or claim_cand.subject_id
            if tgt:
                grounded_by_target.setdefault(tgt, []).append(claim_cand)

    excluded_reasons: list[str] = []
    blockers: list[str] = []
    sections_by_kind: dict[CVSectionKind, CVSection] = {}
    hidden = set(request.template.hidden_sections)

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
            if any(
                c.entity_id == proj.id and c.locked and not c.archived for c in snapshot.claims
            ):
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
        # VerifiedClaims for this project
        for claim in snapshot.claims:
            if claim.entity_id != proj.id or claim.archived:
                continue
            ev_ids = _valid_claim_evidence(claim, evidence_by_id)
            is_owner_conf = (
                claim.owner_confirmed
                and claim.verification_state == VerificationState.OWNER_CONFIRMED
            )
            if not ev_ids and not is_owner_conf:
                excluded_reasons.append(f"ungrounded_claim:{claim.id}")
                if claim.locked:
                    blockers.append(f"revoked_locked_claim:{claim.id}")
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

        # GroundedInferenceResult assertions (verified facts only, deterministic template)
        for fact_idx, fact in enumerate(grounded_by_target.get(proj.id, [])):
            if not fact.evidence_ids or not all(
                (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
                for eid in fact.evidence_ids
            ):
                continue
            bullet_text = (fact.factual_value or fact.text).strip()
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

        # Deterministic fallback from verified ProjectFeature if no bullets yet
        if not bullets:
            for feat in snapshot.project_features:
                if feat.project_id != proj.id or feat.archived or not feat.verified:
                    continue
                ev_ids = [
                    eid
                    for eid in feat.evidence_ids
                    if (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
                ]
                if not ev_ids:
                    continue
                bullets.append(
                    CVBullet(
                        bullet_id=f"bul_{feat.id}",
                        text=f"Implemented {feat.name}.",
                        locked=False,
                        mandatory=False,
                        priority=60,
                        source_entity_id=proj.id,
                        evidence_ids=ev_ids,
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
    if proj_entries and CVSectionKind.PROJECTS not in hidden:
        sections_by_kind[CVSectionKind.PROJECTS] = CVSection(
            section=CVSectionKind.PROJECTS,
            heading=_format_heading(CVSectionKind.PROJECTS, request.template.heading_style),
            mandatory=CVSectionKind.PROJECTS in request.budget.mandatory_sections,
            priority=90,
            entries=proj_entries,
        )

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
    if edu_entries and CVSectionKind.EDUCATION not in hidden:
        sections_by_kind[CVSectionKind.EDUCATION] = CVSection(
            section=CVSectionKind.EDUCATION,
            heading=_format_heading(CVSectionKind.EDUCATION, request.template.heading_style),
            mandatory=True,
            priority=95,
            entries=edu_entries,
        )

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
            if (ev := evidence_by_id.get(eid)) is not None and is_evidence_valid(ev)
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
    if skill_entries and CVSectionKind.SKILLS not in hidden:
        sections_by_kind[CVSectionKind.SKILLS] = CVSection(
            section=CVSectionKind.SKILLS,
            heading=_format_heading(CVSectionKind.SKILLS, request.template.heading_style),
            mandatory=CVSectionKind.SKILLS in request.budget.mandatory_sections,
            priority=90,
            entries=skill_entries,
        )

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
    if exp_entries and CVSectionKind.EXPERIENCE not in hidden:
        sections_by_kind[CVSectionKind.EXPERIENCE] = CVSection(
            section=CVSectionKind.EXPERIENCE,
            heading=_format_heading(CVSectionKind.EXPERIENCE, request.template.heading_style),
            mandatory=CVSectionKind.EXPERIENCE in request.budget.mandatory_sections,
            priority=85,
            entries=exp_entries,
        )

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
    if cert_entries and CVSectionKind.CERTIFICATIONS not in hidden:
        sections_by_kind[CVSectionKind.CERTIFICATIONS] = CVSection(
            section=CVSectionKind.CERTIFICATIONS,
            heading=_format_heading(CVSectionKind.CERTIFICATIONS, request.template.heading_style),
            mandatory=CVSectionKind.CERTIFICATIONS in request.budget.mandatory_sections,
            priority=70,
            entries=cert_entries,
        )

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
    if ach_entries and CVSectionKind.ACHIEVEMENTS not in hidden:
        sections_by_kind[CVSectionKind.ACHIEVEMENTS] = CVSection(
            section=CVSectionKind.ACHIEVEMENTS,
            heading=_format_heading(CVSectionKind.ACHIEVEMENTS, request.template.heading_style),
            mandatory=CVSectionKind.ACHIEVEMENTS in request.budget.mandatory_sections,
            priority=55,
            entries=ach_entries,
        )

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
    if comp_entries and CVSectionKind.COMPETITIONS not in hidden:
        sections_by_kind[CVSectionKind.COMPETITIONS] = CVSection(
            section=CVSectionKind.COMPETITIONS,
            heading=_format_heading(CVSectionKind.COMPETITIONS, request.template.heading_style),
            mandatory=CVSectionKind.COMPETITIONS in request.budget.mandatory_sections,
            priority=50,
            entries=comp_entries,
        )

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
    if pub_entries and CVSectionKind.PUBLICATIONS not in hidden:
        sections_by_kind[CVSectionKind.PUBLICATIONS] = CVSection(
            section=CVSectionKind.PUBLICATIONS,
            heading=_format_heading(CVSectionKind.PUBLICATIONS, request.template.heading_style),
            mandatory=CVSectionKind.PUBLICATIONS in request.budget.mandatory_sections,
            priority=60,
            entries=pub_entries,
        )

    # Order sections deterministically according to template.section_order
    ordered_sections: list[CVSection] = []
    for kind in request.template.section_order:
        if kind in sections_by_kind:
            ordered_sections.append(sections_by_kind.pop(kind))
    for kind in sorted(sections_by_kind, key=lambda k: k.value):
        ordered_sections.append(sections_by_kind[kind])

    return ordered_sections, sorted(set(excluded_reasons)), sorted(set(blockers))
