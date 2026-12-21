"""Group B tests: bounded privacy, secret, canary, and contact leakage scanning."""

from __future__ import annotations

from careeros.qa.models import QAGateStatus
from careeros.qa.privacy import run_privacy_secret_gate, scan_text_for_leaks


def test_clean_approved_content_and_sha256_not_flagged() -> None:
    digest = f"sha256:{'a1b2c3d4' * 8}"
    uuid_str = "550e8400-e29b-41d4-a716-446655440000"
    res = run_privacy_secret_gate(
        surfaces={
            "portfolio.content": f"Project digest {digest} id {uuid_str} public@example.dev",
            "empty.txt": "",
        },
        allowed_emails={"public@example.dev"},
        allowed_phones={"+1-555-0100"},
        restricted_canaries={"SECRET-CANARY-99"},
    )
    assert res.status == QAGateStatus.PASS
    assert res.findings == []


def test_secret_patterns_canaries_and_redaction() -> None:
    gh_pat = "ghp_" + ("A" * 24)
    fg_pat = "github_pat_" + ("B" * 24)
    ai_key = "AIza" + ("C" * 24)
    sk_key = "sk-" + ("D" * 24)
    bearer = "Bearer " + ("E" * 24)
    pem = "-----BEGIN RSA PRIVATE KEY-----"
    url_cred = "https://alice:hunter2@git.example.com/repo"
    raw_cert = "certificates/raw/degree.pdf"
    win_path = r"C:\Users\secret\file.txt"
    runner_path = "/home/runner/work/secret"
    ev_id = "ev_secret01"
    appr_id = "appr_secret01"
    canary = "PRIVATE-NOTE-CANARY-42"

    payload = " | ".join(
        [
            gh_pat,
            fg_pat,
            ai_key,
            sk_key,
            bearer,
            pem,
            url_cred,
            raw_cert,
            win_path,
            runner_path,
            ev_id,
            appr_id,
            "unapproved@example.invalid",
            "+1-555-0199-CANARY",
            canary,
        ]
    )
    res = run_privacy_secret_gate(
        surfaces={"public.json": payload},
        allowed_emails={"public@example.dev"},
        allowed_phones={"+1-555-0100"},
        restricted_canaries={canary},
    )
    assert res.status == QAGateStatus.FAIL
    for expected in (
        "leak_github_pat_classic",
        "leak_github_pat_fine_grained",
        "leak_google_api_key",
        "leak_generic_api_key",
        "leak_bearer_token",
        "leak_pem_private_key",
        "leak_url_embedded_credentials",
        "leak_raw_certificate_path",
        "leak_local_windows_path",
        "leak_local_runner_path",
        "leak_internal_evidence_id",
        "leak_internal_approval_id",
        "unapproved_email_disclosure",
        "unapproved_phone_disclosure",
        "restricted_canary_leak",
    ):
        assert expected in res.finding_codes

    # Verify matched raw secret values never appear in sanitized findings
    rendered = res.model_dump_json()
    for secret in (gh_pat, fg_pat, ai_key, sk_key, "hunter2", canary, ev_id, appr_id):
        assert secret not in rendered


def test_scan_input_truncation_fails_closed() -> None:
    findings = scan_text_for_leaks("x" * 500_050, location="huge.txt")
    assert any(f.code == "scan_input_truncated" for f in findings)


def test_surface_count_and_total_size_limits_fail_closed() -> None:
    many = {f"surf_{i:02d}.txt": "ok" for i in range(35)}
    res_count = run_privacy_secret_gate(surfaces=many)
    assert res_count.status == QAGateStatus.FAIL
    assert "scan_surface_count_exceeded" in res_count.finding_codes

    huge_total = {f"chunk_{i}.txt": "a" * 400_000 for i in range(5)}
    res_size = run_privacy_secret_gate(surfaces=huge_total)
    assert res_size.status == QAGateStatus.FAIL
    assert "scan_total_size_exceeded" in res_size.finding_codes


def test_group_d_derive_authorized_contacts_trusted_boundary() -> None:
    from datetime import UTC, datetime

    from careeros.cv.models import ContactDisclosurePolicy
    from careeros.cv.synthetic import build_synthetic_cv_snapshot
    from careeros.knowledge.entities import ApprovalRecord, PersonalProfile
    from careeros.knowledge.enums import (
        PrivacyClassification,
        ProvenanceSource,
        PublicationDestination,
    )
    from careeros.knowledge.privacy import record_content_digest
    from careeros.knowledge.snapshot import KnowledgeSnapshot
    from careeros.qa.privacy import derive_authorized_contacts

    ts = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    policy = ContactDisclosurePolicy(include_public_emails=["public@example.dev"])
    full_policy = ContactDisclosurePolicy(
        include_public_emails=["public@example.dev"],
        include_phone=True,
    )

    # Missing trusted policy on PUBLIC_CV fails closed (empty set)
    em_none, ph_none = derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=None,
        caller_emails={"attacker@evil.example", "public@example.dev"},
        caller_phones={"+1-555-0199"},
    )
    assert em_none == set()
    assert ph_none == set()

    # Trusted policy authorizes approved email, never attacker email
    em_ok, ph_ok = derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=policy,
        caller_emails={"public@example.dev", "attacker@evil.example"},
    )
    assert em_ok == {"public@example.dev"}
    assert ph_ok == set()

    # caller_emails=None means no extra narrowing; caller_emails=set() authorizes none
    em_no_narrow, ph_no_narrow = derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=full_policy,
        caller_emails=None,
        caller_phones=None,
    )
    assert em_no_narrow == {"public@example.dev"}
    assert ph_no_narrow == {"+1-555-0199-CANARY"}

    em_empty, ph_empty = derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=full_policy,
        caller_emails=set(),
        caller_phones=set(),
    )
    assert em_empty == set()
    assert ph_empty == set()

    # Caller-only narrowing to non-approved email yields empty set
    em_narrow, _ = derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=policy,
        caller_emails={"other@example.invalid"},
    )
    assert em_narrow == set()

    # Empty profiles list (validated KnowledgeSnapshot) fails closed
    no_prof_data = snap.model_dump(mode="python")
    no_prof_data["profiles"] = []
    no_prof_data["approvals"] = [
        a for a in no_prof_data["approvals"] if a["target_id"] != snap.profiles[0].id
    ]
    no_prof = KnowledgeSnapshot.model_validate(no_prof_data)
    assert derive_authorized_contacts(
        no_prof,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=policy,
    ) == (set(), set())

    # Archived profile fails closed
    arch_prof = snap.profiles[0].model_copy(update={"archived": True})
    arch_data = snap.model_dump(mode="python")
    arch_data["profiles"] = [arch_prof.model_dump(mode="python")]
    arch_snap = KnowledgeSnapshot.model_validate(arch_data)
    assert derive_authorized_contacts(
        arch_snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=policy,
    ) == (set(), set())

    # Ambiguous multiple active profiles fail closed (never union permissions)
    second_prof = PersonalProfile(
        id="prof_cvsynth02",
        full_name="Second Profile",
        headline="Alternate",
        emails=["second@example.dev"],
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    multi_data = snap.model_dump(mode="python")
    multi_data["profiles"] = [
        snap.profiles[0].model_dump(mode="python"),
        second_prof.model_dump(mode="python"),
    ]
    multi_snap = KnowledgeSnapshot.model_validate(multi_data)
    assert derive_authorized_contacts(
        multi_snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=ContactDisclosurePolicy(
            include_public_emails=["public@example.dev", "second@example.dev"]
        ),
    ) == (set(), set())

    # Unapproved / revoked profile approval fails closed
    rev_appr = ApprovalRecord(
        id="appr_profrev1",
        target_id=snap.profiles[0].id,
        target_digest=record_content_digest(snap.profiles[0]),
        destination=PublicationDestination.PUBLIC_CV,
        decision="rejected",
        approved_at=ts,
        approver="owner",
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=ts,
        updated_at=ts,
    )
    rev_snap = snap.model_copy(update={"approvals": [*snap.approvals, rev_appr]})
    assert derive_authorized_contacts(
        rev_snap,
        destination=PublicationDestination.PUBLIC_CV,
        owner_contact_policy=policy,
    ) == (set(), set())

    # Unsupported privacy tier fails closed
    priv_tier_prof = snap.profiles[0].model_copy(
        update={"privacy_tier": PrivacyClassification.CONFIDENTIAL}
    )
    conf_data = snap.model_dump(mode="python")
    conf_data["profiles"] = [priv_tier_prof.model_dump(mode="python")]
    conf_snap = KnowledgeSnapshot.model_validate(conf_data)
    assert derive_authorized_contacts(
        conf_snap,
        destination=PublicationDestination.PRIVATE_CV,
        owner_contact_policy=policy,
    ) == (set(), set())

    # Wrong destination (PUBLIC_PORTFOLIO has no approval for synthetic profile) fails closed
    assert derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        owner_contact_policy=policy,
    ) == (set(), set())

    # PRIVATE_CV requires trusted owner_contact_policy; caller_phones can only narrow
    assert derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PRIVATE_CV,
        owner_contact_policy=None,
    ) == (set(), set())
    em_priv, ph_priv = derive_authorized_contacts(
        snap,
        destination=PublicationDestination.PRIVATE_CV,
        owner_contact_policy=full_policy,
        caller_phones={"+1-555-0000"},
    )
    assert em_priv == {"public@example.dev"}
    assert ph_priv == set()
