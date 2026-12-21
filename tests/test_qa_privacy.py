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
