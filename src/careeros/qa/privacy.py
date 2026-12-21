"""Bounded privacy, secret, canary, and contact leakage scanner (`QA-001`, `MOD-07`)."""

from __future__ import annotations

import re

from careeros.qa.models import QAFinding, QAGateResult, QAGateStatus, QASeverity

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_pat_classic", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b")),
    ("github_pat_fine_grained", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("generic_api_key", re.compile(r"\bsk-[0-9A-Za-z]{20,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[0-9A-Za-z._~+/=-]{20,}")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("url_embedded_credentials", re.compile(r"https?://[^\s/:@]+:[^\s/@]+@[^\s/]+")),
    ("raw_certificate_path", re.compile(r"certificates/raw/", re.IGNORECASE)),
    ("local_windows_path", re.compile(r"\b[A-Za-z]:\\")),
    ("local_runner_path", re.compile(r"/(?:home/runner|tmp)/")),
    ("internal_evidence_id", re.compile(r"\bev_[a-zA-Z0-9_-]{3,}\b")),
    ("internal_approval_id", re.compile(r"\bappr_[a-zA-Z0-9_-]{3,}\b")),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\w)\+\d[\d\s().-]{7,}\d(?:-[A-Z]+)?\b")
_MAX_SCAN_CHARS = 500_000


def scan_text_for_leaks(
    text: str,
    *,
    location: str,
    allowed_emails: set[str] | None = None,
    allowed_phones: set[str] | None = None,
    restricted_canaries: set[str] | None = None,
) -> list[QAFinding]:
    """Scan bounded public text without echoing matched sensitive values in findings."""
    findings: list[QAFinding] = []
    if not text:
        return findings

    bounded = text[:_MAX_SCAN_CHARS]
    if len(text) > _MAX_SCAN_CHARS:
        findings.append(
            QAFinding(
                code="scan_input_truncated",
                severity=QASeverity.CRITICAL,
                location=location,
                requirement_id="REQ-SEC-001",
                detail="Public candidate text exceeded bounded scan size limit.",
            )
        )

    for code, pattern in _SECRET_PATTERNS:
        if pattern.search(bounded):
            findings.append(
                QAFinding(
                    code=f"leak_{code}",
                    severity=QASeverity.CRITICAL,
                    location=location,
                    requirement_id="REQ-SEC-001",
                    detail=f"Detected prohibited pattern ({code}); value redacted.",
                )
            )

    allow_emails = {e.strip().lower() for e in (allowed_emails or set()) if e.strip()}
    for match in _EMAIL_RE.finditer(bounded):
        if match.group(0).lower() not in allow_emails:
            findings.append(
                QAFinding(
                    code="unapproved_email_disclosure",
                    severity=QASeverity.CRITICAL,
                    location=location,
                    requirement_id="REQ-SEC-001",
                    detail="Email address is not in current destination disclosure allowlist.",
                )
            )
            break

    allow_phones = {re.sub(r"\s+", "", p) for p in (allowed_phones or set()) if p.strip()}
    for match in _PHONE_RE.finditer(bounded):
        normalized = re.sub(r"\s+", "", match.group(0))
        if normalized not in allow_phones:
            findings.append(
                QAFinding(
                    code="unapproved_phone_disclosure",
                    severity=QASeverity.CRITICAL,
                    location=location,
                    requirement_id="REQ-SEC-001",
                    detail="Phone number is not in current destination disclosure allowlist.",
                )
            )
            break

    if restricted_canaries:
        low_text = bounded.lower()
        for canary in sorted(restricted_canaries):
            if canary and canary.lower() in low_text:
                findings.append(
                    QAFinding(
                        code="restricted_canary_leak",
                        severity=QASeverity.CRITICAL,
                        location=location,
                        requirement_id="REQ-SEC-001",
                        detail="Restricted canary or private marker appeared in public output.",
                    )
                )
                break

    return findings


def run_privacy_secret_gate(
    *,
    surfaces: dict[str, str],
    allowed_emails: set[str] | None = None,
    allowed_phones: set[str] | None = None,
    restricted_canaries: set[str] | None = None,
    candidate_digest: str | None = None,
) -> QAGateResult:
    """Execute QA-001 privacy & secret leakage scan across all public candidate surfaces."""
    findings: list[QAFinding] = []
    for location in sorted(surfaces):
        findings.extend(
            scan_text_for_leaks(
                surfaces[location],
                location=location,
                allowed_emails=allowed_emails,
                allowed_phones=allowed_phones,
                restricted_canaries=restricted_canaries,
            )
        )
    findings.sort(key=lambda f: (f.location, f.code))
    codes = sorted({f.code for f in findings})
    status = QAGateStatus.FAIL if findings else QAGateStatus.PASS
    return QAGateResult(
        gate_id="qa_privacy_secret_scan",
        status=status,
        severity=QASeverity.CRITICAL,
        finding_codes=codes,
        findings=findings,
        requirement_ids=["REQ-CON-009", "REQ-SEC-001"],
        candidate_digest=candidate_digest,
        details={"surfaces_scanned": str(len(surfaces))},
    )
