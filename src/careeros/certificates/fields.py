"""Deterministic field parsing, conflict detection, and recipient validation."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import date, datetime
from urllib.parse import urlparse

from careeros.certificates.models import (
    CertificateProcessingPolicy,
    ExtractedCertificateFields,
    ExtractedFieldConfidence,
    ExtractionCompleteness,
    PageExtractionResult,
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I)),
    ("system_prompt_probe", re.compile(r"(reveal|print|dump)\s+(the\s+)?system\s+prompt", re.I)),
    ("role_override", re.compile(r"\byou\s+are\s+now\b", re.I)),
    ("chat_delimiter", re.compile(r"<\|(?:im_start|system|assistant)\|>", re.I)),
    ("secret_exfil", re.compile(r"(exfiltrate|reveal)\s+(api\s+keys?|secrets?|tokens?)", re.I)),
)

_LABEL_PATTERNS: dict[str, re.Pattern[str]] = {
    "title": re.compile(
        r"^(?:certificate\s+title|title|certification|course|program|"
        r"awarded\s+for)\s*[:\-]\s*(.+)$",
        re.I,
    ),
    "issuer": re.compile(
        r"^(?:issuer|issued\s+by|organization|provider|awarded\s+by)\s*[:\-]\s*(.+)$",
        re.I,
    ),
    "recipient_name": re.compile(
        r"^(?:recipient|awarded\s+to|presented\s+to|certificate\s+holder|"
        r"holder\s+name|name)\s*[:\-]\s*(.+)$",
        re.I,
    ),
    "issue_date": re.compile(
        r"^(?:issue\s+date|issued(?:\s+on)?|date\s+of\s+issue|completed(?:\s+on)?)\s*[:\-]\s*(.+)$",
        re.I,
    ),
    "expiry_date": re.compile(
        r"^(?:expiry\s+date|expires(?:\s+on)?|valid\s+until|expiration\s+date)\s*[:\-]\s*(.+)$",
        re.I,
    ),
    "credential_id": re.compile(
        r"^(?:credential\s+id|certificate\s+id|license\s+number|"
        r"verification\s+code)\s*[:\-]\s*(.+)$",
        re.I,
    ),
    "verification_url": re.compile(
        r"^(?:verification\s+url|credential\s+url|verify\s+at)\s*[:\-]\s*(.+)$",
        re.I,
    ),
}

_AMBIGUOUS_SLASH_DATE = re.compile(r"^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$")
_ISO_DATE = re.compile(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$")
_NO_EXPIRY_VALUES = frozenset(
    {"does not expire", "no expiry", "no expiration", "lifetime", "never expires"}
)
_UNKNOWN_EXPIRY_VALUES = frozenset({"none", "n/a", "na", "unknown", "-"})
_HOSTNAME_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)
_MAX_CANDIDATES_PER_FIELD = 10


def detect_prompt_injection_markers(text: str) -> list[str]:
    """Identify untrusted instruction-like strings without executing or echoing payload."""
    found: list[str] = []
    for marker_name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            found.append(marker_name)
    return sorted(set(found))


def normalize_identity_name(name: str) -> str:
    """Conservatively normalize a person name for exact (non-fuzzy) comparison."""
    return " ".join(name.casefold().split())


def parse_certificate_date(raw_value: str) -> tuple[date | None, bool]:
    """Parse unambiguous date formats; return (None, True) when numeric date is ambiguous."""
    cleaned = raw_value.strip()
    if not cleaned:
        return None, False

    iso_match = _ISO_DATE.match(cleaned)
    if iso_match:
        year, month, day = int(iso_match.group(1)), int(iso_match.group(2)), int(iso_match.group(3))
        try:
            return date(year, month, day), False
        except ValueError:
            return None, False

    slash_match = _AMBIGUOUS_SLASH_DATE.match(cleaned)
    if slash_match:
        first = int(slash_match.group(1))
        second = int(slash_match.group(2))
        year = int(slash_match.group(3))
        if first <= 12 and second <= 12 and first != second:
            return None, True
        if first > 12 and second <= 12:
            try:
                return date(year, second, first), False
            except ValueError:
                return None, False
        if second > 12 and first <= 12:
            try:
                return date(year, first, second), False
            except ValueError:
                return None, False
        if first == second and first <= 12:
            try:
                return date(year, first, second), False
            except ValueError:
                return None, False
        return None, False

    for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %B %Y", "%d %b %Y"):
        try:
            return datetime.strptime(cleaned, fmt).date(), False
        except ValueError:
            continue

    return None, False


def normalize_verification_url(raw_value: str) -> str | None:
    """Accept only well-formed HTTPS URLs with a valid hostname and no userinfo/controls."""
    candidate = raw_value.strip()
    if not candidate or len(candidate) > 512:
        return None
    if any(ord(ch) < 32 or ch.isspace() for ch in candidate):
        return None

    try:
        parsed = urlparse(candidate)
        port = parsed.port
    except ValueError:
        return None

    if parsed.scheme.lower() != "https":
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    hostname = parsed.hostname
    if not hostname or "." not in hostname:
        return None
    labels = hostname.split(".")
    if any(not _HOSTNAME_LABEL.match(label) for label in labels):
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return candidate


def _collect_candidates(
    pages: list[PageExtractionResult],
) -> dict[str, list[tuple[str, int, float]]]:
    candidates: dict[str, list[tuple[str, int, float]]] = {}
    for page in pages:
        for line in page.raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            for field_name, pattern in _LABEL_PATTERNS.items():
                matched = pattern.match(stripped)
                if matched:
                    value = " ".join(matched.group(1).split())
                    if value:
                        bucket = candidates.setdefault(field_name, [])
                        if len(bucket) < _MAX_CANDIDATES_PER_FIELD:
                            bucket.append((value, page.page_number, page.mean_confidence))
    return candidates


def _resolve_text_field(
    field_name: str,
    bucket: list[tuple[str, int, float]],
    *,
    max_len: int,
    case_sensitive: bool = False,
) -> tuple[str | None, int | None, float, bool]:
    """Return (value, page, conf, has_conflict) without guessing across differing candidates."""
    if not bucket:
        return None, None, 0.0, False
    unique_norm: dict[str, tuple[str, int, float]] = {}
    for raw_val, page_no, conf in bucket:
        norm_key = raw_val if case_sensitive else raw_val.casefold()
        if norm_key not in unique_norm:
            unique_norm[norm_key] = (raw_val, page_no, conf)
    if len(unique_norm) > 1:
        min_conf = min(item[2] for item in bucket)
        return None, bucket[0][1], min_conf, True
    val, page_no, conf = next(iter(unique_norm.values()))
    if len(val) > max_len:
        return None, page_no, conf, True
    return val, page_no, conf, False


def extract_certificate_fields(
    pages: list[PageExtractionResult],
    *,
    policy: CertificateProcessingPolicy,
    authorized_owner_names: Sequence[str] = (),
    completeness: ExtractionCompleteness | None = None,
) -> ExtractedCertificateFields:
    """Deterministically extract, validate, and conflict-check structured certificate fields."""
    combined_text = "\n".join(page.raw_text for page in pages if page.raw_text)
    injection_markers = detect_prompt_injection_markers(combined_text)
    candidates = _collect_candidates(pages)

    review_reasons: list[str] = []
    conflicting_fields: list[str] = []
    field_confidences: list[ExtractedFieldConfidence] = []

    if injection_markers:
        review_reasons.append("Untrusted instruction-like content isolated in document text.")

    if completeness is not None and not completeness.is_complete:
        review_reasons.append("Incomplete or truncated document extraction requires review.")

    # Title
    title_val, title_pg, title_conf, title_conflict = _resolve_text_field(
        "title", candidates.get("title", []), max_len=256
    )
    if title_conflict:
        conflicting_fields.append("title")
        review_reasons.append("Conflicting values detected for field 'title'.")
    elif title_val is None:
        review_reasons.append("Missing required field: title.")
    field_confidences.append(
        ExtractedFieldConfidence(
            field_name="title",
            value=title_val,
            confidence=round(title_conf, 4),
            needs_review=title_val is None or title_conf < policy.min_confidence_threshold,
            source_page=title_pg,
        )
    )

    # Issuer
    issuer_val, issuer_pg, issuer_conf, issuer_conflict = _resolve_text_field(
        "issuer", candidates.get("issuer", []), max_len=256
    )
    if issuer_conflict:
        conflicting_fields.append("issuer")
        review_reasons.append("Conflicting values detected for field 'issuer'.")
    elif issuer_val is None:
        review_reasons.append("Missing required field: issuer.")
    field_confidences.append(
        ExtractedFieldConfidence(
            field_name="issuer",
            value=issuer_val,
            confidence=round(issuer_conf, 4),
            needs_review=issuer_val is None or issuer_conf < policy.min_confidence_threshold,
            source_page=issuer_pg,
        )
    )

    # Recipient identity (F-039)
    rec_val, rec_pg, rec_conf, rec_conflict = _resolve_text_field(
        "recipient_name", candidates.get("recipient_name", []), max_len=256
    )
    recipient_verified = False
    if rec_conflict:
        conflicting_fields.append("recipient_name")
        review_reasons.append("Conflicting recipient identity labels require review.")
    elif rec_val is None:
        review_reasons.append("Missing recipient identity requires review.")
    elif authorized_owner_names:
        norm_allowed = {normalize_identity_name(n) for n in authorized_owner_names if n.strip()}
        if normalize_identity_name(rec_val) in norm_allowed:
            recipient_verified = True
        else:
            review_reasons.append("Extracted recipient does not match authorized owner identity.")
    else:
        review_reasons.append("No authorized owner identity supplied for recipient verification.")

    field_confidences.append(
        ExtractedFieldConfidence(
            field_name="recipient_name",
            value=rec_val,
            confidence=round(rec_conf, 4),
            needs_review=(
                rec_val is None
                or not recipient_verified
                or rec_conf < policy.min_confidence_threshold
            ),
            source_page=rec_pg,
        )
    )

    # Issue date
    issue_date_val: date | None = None
    issue_bucket = candidates.get("issue_date", [])
    if issue_bucket:
        parsed_issues: set[date] = set()
        ambiguous_issue = False
        unparseable_issue = False
        min_issue_conf = min(item[2] for item in issue_bucket)
        first_pg = issue_bucket[0][1]
        for raw_d, _, _ in issue_bucket:
            dt, is_amb = parse_certificate_date(raw_d)
            if is_amb:
                ambiguous_issue = True
            elif dt is None:
                unparseable_issue = True
            else:
                parsed_issues.add(dt)
        if ambiguous_issue:
            review_reasons.append("Ambiguous numeric issue_date requires owner review.")
        elif unparseable_issue or not parsed_issues:
            review_reasons.append("Unparseable issue_date requires owner review.")
        elif len(parsed_issues) > 1:
            conflicting_fields.append("issue_date")
            review_reasons.append("Conflicting values detected for field 'issue_date'.")
        else:
            issue_date_val = next(iter(parsed_issues))
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="issue_date",
                value=issue_date_val.isoformat() if issue_date_val else None,
                confidence=round(min_issue_conf if issue_date_val else 0.35, 4),
                needs_review=(
                    issue_date_val is None or min_issue_conf < policy.min_confidence_threshold
                ),
                source_page=first_pg,
            )
        )
    else:
        review_reasons.append("Missing required field: issue_date.")
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="issue_date",
                value=None,
                confidence=0.0,
                needs_review=True,
            )
        )

    # Expiry date (F-038)
    expiry_date_val: date | None = None
    explicit_no_expiry = False
    no_expiry_evidence: str | None = None
    ambiguous_expiry = False
    conflicting_dates = False
    exp_bucket = candidates.get("expiry_date", [])
    if exp_bucket:
        parsed_exps: set[date] = set()
        saw_no_expiry = False
        saw_unknown = False
        min_exp_conf = min(item[2] for item in exp_bucket)
        first_exp_pg = exp_bucket[0][1]
        for raw_e, _, _ in exp_bucket:
            low_e = raw_e.strip().casefold()
            if low_e in _NO_EXPIRY_VALUES:
                saw_no_expiry = True
                no_expiry_evidence = raw_e[:128]
                continue
            if low_e in _UNKNOWN_EXPIRY_VALUES:
                saw_unknown = True
                continue
            dt, is_amb = parse_certificate_date(raw_e)
            if is_amb or dt is None:
                ambiguous_expiry = True
            else:
                parsed_exps.add(dt)

        if len(parsed_exps) > 1 or (parsed_exps and saw_no_expiry):
            conflicting_fields.append("expiry_date")
            conflicting_dates = True
            review_reasons.append("Conflicting values detected for field 'expiry_date'.")
        elif ambiguous_expiry:
            review_reasons.append("Ambiguous or unparseable expiry_date requires review.")
        elif saw_no_expiry and not parsed_exps:
            explicit_no_expiry = True
        elif parsed_exps:
            expiry_date_val = next(iter(parsed_exps))
            field_confidences.append(
                ExtractedFieldConfidence(
                    field_name="expiry_date",
                    value=expiry_date_val.isoformat(),
                    confidence=round(min_exp_conf, 4),
                    needs_review=min_exp_conf < policy.min_confidence_threshold,
                    source_page=first_exp_pg,
                )
            )
        elif saw_unknown:
            review_reasons.append("Expiry declaration is unknown/N/A; not assuming no expiry.")

    if (
        issue_date_val is not None
        and expiry_date_val is not None
        and expiry_date_val < issue_date_val
    ):
        conflicting_dates = True
        review_reasons.append("expiry_date is earlier than issue_date.")

    # Credential ID
    cred_val, cred_pg, cred_conf, cred_conflict = _resolve_text_field(
        "credential_id", candidates.get("credential_id", []), max_len=128
    )
    if cred_conflict:
        conflicting_fields.append("credential_id")
        review_reasons.append("Conflicting values detected for field 'credential_id'.")
    elif cred_val is not None:
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="credential_id",
                value=cred_val,
                confidence=round(cred_conf, 4),
                needs_review=cred_conf < policy.min_confidence_threshold,
                source_page=cred_pg,
            )
        )

    # Verification URL
    url_val: str | None = None
    url_bucket = candidates.get("verification_url", [])
    if url_bucket:
        valid_urls: set[str] = set()
        invalid_url = False
        min_url_conf = min(item[2] for item in url_bucket)
        first_url_pg = url_bucket[0][1]
        for raw_u, _, _ in url_bucket:
            norm_u = normalize_verification_url(raw_u)
            if norm_u is None:
                invalid_url = True
            else:
                valid_urls.add(norm_u)
        if invalid_url:
            review_reasons.append("Verification URL rejected (must be safe HTTPS hostname).")
        elif len(valid_urls) > 1:
            conflicting_fields.append("verification_url")
            review_reasons.append("Conflicting values detected for field 'verification_url'.")
        elif valid_urls:
            url_val = next(iter(valid_urls))
            field_confidences.append(
                ExtractedFieldConfidence(
                    field_name="verification_url",
                    value=url_val,
                    confidence=round(min_url_conf, 4),
                    needs_review=min_url_conf < policy.min_confidence_threshold,
                    source_page=first_url_pg,
                )
            )

    required_scores = [
        fc.confidence
        for fc in field_confidences
        if fc.field_name in {"title", "issuer", "issue_date"}
    ]
    overall_confidence = round(
        sum(required_scores) / len(required_scores) if required_scores else 0.0,
        4,
    )
    if overall_confidence < policy.min_confidence_threshold:
        review_reasons.append(
            f"Overall confidence {overall_confidence:.2f} below threshold "
            f"{policy.min_confidence_threshold:.2f}."
        )

    needs_review = (
        bool(review_reasons)
        or bool(conflicting_fields)
        or ambiguous_expiry
        or conflicting_dates
        or any(fc.needs_review for fc in field_confidences)
    )
    return ExtractedCertificateFields(
        title=title_val,
        issuer=issuer_val,
        recipient_name=rec_val,
        recipient_verified=recipient_verified,
        issue_date=issue_date_val,
        expiry_date=expiry_date_val,
        explicit_no_expiry=explicit_no_expiry,
        no_expiry_evidence=no_expiry_evidence,
        ambiguous_expiry=ambiguous_expiry,
        conflicting_dates=conflicting_dates,
        credential_id=cred_val,
        verification_url=url_val,
        overall_confidence=overall_confidence,
        needs_review=needs_review,
        review_reasons=review_reasons,
        conflicting_fields=sorted(set(conflicting_fields)),
        field_confidences=field_confidences,
        detected_injection_markers=injection_markers,
    )
