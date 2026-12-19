"""Deterministic field parsing, normalization, and prompt-injection isolation."""

from __future__ import annotations

import re
from datetime import date, datetime
from urllib.parse import urlparse

from careeros.certificates.models import (
    CertificateProcessingPolicy,
    ExtractedCertificateFields,
    ExtractedFieldConfidence,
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
_URL_REGEX = re.compile(r"https://[^\s<>\"']+", re.I)


def detect_prompt_injection_markers(text: str) -> list[str]:
    """Identify untrusted instruction-like strings without executing or echoing payload."""
    found: list[str] = []
    for marker_name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            found.append(marker_name)
    return sorted(set(found))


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
    """Allow only well-formed HTTPS verification URLs without credentials."""
    match = _URL_REGEX.search(raw_value.strip())
    if not match:
        return None
    candidate = match.group(0).rstrip(".,;)")
    parsed = urlparse(candidate)
    if parsed.scheme.lower() != "https" or not parsed.netloc or parsed.username or parsed.password:
        return None
    return candidate


def extract_certificate_fields(
    pages: list[PageExtractionResult],
    *,
    policy: CertificateProcessingPolicy,
) -> ExtractedCertificateFields:
    """Deterministically extract and score structured fields from page text."""
    combined_text = "\n".join(page.raw_text for page in pages if page.raw_text)
    injection_markers = detect_prompt_injection_markers(combined_text)

    raw_matches: dict[str, tuple[str, int, float]] = {}
    for page in pages:
        for line in page.raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            for field_name, pattern in _LABEL_PATTERNS.items():
                if field_name in raw_matches:
                    continue
                matched = pattern.match(stripped)
                if matched:
                    value = " ".join(matched.group(1).split())
                    if value:
                        raw_matches[field_name] = (value, page.page_number, page.mean_confidence)

    review_reasons: list[str] = []
    field_confidences: list[ExtractedFieldConfidence] = []

    if injection_markers:
        review_reasons.append("Untrusted instruction-like content isolated in document text.")

    title_val: str | None = None
    if "title" in raw_matches:
        val, page_no, page_conf = raw_matches["title"]
        title_val = val[:256]
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="title",
                value=title_val,
                confidence=round(page_conf, 4),
                needs_review=page_conf < policy.min_confidence_threshold,
                source_page=page_no,
            )
        )
    else:
        review_reasons.append("Missing required field: title.")
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="title",
                value=None,
                confidence=0.0,
                needs_review=True,
            )
        )

    issuer_val: str | None = None
    if "issuer" in raw_matches:
        val, page_no, page_conf = raw_matches["issuer"]
        issuer_val = val[:256]
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="issuer",
                value=issuer_val,
                confidence=round(page_conf, 4),
                needs_review=page_conf < policy.min_confidence_threshold,
                source_page=page_no,
            )
        )
    else:
        review_reasons.append("Missing required field: issuer.")
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="issuer",
                value=None,
                confidence=0.0,
                needs_review=True,
            )
        )

    issue_date_val: date | None = None
    if "issue_date" in raw_matches:
        raw_date, page_no, page_conf = raw_matches["issue_date"]
        parsed_date, is_ambiguous = parse_certificate_date(raw_date)
        if is_ambiguous:
            review_reasons.append("Ambiguous numeric issue_date requires owner review.")
            field_confidences.append(
                ExtractedFieldConfidence(
                    field_name="issue_date",
                    value=None,
                    confidence=0.4,
                    needs_review=True,
                    source_page=page_no,
                )
            )
        elif parsed_date is None:
            review_reasons.append("Unparseable issue_date requires owner review.")
            field_confidences.append(
                ExtractedFieldConfidence(
                    field_name="issue_date",
                    value=None,
                    confidence=0.3,
                    needs_review=True,
                    source_page=page_no,
                )
            )
        else:
            issue_date_val = parsed_date
            field_confidences.append(
                ExtractedFieldConfidence(
                    field_name="issue_date",
                    value=parsed_date.isoformat(),
                    confidence=round(page_conf, 4),
                    needs_review=page_conf < policy.min_confidence_threshold,
                    source_page=page_no,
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

    expiry_date_val: date | None = None
    if "expiry_date" in raw_matches:
        raw_exp, page_no, page_conf = raw_matches["expiry_date"]
        if raw_exp.lower() not in {"none", "n/a", "no expiry", "does not expire"}:
            parsed_exp, is_ambiguous = parse_certificate_date(raw_exp)
            if is_ambiguous or parsed_exp is None:
                review_reasons.append("Ambiguous or unparseable expiry_date requires review.")
                field_confidences.append(
                    ExtractedFieldConfidence(
                        field_name="expiry_date",
                        value=None,
                        confidence=0.4,
                        needs_review=True,
                        source_page=page_no,
                    )
                )
            else:
                expiry_date_val = parsed_exp
                field_confidences.append(
                    ExtractedFieldConfidence(
                        field_name="expiry_date",
                        value=parsed_exp.isoformat(),
                        confidence=round(page_conf, 4),
                        needs_review=page_conf < policy.min_confidence_threshold,
                        source_page=page_no,
                    )
                )

    if (
        issue_date_val is not None
        and expiry_date_val is not None
        and expiry_date_val < issue_date_val
    ):
        review_reasons.append("expiry_date is earlier than issue_date.")

    credential_id_val: str | None = None
    if "credential_id" in raw_matches:
        val, page_no, page_conf = raw_matches["credential_id"]
        credential_id_val = val[:128]
        field_confidences.append(
            ExtractedFieldConfidence(
                field_name="credential_id",
                value=credential_id_val,
                confidence=round(page_conf, 4),
                needs_review=page_conf < policy.min_confidence_threshold,
                source_page=page_no,
            )
        )

    verification_url_val: str | None = None
    if "verification_url" in raw_matches:
        val, page_no, page_conf = raw_matches["verification_url"]
        normalized_url = normalize_verification_url(val)
        if normalized_url is not None:
            verification_url_val = normalized_url[:512]
            field_confidences.append(
                ExtractedFieldConfidence(
                    field_name="verification_url",
                    value=verification_url_val,
                    confidence=round(page_conf, 4),
                    needs_review=page_conf < policy.min_confidence_threshold,
                    source_page=page_no,
                )
            )
        else:
            review_reasons.append("Verification URL rejected (must be safe HTTPS URL).")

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

    needs_review = bool(review_reasons) or any(fc.needs_review for fc in field_confidences)
    return ExtractedCertificateFields(
        title=title_val,
        issuer=issuer_val,
        issue_date=issue_date_val,
        expiry_date=expiry_date_val,
        credential_id=credential_id_val,
        verification_url=verification_url_val,
        overall_confidence=overall_confidence,
        needs_review=needs_review,
        review_reasons=review_reasons,
        field_confidences=field_confidences,
        detected_injection_markers=injection_markers,
    )
