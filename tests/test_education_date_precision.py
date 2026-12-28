"""Regression coverage for truthful month-precision education records."""

from datetime import UTC, date, datetime

import pytest
from pydantic import ValidationError

from careeros.cv.models import CVAudience, CVGenerationRequest, CVSectionKind
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.education_dates import education_date_iso, education_portfolio_range
from careeros.knowledge.entities import EducationRecord
from careeros.knowledge.privacy import project_public_knowledge, record_content_digest
from careeros.knowledge.snapshot import KnowledgeSnapshot
from careeros.portfolio.composition import compose_public_portfolio_content
from careeros.qa.grounding import run_claim_grounding_gate
from careeros.vault.sqlite_index import EphemeralSQLiteIndex


def _replace_dates(snapshot: KnowledgeSnapshot) -> KnowledgeSnapshot:
    original = snapshot.educations[0]
    record = EducationRecord.model_validate(
        {**original.model_dump(), "start_date": "2023-09", "end_date": "2027-05"}
    )
    approvals = [
        approval.model_copy(update={"target_digest": record_content_digest(record)})
        if approval.target_id == record.id
        else approval
        for approval in snapshot.approvals
    ]
    result = snapshot.model_copy(update={"educations": [record], "approvals": approvals})
    return KnowledgeSnapshot.model_validate_json(result.canonical_json())


def test_month_precision_roundtrip_and_public_projection() -> None:
    snapshot = _replace_dates(build_synthetic_demo_snapshot())
    record = snapshot.educations[0]
    assert record.start_date == "2023-09"
    assert record.end_date == "2027-05"
    projection = project_public_knowledge(snapshot)
    assert projection.educations[0].start_date == "2023-09"
    assert projection.educations[0].end_date == "2027-05"
    index = EphemeralSQLiteIndex()
    try:
        index.rebuild_from_snapshot(snapshot)
        assert index.list_educations()[0]["start_date"] == "2023-09"
        assert index.list_educations()[0]["end_date"] == "2027-05"
    finally:
        index.close()
    composed = compose_public_portfolio_content(snapshot, evaluation_date=date(2026, 1, 1))
    assert composed.content is not None
    assert composed.content.educations[0].date_range == "2023-09–2027-05"
    gate = run_claim_grounding_gate(snapshot, portfolio_content=composed.content)
    assert "portfolio_education_field_mismatch" not in gate.finding_codes


def test_month_precision_cv_and_grounding() -> None:
    snapshot = _replace_dates(build_synthetic_cv_snapshot())
    request = CVGenerationRequest(
        audience=CVAudience.PUBLIC,
        generated_at=datetime(2026, 12, 18, tzinfo=UTC),
    )
    candidate = generate_cv_candidate(snapshot, request)
    assert candidate.status == "ready" and candidate.document is not None
    education = next(
        section
        for section in candidate.document.sections
        if section.section == CVSectionKind.EDUCATION
    )
    assert education.entries[0].date_range == "2023-09 - 2027-05"
    gate = run_claim_grounding_gate(snapshot, cv_document=candidate.document)
    assert "cv_entry_field_mismatch" not in gate.finding_codes


def test_legacy_exact_dates_and_ongoing_months() -> None:
    snapshot = build_synthetic_demo_snapshot()
    old = snapshot.educations[0]
    assert isinstance(old.start_date, date)
    assert education_date_iso(old.start_date) == "2024-08-01"
    assert education_portfolio_range(old.start_date, None) == "2024–Present"
    assert education_portfolio_range("2024-08", None) == "2024-08–Present"
    reparsed = KnowledgeSnapshot.model_validate_json(snapshot.canonical_json())
    assert record_content_digest(reparsed.educations[0]) == record_content_digest(old)


@pytest.mark.parametrize("invalid", ["2025-00", "2025-13", "2025-8", "0000-01", "unknown"])
def test_invalid_months_rejected(invalid: str) -> None:
    old = build_synthetic_demo_snapshot().educations[0]
    with pytest.raises(ValidationError):
        EducationRecord.model_validate({**old.model_dump(), "start_date": invalid})
