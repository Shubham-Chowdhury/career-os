"""Comprehensive coverage and security-boundary tests for worker, sandbox, and engine."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import UTC, date, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from PIL import Image
from pypdf import PdfWriter

from careeros.certificates import worker_entry
from careeros.certificates.deduplication import check_certificate_duplicate
from careeros.certificates.fields import (
    extract_certificate_fields,
    normalize_verification_url,
    parse_certificate_date,
)
from careeros.certificates.integration import (
    materialize_certificate_outcomes_into_snapshot,
    process_certificate_batch,
    process_certificate_file,
)
from careeros.certificates.models import (
    CertificateDocumentFormat,
    CertificateProcessingPolicy,
    CertificateProcessingStatus,
    ExtractedCertificateFields,
    PageExtractionMethod,
    PageExtractionResult,
    ProcessedCertificateOutcome,
)
from careeros.certificates.ocr import TesseractSubprocessEngine, parse_tesseract_tsv
from careeros.certificates.sandbox import (
    DockerContainerSandboxWorker,
    SandboxExtractionResult,
    _cleanup_container,
    _read_bounded_result_file,
    validate_worker_result_payload,
)
from careeros.certificates.validation import acquire_immutable_certificate_input
from careeros.errors import (
    CertificateProcessingError,
    CertificateQuarantineError,
    KnowledgeValidationError,
)
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.entities import CertificationRecord, EvidenceRecord
from careeros.knowledge.enums import (
    ContributionScope,
    EvidenceSourceType,
    PrivacyClassification,
    ProvenanceSource,
    VerificationState,
)


def _png_bytes(w: int = 32, h: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (w, h), color=(255, 255, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _pdf_bytes(pages: int = 1, *, password: str | None = None) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=200, height=200)
    if password is not None:
        writer.encrypt(password)
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _text_pdf_bytes(lines: list[str]) -> bytes:
    ops = ["BT", "/F1 12 Tf", "50 750 Td"]
    for i, line in enumerate(lines):
        if i > 0:
            ops.append("0 -18 Td")
        ops.append(f"({line}) Tj")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for o in objs:
        offs.append(len(out))
        out.extend(o)
    xref = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offs[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def test_fix007_strict_worker_result_validation_and_canary(tmp_path: Path) -> None:
    policy = CertificateProcessingPolicy()
    canary = "CANARY_SECRET_TOKEN_12345"

    # Non-existent file
    with pytest.raises(CertificateProcessingError) as exc_missing:
        _read_bounded_result_file(tmp_path / "missing.json")
    assert exc_missing.value.code == "WORKER_NO_OUTPUT"

    # Directory instead of regular file
    sub = tmp_path / "dir.json"
    sub.mkdir()
    with pytest.raises(CertificateProcessingError) as exc_dir:
        _read_bounded_result_file(sub)
    assert exc_dir.value.code == "WORKER_INVALID_OUTPUT"

    # Invalid UTF-8
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(CertificateProcessingError) as exc_u8:
        _read_bounded_result_file(bad_utf8)
    assert exc_u8.value.code == "WORKER_INVALID_OUTPUT"

    # NaN / Infinity rejected
    nan_json = tmp_path / "nan.json"
    nan_json.write_text('{"status": "ok", "val": NaN}', encoding="utf-8")
    with pytest.raises(CertificateProcessingError) as exc_nan:
        _read_bounded_result_file(nan_json)
    assert exc_nan.value.code == "WORKER_INVALID_OUTPUT"

    # Non-object root rejected
    arr_json = tmp_path / "arr.json"
    arr_json.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(CertificateProcessingError) as exc_arr:
        _read_bounded_result_file(arr_json)
    assert exc_arr.value.code == "WORKER_INVALID_OUTPUT"

    # Oversized result file rejected
    big_json = tmp_path / "big.json"
    big_json.write_bytes(b"{" + (b" " * (1_048_577)) + b"}")
    with pytest.raises(CertificateProcessingError) as exc_big:
        _read_bounded_result_file(big_json)
    assert exc_big.value.code == "WORKER_OUTPUT_LIMIT"

    # Symlink result file rejected
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except OSError:
        link = None
    if link is not None:
        with pytest.raises(CertificateProcessingError) as exc_sym:
            _read_bounded_result_file(link)
        assert exc_sym.value.code == "WORKER_INVALID_OUTPUT"

    # Schema & protocol rejections without leaking canary
    bad_payloads: list[tuple[dict[str, object], int]] = [
        ({"status": "unknown_status"}, 0),
        ({"status": "error", "code": canary}, 1),
        ({"status": "quarantined", "code": "UNKNOWN_CODE"}, 0),
        ({"status": "ok", "page_count": True, "pages": []}, 0),
        ({"status": "ok", "page_count": 1, "pages": []}, 1),
        ({"status": "ok", "page_count": 2, "pages": []}, 0),  # PNG max_pages=1
        (
            {
                "status": "ok",
                "page_count": 1,
                "pages": [
                    {
                        "page_number": 1,
                        "method": "ocr_image",
                        "raw_text": canary,
                        "char_count": 999,
                        "mean_confidence": 0.9,
                        "word_count": 1,
                    }
                ],
            },
            0,
        ),
    ]
    for payload, rc in bad_payloads:
        with pytest.raises(CertificateProcessingError) as exc_val:
            validate_worker_result_payload(
                payload,
                return_code=rc,
                detected_format=CertificateDocumentFormat.PNG,
                policy=policy,
            )
        assert canary not in exc_val.value.message
        assert canary not in exc_val.value.code


def test_fix006_cleanup_container_paths() -> None:
    # Already removed (inspect returns non-zero)
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=[MagicMock(returncode=0), MagicMock(returncode=1, stdout="")],
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-test1")

    # Still running -> fails closed
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=[MagicMock(returncode=0), MagicMock(returncode=0, stdout="true\n")],
    ):
        with pytest.raises(CertificateProcessingError) as exc_run:
            _cleanup_container("/usr/bin/docker", "careeros-cert-test2")
        assert exc_run.value.code == "CONTAINER_CLEANUP_FAILED"

    # Cleanup subprocess timeout
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["docker", "rm"], timeout=10.0),
    ):
        with pytest.raises(CertificateProcessingError) as exc_to:
            _cleanup_container("/usr/bin/docker", "careeros-cert-test3")
        assert exc_to.value.code == "CONTAINER_CLEANUP_FAILED"


def test_fix008_worker_entry_shared_page_deadlines_and_formats(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    in_dir.mkdir()

    # 1. Encrypted PDF
    (in_dir / "document.pdf").write_bytes(_pdf_bytes(password="secret"))
    (in_dir / "request.json").write_text(
        json.dumps(
            {
                "detected_format": "pdf",
                "max_pages_per_pdf": 5,
                "max_image_pixels": 1_000_000,
                "max_rendered_width": 1000,
                "max_rendered_height": 1000,
                "sparse_page_min_chars": 40,
                "render_dpi": 150,
                "max_extracted_chars_per_document": 5000,
                "ocr_timeout_per_page_seconds": 10.0,
                "ocr_timeout_per_document_seconds": 20.0,
            }
        ),
        encoding="utf-8",
    )
    assert worker_entry._process_request(in_dir)["code"] == "ENCRYPTED_PDF"

    # 2. Page limit exceeded
    (in_dir / "document.pdf").write_bytes(_pdf_bytes(pages=6))
    assert worker_entry._process_request(in_dir)["code"] == "PDF_PAGE_LIMIT_EXCEEDED"

    # 3. Digital PDF success
    (in_dir / "document.pdf").write_bytes(
        _text_pdf_bytes(["Title: Worker Test Cert", "Issuer: Guild", "Issue Date: 2026-01-01"])
    )
    res_dig = worker_entry._process_request(in_dir)
    assert res_dig["status"] == "ok"
    assert res_dig["pages"][0]["method"] == "digital_pdf_text"

    # 4. Shared page deadline: rendering consumes 8s of 10s page budget, OCR gets ~2s
    (in_dir / "document.pdf").write_bytes(_pdf_bytes(pages=1))
    recorded_timeouts: list[float] = []
    clock_vals = iter([100.0, 100.0, 100.0, 108.0, 109.0])

    def _fake_render(*args: object, **kwargs: object) -> Path:
        del args
        recorded_timeouts.append(float(kwargs["timeout_seconds"]))  # type: ignore[arg-type]
        p = tmp_path / "rendered.png"
        p.write_bytes(_png_bytes())
        return p

    def _fake_ocr(*args: object, **kwargs: object) -> dict[str, object]:
        del args
        recorded_timeouts.append(float(kwargs["timeout_seconds"]))  # type: ignore[arg-type]
        return {
            "text": "Title: Scanned",
            "mean_confidence": 0.9,
            "word_count": 2,
            "low_confidence_words": 0,
        }

    with (
        patch.object(worker_entry.time, "monotonic", side_effect=lambda: next(clock_vals, 109.0)),
        patch.object(worker_entry, "_render_pdf_page", side_effect=_fake_render),
        patch.object(worker_entry, "_run_tesseract", side_effect=_fake_ocr),
    ):
        res_scan = worker_entry._process_request(in_dir)
    assert res_scan["status"] == "ok"
    assert recorded_timeouts == pytest.approx([10.0, 2.0])

    # 5. Image validation inside worker_entry (PNG valid + oversized dimensions)
    (in_dir / "document.png").write_bytes(_png_bytes(1200, 50))
    (in_dir / "request.json").write_text(
        json.dumps(
            {
                "detected_format": "png",
                "max_pages_per_pdf": 5,
                "max_image_pixels": 1_000_000,
                "max_rendered_width": 1000,
                "max_rendered_height": 1000,
                "sparse_page_min_chars": 40,
                "render_dpi": 150,
                "max_extracted_chars_per_document": 5000,
                "ocr_timeout_per_page_seconds": 10.0,
                "ocr_timeout_per_document_seconds": 20.0,
            }
        ),
        encoding="utf-8",
    )
    assert worker_entry._process_request(in_dir)["code"] == "IMAGE_DIMENSION_LIMIT_EXCEEDED"


def test_fix009_dedup_fields_and_materialization_edge_cases(tmp_path: Path) -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    base_snap = build_synthetic_demo_snapshot()
    ev_id = base_snap.evidence[0].id
    active_cert = CertificationRecord(
        id="cert_active_01",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        title="Cloud Architect",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        expiry_date=date(2027, 1, 1),
        credential_id="CA-100",
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=[ev_id],
    )
    superseded_cert = active_cert.model_copy(
        update={"id": "cert_old_01", "superseded_by": "cert_active_01"}
    )

    # Renewal candidate (later expiry)
    f_renewal = ExtractedCertificateFields(
        title="Cloud Architect",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        expiry_date=date(2029, 1, 1),
        credential_id="CA-100",
        overall_confidence=0.95,
        needs_review=False,
    )
    d_ren = check_certificate_duplicate(
        sha256_digest="sha256:" + ("a" * 64),
        fields=f_renewal,
        existing_certifications=[superseded_cert, active_cert],
        existing_evidence=[],
    )
    assert d_ren.duplicate_kind == "renewal_candidate"

    # Conflicting credential (same title/issuer/issue_date, different credential_id)
    f_conf = ExtractedCertificateFields(
        title="Cloud Architect",
        issuer="Guild",
        issue_date=date(2025, 1, 1),
        credential_id="CA-999",
        overall_confidence=0.95,
        needs_review=False,
    )
    d_conf = check_certificate_duplicate(
        sha256_digest="sha256:" + ("b" * 64),
        fields=f_conf,
        existing_certifications=[active_cert],
        existing_evidence=[],
    )
    assert d_conf.duplicate_kind == "conflicting_credential"

    # Date formats & URL validation
    assert parse_certificate_date("20 May 2026") == (date(2026, 5, 20), False)
    assert parse_certificate_date("20/05/2026") == (date(2026, 5, 20), False)
    assert parse_certificate_date("03/04/2026") == (None, True)
    assert parse_certificate_date("not-a-date") == (None, False)
    assert normalize_verification_url("http://example.com") is None
    assert normalize_verification_url("https://localhost/verify") is None
    assert (
        normalize_verification_url("https://example.com/verify/1")
        == "https://example.com/verify/1"
    )

    # Materialization collision raises KnowledgeValidationError
    ev_collision = EvidenceRecord(
        id=ev_id,
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=now,
        updated_at=now,
        source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
        stable_source_id="certdoc:collision",
        source_digest="sha256:" + ("c" * 64),
        observed_at=now,
        extraction_method="ocr_image",
        verification_state=VerificationState.EXTRACTED,
        contribution_scope=ContributionScope.UNSPECIFIED,
    )
    outcome_col = ProcessedCertificateOutcome(
        status=CertificateProcessingStatus.NEEDS_REVIEW,
        relative_path="col.png",
        evidence_record=ev_collision,
    )
    with pytest.raises(KnowledgeValidationError):
        materialize_certificate_outcomes_into_snapshot(base_snap, [outcome_col])

    # Batch infrastructure error halts cleanly
    p1 = tmp_path / "p1.png"
    p1.write_bytes(_png_bytes())
    with patch("careeros.certificates.sandbox.shutil.which", return_value=None):
        batch = process_certificate_batch([p1], root_dir=tmp_path)
    assert batch.infrastructure_error == "ISOLATION_UNAVAILABLE"
    assert batch.pending_paths == ["p1.png"]

    # Acquisition with valid source_commit_sha
    val, _ = acquire_immutable_certificate_input(
        p1,
        root_dir=tmp_path,
        source_commit_sha="a311d3b5921e4061c5568d160393e1af79bc8ec0",
    )
    assert val.provenance_incomplete is False

    # Tesseract binary missing
    with patch("careeros.certificates.ocr.shutil.which", return_value=None):
        with pytest.raises(CertificateProcessingError) as exc_bin:
            TesseractSubprocessEngine().recognize_image(p1, timeout_seconds=5.0)
        assert exc_bin.value.code == "OCR_BINARY_MISSING"
    assert parse_tesseract_tsv("").word_count == 0
    assert (
        extract_certificate_fields(
            [
                PageExtractionResult(
                    page_number=1,
                    method=PageExtractionMethod.OCR_IMAGE,
                    raw_text="Expiry Date: N/A",
                    char_count=16,
                    mean_confidence=0.95,
                    word_count=3,
                )
            ],
            policy=CertificateProcessingPolicy(),
        ).needs_review
        is True
    )
