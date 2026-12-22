"""Comprehensive coverage and security-boundary tests for worker, sandbox, and engine."""

from __future__ import annotations

import json
import subprocess
import traceback
from datetime import UTC, date, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, call, patch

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
    _CLEANUP_MAX_ATTEMPTS,
    _CLEANUP_RETRY_BACKOFF_SECONDS,
    _cleanup_container,
    parse_bounded_worker_stdout,
    validate_worker_result_payload,
)
from careeros.certificates.validation import acquire_immutable_certificate_input
from careeros.errors import CertificateProcessingError, KnowledgeValidationError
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


def test_fix007_strict_worker_stdout_validation_and_canary() -> None:
    policy = CertificateProcessingPolicy()
    canary = "CANARY_SECRET_TOKEN_12345"

    with pytest.raises(CertificateProcessingError) as exc_empty:
        parse_bounded_worker_stdout(b"   \n")
    assert exc_empty.value.code == "WORKER_NO_OUTPUT"

    with pytest.raises(CertificateProcessingError) as exc_u8:
        parse_bounded_worker_stdout(b"\xff\xfe\xfd")
    assert exc_u8.value.code == "WORKER_INVALID_OUTPUT"
    assert exc_u8.value.__cause__ is None

    with pytest.raises(CertificateProcessingError) as exc_nan:
        parse_bounded_worker_stdout(b'{"status": "ok", "val": NaN}')
    assert exc_nan.value.code == "WORKER_INVALID_OUTPUT"

    with pytest.raises(CertificateProcessingError) as exc_multi:
        parse_bounded_worker_stdout(b'{"status": "ok"}{"status": "ok"}')
    assert exc_multi.value.code == "WORKER_INVALID_OUTPUT"

    with pytest.raises(CertificateProcessingError) as exc_arr:
        parse_bounded_worker_stdout(b"[1, 2, 3]")
    assert exc_arr.value.code == "WORKER_INVALID_OUTPUT"

    with pytest.raises(CertificateProcessingError) as exc_big:
        parse_bounded_worker_stdout(b"{" + (b" " * 1_048_577) + b"}")
    assert exc_big.value.code == "WORKER_OUTPUT_LIMIT"

    bad_payloads: list[tuple[dict[str, object], int]] = [
        ({"status": "unknown_status"}, 0),
        ({"status": "error", "code": canary}, 1),
        ({"status": "quarantined", "code": "UNKNOWN_CODE"}, 0),
        ({"status": "ok", "page_count": True, "pages": []}, 0),
        ({"status": "ok", "page_count": 1, "pages": []}, 1),
        ({"status": "ok", "page_count": 2, "pages": []}, 0),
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
        tb = "".join(traceback.format_exception(exc_val.value))
        assert canary not in str(exc_val.value)
        assert canary not in exc_val.value.code
        assert canary not in tb
        assert exc_val.value.__cause__ is None


def test_fix006_cleanup_container_fail_closed_paths() -> None:
    # 1. Container definitively absent ("No such container")
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=[
            MagicMock(returncode=0, stderr=""),
            MagicMock(returncode=1, stdout="", stderr="Error: No such container: x"),
        ],
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-test1")

    # 2. Container present and stopped, retried and confirmed absent on attempt 2
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=0, stdout="exited|false\n", stderr=""),
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=1, stdout="", stderr="Error: No such container: x"),
            ],
        ) as mock_stopped_run,
        patch("careeros.certificates.sandbox.time.sleep") as mock_stopped_sleep,
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-test2")
    assert mock_stopped_run.call_count == 4
    stopped_rm_calls = [c.args[0] for c in mock_stopped_run.call_args_list if c.args[0][1] == "rm"]
    assert stopped_rm_calls == [
        ["/usr/bin/docker", "rm", "-f", "careeros-cert-test2"],
        ["/usr/bin/docker", "rm", "-f", "careeros-cert-test2"],
    ]
    assert mock_stopped_sleep.call_args_list == [call(_CLEANUP_RETRY_BACKOFF_SECONDS * 1)]

    # 3. Container still running across all bounded attempts -> fails closed
    expected_backoffs = [
        call(_CLEANUP_RETRY_BACKOFF_SECONDS * (attempt + 1))
        for attempt in range(_CLEANUP_MAX_ATTEMPTS - 1)
    ]
    running_responses = [
        resp
        for _ in range(_CLEANUP_MAX_ATTEMPTS)
        for resp in (
            MagicMock(returncode=0, stderr=""),
            MagicMock(returncode=0, stdout="running|true\n", stderr=""),
        )
    ]
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=running_responses,
        ) as mock_running_run,
        patch("careeros.certificates.sandbox.time.sleep") as mock_running_sleep,
    ):
        with pytest.raises(CertificateProcessingError) as exc_run:
            _cleanup_container("/usr/bin/docker", "careeros-cert-test3")
        assert exc_run.value.code == "CONTAINER_CLEANUP_FAILED"
    assert mock_running_run.call_count == _CLEANUP_MAX_ATTEMPTS * 2
    running_rm_calls = [c.args[0] for c in mock_running_run.call_args_list if c.args[0][1] == "rm"]
    assert (
        running_rm_calls
        == [["/usr/bin/docker", "rm", "-f", "careeros-cert-test3"]] * _CLEANUP_MAX_ATTEMPTS
    )
    assert mock_running_sleep.call_args_list == expected_backoffs

    # 4. Daemon unavailable / permission error on inspect -> fails closed without raw stderr
    secret_path = "/private/owner/secret_host_path"
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=[
            MagicMock(returncode=1, stderr=secret_path),
            MagicMock(
                returncode=1,
                stdout="",
                stderr=f"Cannot connect to the Docker daemon at {secret_path}",
            ),
        ],
    ):
        with pytest.raises(CertificateProcessingError) as exc_daemon:
            _cleanup_container("/usr/bin/docker", "careeros-cert-test4")
        assert exc_daemon.value.code == "CONTAINER_CLEANUP_FAILED"
        assert secret_path not in exc_daemon.value.message

    # 5. Cleanup subprocess timeout
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["docker", "rm"], timeout=10.0),
    ):
        with pytest.raises(CertificateProcessingError) as exc_to:
            _cleanup_container("/usr/bin/docker", "careeros-cert-test5")
        assert exc_to.value.code == "CONTAINER_CLEANUP_FAILED"

    # 6. Stopped container persists across all bounded attempts -> fails closed
    exited_responses = [
        resp
        for _ in range(_CLEANUP_MAX_ATTEMPTS)
        for resp in (
            MagicMock(returncode=0, stderr=""),
            MagicMock(returncode=0, stdout="exited|false\n", stderr=""),
        )
    ]
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=exited_responses,
        ) as mock_exited_run,
        patch("careeros.certificates.sandbox.time.sleep") as mock_exited_sleep,
    ):
        with pytest.raises(CertificateProcessingError) as exc_exited:
            _cleanup_container("/usr/bin/docker", "careeros-cert-test6")
        assert exc_exited.value.code == "CONTAINER_CLEANUP_FAILED"
    assert mock_exited_run.call_count == _CLEANUP_MAX_ATTEMPTS * 2
    exited_rm_calls = [c.args[0] for c in mock_exited_run.call_args_list if c.args[0][1] == "rm"]
    assert (
        exited_rm_calls
        == [["/usr/bin/docker", "rm", "-f", "careeros-cert-test6"]] * _CLEANUP_MAX_ATTEMPTS
    )
    assert mock_exited_sleep.call_args_list == expected_backoffs


def test_fix008_worker_entry_shared_page_deadlines_and_formats(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    in_dir.mkdir()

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

    (in_dir / "document.pdf").write_bytes(_pdf_bytes(pages=6))
    assert worker_entry._process_request(in_dir)["code"] == "PDF_PAGE_LIMIT_EXCEEDED"

    (in_dir / "document.pdf").write_bytes(
        _text_pdf_bytes(["Title: Worker Test Cert", "Issuer: Guild", "Issue Date: 2026-01-01"])
    )
    res_dig = worker_entry._process_request(in_dir)
    assert res_dig["status"] == "ok"
    assert res_dig["pages"][0]["method"] == "digital_pdf_text"

    (in_dir / "document.pdf").write_bytes(_pdf_bytes(pages=1))
    recorded_timeouts: list[float] = []
    clock_vals = iter([100.0, 100.0, 100.0, 108.0, 109.0])

    def _fake_render(
        pdf_path: Path,
        *,
        page_number: int,
        out_dir: Path,
        dpi: int,
        max_width: int,
        max_height: int,
        timeout_seconds: float,
    ) -> Path:
        del pdf_path, page_number, out_dir, dpi, max_width, max_height
        recorded_timeouts.append(timeout_seconds)
        p = tmp_path / "rendered.png"
        p.write_bytes(_png_bytes())
        return p

    def _fake_ocr(
        image_path: Path,
        *,
        language: str,
        timeout_seconds: float,
    ) -> dict[str, object]:
        del image_path, language
        recorded_timeouts.append(timeout_seconds)
        return {
            "text": "Title: Scanned",
            "mean_confidence": 0.9,
            "word_count": 2,
            "low_confidence_words": 0,
        }

    with (
        patch(
            "careeros.certificates.worker_entry.time.monotonic",
            side_effect=lambda: next(clock_vals, 109.0),
        ),
        patch.object(worker_entry, "_render_pdf_page", side_effect=_fake_render),
        patch.object(worker_entry, "_run_tesseract", side_effect=_fake_ocr),
    ):
        res_scan = worker_entry._process_request(in_dir)
    assert res_scan["status"] == "ok"
    assert recorded_timeouts == pytest.approx([10.0, 2.0])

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

    assert parse_certificate_date("20 May 2026") == (date(2026, 5, 20), False)
    assert parse_certificate_date("20/05/2026") == (date(2026, 5, 20), False)
    assert parse_certificate_date("03/04/2026") == (None, True)
    assert parse_certificate_date("not-a-date") == (None, False)
    assert normalize_verification_url("http://example.com") is None
    assert normalize_verification_url("https://localhost/verify") is None
    valid_url = "https://example.com/verify/1"
    assert normalize_verification_url(valid_url) == valid_url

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

    p1 = tmp_path / "p1.png"
    p1.write_bytes(_png_bytes())
    with patch("careeros.certificates.sandbox.shutil.which", return_value=None):
        batch = process_certificate_batch([p1], root_dir=tmp_path)
    assert batch.infrastructure_error == "ISOLATION_UNAVAILABLE"
    assert batch.pending_paths == ["p1.png"]

    val, _ = acquire_immutable_certificate_input(
        p1,
        root_dir=tmp_path,
        source_commit_sha="a311d3b5921e4061c5568d160393e1af79bc8ec0",
    )
    assert val.provenance_incomplete is False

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


def test_fix003_ambiguous_create_cleanup_and_reconciliation() -> None:
    """Deterministic tests for ambiguous `docker create` timeout reconciliation (`FIX-003`)."""
    # 1. Two consecutive absences confirm cleanup after ambiguous create
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=1, stdout="", stderr="No such container: c1"),
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=1, stdout="", stderr="No such container: c1"),
            ],
        ) as mock_run,
        patch("careeros.certificates.sandbox.time.monotonic", side_effect=[0.0, 0.1]),
        patch("careeros.certificates.sandbox.time.sleep") as mock_sleep,
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-amb1", ambiguous_create=True)
    assert mock_run.call_count == 4
    assert mock_sleep.call_count == 1

    # 2. Initial absence followed by delayed appearance resets counter until 2 consecutive absences
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=1, stdout="", stderr="No such container: c2"),
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=0, stdout="created|false\n", stderr=""),
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=1, stdout="", stderr="No such container: c2"),
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=1, stdout="", stderr="No such container: c2"),
            ],
        ) as mock_delayed,
        patch(
            "careeros.certificates.sandbox.time.monotonic",
            side_effect=[0.0, 0.2, 0.4, 0.6],
        ),
        patch("careeros.certificates.sandbox.time.sleep"),
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-amb2", ambiguous_create=True)
    assert mock_delayed.call_count == 8

    # 3. Reconciliation budget exhaustion when container persists -> fails closed
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=0, stdout="running|true\n", stderr=""),
                MagicMock(returncode=0, stderr=""),
                MagicMock(returncode=0, stdout="running|true\n", stderr=""),
            ],
        ),
        patch("careeros.certificates.sandbox.time.monotonic", side_effect=[0.0, 0.5, 5.0]),
        patch("careeros.certificates.sandbox.time.sleep"),
    ):
        with pytest.raises(CertificateProcessingError) as exc_exh:
            _cleanup_container("/usr/bin/docker", "careeros-cert-amb3", ambiguous_create=True)
        assert exc_exh.value.code == "CONTAINER_CLEANUP_FAILED"

    # 4. Inspect OSError / TimeoutExpired -> fails closed without leaking error details
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=[
            MagicMock(returncode=0, stderr=""),
            OSError("sensitive-host-socket"),
        ],
    ):
        with pytest.raises(CertificateProcessingError) as exc_err:
            _cleanup_container("/usr/bin/docker", "careeros-cert-amb4", ambiguous_create=True)
        assert exc_err.value.code == "CONTAINER_CLEANUP_FAILED"
        assert "sensitive-host-socket" not in exc_err.value.message

    # 5. Ambiguous docker create timeout in process_document sets ambiguous_create=True
    from careeros.certificates.sandbox import DockerContainerSandboxWorker

    worker = DockerContainerSandboxWorker(docker_executable="/usr/bin/docker")
    policy = CertificateProcessingPolicy()
    with (
        patch.object(worker, "_verify_isolation_available", return_value="/usr/bin/docker"),
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["docker", "create"], timeout=0.2),
        ),
        patch("careeros.certificates.sandbox._cleanup_container") as mock_clean,
        patch("careeros.certificates.sandbox.subprocess.Popen") as mock_popen,
        patch("careeros.certificates.sandbox.time.monotonic", side_effect=[1.0, 1.0]),
    ):
        with pytest.raises(CertificateProcessingError) as exc_to:
            worker.process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=policy,
                deadline_monotonic=1.2,
            )
        assert exc_to.value.code == "DOCUMENT_OCR_TIMEOUT"
    mock_popen.assert_not_called()
    assert mock_clean.call_count == 1
    assert mock_clean.call_args.kwargs["ambiguous_create"] is True

    # 6. Deadline expiring after successful create never starts Popen and uses ordinary cleanup
    with (
        patch.object(worker, "_verify_isolation_available", return_value="/usr/bin/docker"),
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="cid123\n", stderr=""),
        ),
        patch("careeros.certificates.sandbox._cleanup_container") as mock_clean2,
        patch("careeros.certificates.sandbox.subprocess.Popen") as mock_popen2,
        patch("careeros.certificates.sandbox.time.monotonic", side_effect=[1.0, 1.0, 1.5]),
    ):
        with pytest.raises(CertificateProcessingError) as exc_exp:
            worker.process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=policy,
                deadline_monotonic=1.2,
            )
        assert exc_exp.value.code == "DOCUMENT_OCR_TIMEOUT"
    mock_popen2.assert_not_called()
    assert mock_clean2.call_count == 1
    assert mock_clean2.call_args.kwargs["ambiguous_create"] is False
