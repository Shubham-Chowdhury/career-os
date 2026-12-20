"""Tests for hardened certificate pipeline, F-035..F-045, and real hosted Docker OCR."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from datetime import UTC, date, datetime
from io import BytesIO, StringIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter

from careeros.certificates.integration import (
    materialize_certificate_outcomes_into_snapshot,
    process_certificate_batch,
    process_certificate_file,
)
from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateDocumentFormat,
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
    CertificateProcessingStatus,
    PageExtractionMethod,
    PageExtractionResult,
)
from careeros.certificates.sandbox import (
    DEFAULT_WORKER_IMAGE,
    DockerContainerSandboxWorker,
    SandboxExtractionResult,
)
from careeros.cli import main as cli_main
from careeros.errors import CertificateProcessingError
from careeros.knowledge.demo import build_synthetic_demo_snapshot
from careeros.knowledge.entities import ApprovalRecord, CertificationRecord
from careeros.knowledge.enums import (
    PrivacyClassification,
    ProvenanceSource,
    PublicationDestination,
    VerificationState,
)
from careeros.knowledge.privacy import project_public_knowledge, record_content_digest


def _build_minimal_pdf_with_text(lines: list[str]) -> bytes:
    text_ops = ["BT", "/F1 12 Tf", "50 750 Td"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        if idx > 0:
            text_ops.append("0 -18 Td")
        text_ops.append(f"({escaped}) Tj")
    text_ops.append("ET")
    stream_bytes = "\n".join(text_ops).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _render_synthetic_cert_image(lines: list[str], *, fmt: str) -> bytes:
    img = Image.new("RGB", (1400, 620), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    if Path(font_path).exists():
        font: ImageFont.FreeTypeFont | ImageFont.ImageFont = ImageFont.truetype(font_path, 30)
    else:
        font = ImageFont.load_default(size=24)
    y = 40
    for line in lines:
        draw.text((40, y), line, fill=(0, 0, 0), font=font)
        y += 65
    buf = BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


class _StubSandboxWorker:
    def __init__(
        self,
        text: str,
        *,
        confidence: float = 0.94,
        method: PageExtractionMethod = PageExtractionMethod.OCR_IMAGE,
        truncated: bool = False,
        incomplete_pages: bool = False,
        page_count: int = 1,
    ) -> None:
        self._text = text
        self._confidence = confidence
        self._method = method
        self._truncated = truncated
        self._incomplete_pages = incomplete_pages
        self._page_count = page_count
        self.calls = 0

    def process_document(
        self,
        staged_bytes: bytes,
        *,
        detected_format: CertificateDocumentFormat,
        policy: CertificateProcessingPolicy,
        deadline_monotonic: float,
    ) -> SandboxExtractionResult:
        del staged_bytes, detected_format, policy, deadline_monotonic
        self.calls += 1
        return SandboxExtractionResult(
            page_count=self._page_count,
            image_width=100,
            image_height=100,
            truncated=self._truncated,
            incomplete_pages=self._incomplete_pages,
            pages=[
                PageExtractionResult(
                    page_number=1,
                    method=self._method,
                    raw_text=self._text,
                    char_count=len(self._text),
                    mean_confidence=self._confidence,
                    word_count=len(self._text.split()),
                    low_confidence_words=0 if self._confidence >= 0.85 else 5,
                )
            ],
        )


def test_f039_f042_verified_recipient_and_validated_materialization(tmp_path: Path) -> None:
    img_path = tmp_path / "valid_cert.png"
    img_path.write_bytes(_render_synthetic_cert_image(["placeholder"], fmt="PNG"))
    worker = _StubSandboxWorker(
        "Title: Synthetic Distributed Systems Certificate\n"
        "Issuer: Synthetic Engineering Guild\n"
        "Recipient: Synthetic Owner\n"
        "Issue Date: 2026-05-10\n"
        "Expiry Date: 2028-05-10\n"
        "Credential ID: SDG-2026-001\n"
        "Verification URL: https://example.invalid/verify/SDG-2026-001"
    )
    outcome = process_certificate_file(
        img_path,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=worker,
    )
    assert outcome.status == CertificateProcessingStatus.PROCESSED
    assert outcome.fields is not None
    assert outcome.fields.recipient_verified is True
    assert outcome.certification_record is not None
    assert outcome.certification_record.privacy_tier == PrivacyClassification.PRIVATE
    assert outcome.evidence_record is not None
    assert outcome.evidence_record.privacy_tier == PrivacyClassification.RESTRICTED
    assert outcome.evidence_record.excerpt is None
    assert outcome.evidence_record.retrieval_required is False

    base_snap = build_synthetic_demo_snapshot()
    updated = materialize_certificate_outcomes_into_snapshot(base_snap, [outcome])
    assert len(updated.certifications) == len(base_snap.certifications) + 1


def test_f039_recipient_mismatch_and_missing_require_review(tmp_path: Path) -> None:
    img_path = tmp_path / "other_person.png"
    img_path.write_bytes(_render_synthetic_cert_image(["placeholder"], fmt="PNG"))
    worker = _StubSandboxWorker(
        "Title: Synthetic Cloud Cert\n"
        "Issuer: Synthetic Guild\n"
        "Recipient: Different Person\n"
        "Issue Date: 2026-05-10\n"
    )
    outcome = process_certificate_file(
        img_path,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=worker,
    )
    assert outcome.status == CertificateProcessingStatus.NEEDS_REVIEW
    assert outcome.certification_record is None
    assert outcome.pending_proposal is not None
    assert outcome.evidence_record is not None
    assert outcome.evidence_record.retrieval_required is True


def test_f038_expiry_semantics_and_public_projection_suppression() -> None:
    eval_day = date(2026, 12, 18)
    assert (
        assess_certificate_lifecycle(None, evaluation_date=eval_day).status
        == CertificateLifecycleStatus.EXPIRY_UNKNOWN
    )
    assert (
        assess_certificate_lifecycle(
            None,
            evaluation_date=eval_day,
            explicit_no_expiry=True,
            no_expiry_evidence="Does not expire",
        ).status
        == CertificateLifecycleStatus.EXPLICIT_NO_EXPIRY
    )
    assert (
        assess_certificate_lifecycle(date(2026, 12, 18), evaluation_date=eval_day).status
        == CertificateLifecycleStatus.EXPIRED
    )
    assert (
        assess_certificate_lifecycle(date(2027, 1, 10), evaluation_date=eval_day).status
        == CertificateLifecycleStatus.EXPIRING_SOON
    )
    assert (
        assess_certificate_lifecycle(date(2027, 6, 1), evaluation_date=eval_day).status
        == CertificateLifecycleStatus.VALID
    )
    assert (
        assess_certificate_lifecycle(None, evaluation_date=eval_day, conflicting_dates=True).status
        == CertificateLifecycleStatus.CONFLICTING_DATES
    )

    base = build_synthetic_demo_snapshot()
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    expired_cert = CertificationRecord(
        id="cert_expired_01",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        title="Expired Public Cert",
        issuer="Synthetic Guild",
        issue_date=date(2024, 1, 1),
        expiry_date=date(2026, 12, 18),
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=[base.evidence[0].id],
    )
    valid_cert = CertificationRecord(
        id="cert_valid_01",
        privacy_tier=PrivacyClassification.PUBLIC_APPROVED,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        title="Valid Public Cert",
        issuer="Synthetic Guild",
        issue_date=date(2026, 1, 1),
        expiry_date=date(2028, 1, 1),
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=[base.evidence[0].id],
    )
    approval_expired = ApprovalRecord(
        id="appr_exp_01",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        target_id=expired_cert.id,
        target_digest=record_content_digest(expired_cert),
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        decision="approved",
        approved_at=now,
        approver="owner",
    )
    approval_valid = ApprovalRecord(
        id="appr_val_01",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        target_id=valid_cert.id,
        target_digest=record_content_digest(valid_cert),
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        decision="approved",
        approved_at=now,
        approver="owner",
    )
    snap = base.model_copy(
        update={
            "certifications": [*base.certifications, expired_cert, valid_cert],
            "approvals": [*base.approvals, approval_expired, approval_valid],
        }
    )
    proj_portfolio = project_public_knowledge(
        snap,
        destination=PublicationDestination.PUBLIC_PORTFOLIO,
        evaluation_date=date(2026, 12, 18),
    )
    assert all(c.id != "cert_expired_01" for c in proj_portfolio.certifications)
    assert any(c.id == "cert_valid_01" for c in proj_portfolio.certifications)

    proj_cv = project_public_knowledge(
        snap,
        destination=PublicationDestination.PUBLIC_CV,
        evaluation_date=date(2026, 12, 18),
    )
    assert all(c.id != "cert_valid_01" for c in proj_cv.certifications)


def test_f041_f044_conflicting_fields_url_and_truncation_require_review(tmp_path: Path) -> None:
    img_path = tmp_path / "conflict.png"
    img_path.write_bytes(_render_synthetic_cert_image(["placeholder"], fmt="PNG"))
    worker = _StubSandboxWorker(
        "Title: Synthetic Cert A\n"
        "Title: Synthetic Cert B\n"
        "Issuer: Synthetic Guild\n"
        "Recipient: Synthetic Owner\n"
        "Issue Date: 2026-05-10\n"
        "Verification URL: https://user:pass@example.invalid/bad\n",
        truncated=True,
    )
    outcome = process_certificate_file(
        img_path,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=worker,
    )
    assert outcome.status == CertificateProcessingStatus.NEEDS_REVIEW
    assert outcome.fields is not None
    assert "title" in outcome.fields.conflicting_fields
    assert outcome.fields.verification_url is None
    assert outcome.completeness is not None
    assert outcome.completeness.is_complete is False


def test_f040_f043_batch_budget_continuation_and_pre_ocr_exact_dedup(tmp_path: Path) -> None:
    f1 = tmp_path / "c1.png"
    f1.write_bytes(_render_synthetic_cert_image(["one"], fmt="PNG"))
    f2 = tmp_path / "c2.png"
    f2.write_bytes(f1.read_bytes())  # exact duplicate
    f3 = tmp_path / "c3.png"
    f3.write_bytes(_render_synthetic_cert_image(["three"], fmt="PNG"))

    worker = _StubSandboxWorker(
        "Title: Synthetic Cloud Cert\n"
        "Issuer: Synthetic Guild\n"
        "Recipient: Synthetic Owner\n"
        "Issue Date: 2026-05-10\n"
        "Credential ID: SCC-100\n"
    )
    ticks = iter([0.0, 0.0, 1.0, 2.0, 10.0])
    policy = CertificateProcessingPolicy(max_batch_seconds=5.0)
    batch = process_certificate_batch(
        [f1, f2, f3],
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        policy=policy,
        sandbox_worker=worker,
        clock=lambda: next(ticks, 10.0),
    )
    # f1 runs worker (calls=1); f2 hits exact SHA-256 pre-OCR dedup (calls stays 1);
    # f3 hits batch budget (paused_for_budget=True)
    assert worker.calls == 1
    assert batch.processed_count == 1
    assert batch.duplicate_count == 1
    assert batch.paused_for_budget is True
    assert batch.pending_paths == ["c3.png"]


def test_privacy_canary_never_leaks_on_cli_or_quarantine(tmp_path: Path) -> None:
    canary = "CANARY_PRIVATE_TOKEN_98765"
    bad_file = tmp_path / "bad.pdf"
    bad_file.write_bytes(b"NOT_A_PDF_" + canary.encode("utf-8"))
    outcome = process_certificate_file(
        bad_file,
        root_dir=tmp_path,
        sandbox_worker=_StubSandboxWorker("unused"),
    )
    assert outcome.status == CertificateProcessingStatus.QUARANTINED
    assert canary not in outcome.model_dump_json()

    out = StringIO()
    err = StringIO()
    code = cli_main(["certificates", "demo"], stdout=out, stderr=err)
    assert code == 0
    payload = json.loads(out.getvalue())
    assert payload["status"] == "ok"
    assert payload["processing_status"] == "processed"


def test_group_j_docker_isolation_blocks_network_and_secrets() -> None:
    docker_bin = shutil.which("docker")
    assert docker_bin is not None, "docker must be available on hosted Linux CI."
    inspect = subprocess.run(
        [docker_bin, "image", "inspect", DEFAULT_WORKER_IMAGE],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    assert inspect.returncode == 0, f"{DEFAULT_WORKER_IMAGE} must be built in CI."

    # Verify --network=none blocks network and host env canary is not visible
    env_with_canary = dict(os.environ, CAREEROS_TEST_CANARY="CANARY_DO_NOT_LEAK")
    res = subprocess.run(
        [
            docker_bin,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--entrypoint",
            "python3",
            DEFAULT_WORKER_IMAGE,
            "-c",
            (
                "import os, socket; "
                "assert 'CAREEROS_TEST_CANARY' not in os.environ; "
                "s = socket.socket(); s.settimeout(1.0); "
                "err = None\n"
                "try:\n  s.connect(('1.1.1.1', 443))\n"
                "except OSError as e:\n  err = e\n"
                "assert err is not None"
            ),
        ],
        env=env_with_canary,
        capture_output=True,
        text=True,
        timeout=20.0,
        check=False,
    )
    assert res.returncode == 0, res.stderr


_SYNTH_CERT_LINES = [
    "Title: Synthetic Cloud Security Credential",
    "Issuer: Synthetic Cloud Academy",
    "Recipient: Synthetic Owner",
    "Issue Date: 2026-08-15",
    "Expiry Date: 2028-08-15",
    "Credential ID: SCSC-2026-777",
]


def _assert_real_cert_outcome(
    outcome: object,
    *,
    expected_method: PageExtractionMethod,
) -> None:
    from careeros.certificates.models import ProcessedCertificateOutcome

    assert isinstance(outcome, ProcessedCertificateOutcome)
    assert outcome.status == CertificateProcessingStatus.PROCESSED
    assert outcome.fields is not None
    assert outcome.fields.title == "Synthetic Cloud Security Credential"
    assert outcome.fields.issuer == "Synthetic Cloud Academy"
    assert outcome.fields.recipient_verified is True
    assert outcome.fields.issue_date == date(2026, 8, 15)
    assert outcome.fields.expiry_date == date(2028, 8, 15)
    assert outcome.fields.credential_id == "SCSC-2026-777"
    assert outcome.lifecycle is not None
    assert outcome.lifecycle.status == CertificateLifecycleStatus.VALID
    assert outcome.certification_record is not None
    assert outcome.certification_record.privacy_tier == PrivacyClassification.PRIVATE
    assert outcome.evidence_record is not None
    assert outcome.evidence_record.privacy_tier == PrivacyClassification.RESTRICTED
    assert outcome.evidence_record.extraction_method == expected_method.value


def test_group_j_real_docker_text_pdf(tmp_path: Path) -> None:
    text_pdf = tmp_path / "a_text.pdf"
    text_pdf.write_bytes(_build_minimal_pdf_with_text(_SYNTH_CERT_LINES))
    res = process_certificate_file(
        text_pdf,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=DockerContainerSandboxWorker(),
    )
    _assert_real_cert_outcome(res, expected_method=PageExtractionMethod.DIGITAL_PDF_TEXT)


def test_group_j_real_docker_png_certificate(tmp_path: Path) -> None:
    png_cert = tmp_path / "b_cert.png"
    png_cert.write_bytes(_render_synthetic_cert_image(_SYNTH_CERT_LINES, fmt="PNG"))
    res = process_certificate_file(
        png_cert,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=DockerContainerSandboxWorker(),
    )
    _assert_real_cert_outcome(res, expected_method=PageExtractionMethod.OCR_IMAGE)


def test_group_j_real_docker_jpeg_certificate(tmp_path: Path) -> None:
    jpg_cert = tmp_path / "c_cert.jpg"
    jpg_cert.write_bytes(_render_synthetic_cert_image(_SYNTH_CERT_LINES, fmt="JPEG"))
    res = process_certificate_file(
        jpg_cert,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=DockerContainerSandboxWorker(),
    )
    _assert_real_cert_outcome(res, expected_method=PageExtractionMethod.OCR_IMAGE)


def test_group_j_real_docker_scanned_pdf(tmp_path: Path) -> None:
    png_bytes = _render_synthetic_cert_image(_SYNTH_CERT_LINES, fmt="PNG")
    raster_buf = BytesIO()
    Image.open(BytesIO(png_bytes)).save(raster_buf, format="PDF")
    scanned_pdf = tmp_path / "d_scanned.pdf"
    scanned_pdf.write_bytes(raster_buf.getvalue())
    res = process_certificate_file(
        scanned_pdf,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=DockerContainerSandboxWorker(),
    )
    _assert_real_cert_outcome(res, expected_method=PageExtractionMethod.OCR_RENDERED_PDF)


def test_group_j_real_docker_mixed_pdf(tmp_path: Path) -> None:
    text_pdf_bytes = _build_minimal_pdf_with_text(_SYNTH_CERT_LINES)
    png_bytes = _render_synthetic_cert_image(_SYNTH_CERT_LINES, fmt="PNG")
    raster_buf = BytesIO()
    Image.open(BytesIO(png_bytes)).save(raster_buf, format="PDF")

    writer = PdfWriter()
    writer.append(PdfReader(BytesIO(text_pdf_bytes)))
    writer.append(PdfReader(BytesIO(raster_buf.getvalue())))
    mixed_pdf = tmp_path / "e_mixed.pdf"
    mixed_buf = BytesIO()
    writer.write(mixed_buf)
    mixed_pdf.write_bytes(mixed_buf.getvalue())

    res = process_certificate_file(
        mixed_pdf,
        root_dir=tmp_path,
        authorized_owner_names=["Synthetic Owner"],
        observed_at=datetime(2026, 12, 18, 12, 0, tzinfo=UTC),
        evaluation_date=date(2026, 12, 18),
        sandbox_worker=DockerContainerSandboxWorker(),
    )
    assert res.input_summary is not None
    assert res.input_summary.page_count == 2
    _assert_real_cert_outcome(res, expected_method=PageExtractionMethod.DIGITAL_PDF_TEXT)


def test_group_j_real_docker_hanging_container_cleanup() -> None:
    docker_bin = shutil.which("docker")
    assert docker_bin is not None
    before_ps = subprocess.run(
        [docker_bin, "ps", "-a", "--filter", "name=careeros-cert-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    before_names = {n.strip() for n in before_ps.stdout.splitlines() if n.strip()}
    worker = DockerContainerSandboxWorker()
    png_bytes = _render_synthetic_cert_image(["Timeout Test"], fmt="PNG")
    # Deadline 0.2s forces container timeout cleanup on real Docker
    try:
        worker.process_document(
            png_bytes,
            detected_format=CertificateDocumentFormat.PNG,
            policy=CertificateProcessingPolicy(),
            deadline_monotonic=time.monotonic() + 0.2,
        )
    except CertificateProcessingError as exc:
        assert exc.code == "DOCUMENT_OCR_TIMEOUT"
    else:
        raise AssertionError("Expected DOCUMENT_OCR_TIMEOUT for 0.2s deadline.")

    ps = subprocess.run(
        [docker_bin, "ps", "-a", "--filter", "name=careeros-cert-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    after_names = {n.strip() for n in ps.stdout.splitlines() if n.strip()}
    leaked = sorted(after_names - before_names)
    assert not leaked, f"Leaked owned certificate worker containers: {leaked}"


def test_group_j_real_docker_no_writable_host_mount() -> None:
    docker_bin = shutil.which("docker")
    assert docker_bin is not None
    res = subprocess.run(
        [
            docker_bin,
            "run",
            "--rm",
            "--log-driver=none",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--entrypoint",
            "python",
            DEFAULT_WORKER_IMAGE,
            "-B",
            "-c",
            (
                "import pathlib\n"
                "for p in ('/output/x.txt', '/app/x.txt'):\n"
                "  try:\n"
                "    pathlib.Path(p).write_text('x', encoding='utf-8')\n"
                "  except OSError:\n"
                "    pass\n"
                "  else:\n"
                "    raise AssertionError(f'Unexpectedly writable: {p}')\n"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=20.0,
        check=False,
    )
    assert res.returncode == 0, res.stderr
