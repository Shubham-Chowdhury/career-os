"""Targeted branch-coverage tests for certificate engine modules."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, date, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from PIL import Image

from careeros.certificates import worker_entry
from careeros.certificates.deduplication import (
    check_certificate_duplicate,
    check_exact_digest_duplicate,
)
from careeros.certificates.fields import extract_certificate_fields, normalize_verification_url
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
)
from careeros.certificates.ocr import TesseractSubprocessEngine, parse_tesseract_tsv
from careeros.certificates.sandbox import DockerContainerSandboxWorker, SandboxExtractionResult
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


def test_deduplication_branches() -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    digest = "sha256:" + ("1" * 64)
    ev_other = EvidenceRecord(
        id="ev_other_01",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.GITHUB_API,
        created_at=now,
        updated_at=now,
        source_type=EvidenceSourceType.GITHUB_REPOSITORY,
        stable_source_id="repo:1",
        source_digest=digest,
        observed_at=now,
        extraction_method="api",
        verification_state=VerificationState.EXTRACTED,
        contribution_scope=ContributionScope.UNSPECIFIED,
    )
    ev_cert_old_policy = EvidenceRecord(
        id="ev_cert_oldpol",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=now,
        updated_at=now,
        source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
        stable_source_id="certdoc:oldpol",
        source_digest=digest,
        observed_at=now,
        extraction_method="ocr_image",
        verification_state=VerificationState.EXTRACTED,
        contribution_scope=ContributionScope.UNSPECIFIED,
        manifest_facts={"policy_version": "old"},
    )
    ev_orphan = ev_cert_old_policy.model_copy(
        update={"id": "ev_cert_orphan", "manifest_facts": {"policy_version": "2026.12.19"}}
    )
    cert_linked = CertificationRecord(
        id="cert_linked_01",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        title="Sys Cert",
        issuer="Guild A",
        issue_date=date(2025, 1, 1),
        credential_id="SC-1",
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=["ev_cert_orphan"],
    )

    # Policy version mismatch + orphan evidence (unlinked) -> no exact match
    res_no = check_exact_digest_duplicate(
        sha256_digest=digest,
        existing_certifications=[cert_linked],
        existing_evidence=[ev_other, ev_cert_old_policy],
        policy_version="2026.12.19",
    )
    assert res_no.is_duplicate is False

    # Linked evidence matches exact
    res_yes = check_exact_digest_duplicate(
        sha256_digest=digest,
        existing_certifications=[cert_linked],
        existing_evidence=[ev_orphan],
        policy_version="2026.12.19",
    )
    assert res_yes.is_duplicate is True

    # Semantic branches: conflicting title on same cred_id+issuer, possible semantic, renewal
    f_diff_title = _extracted_fields_helper(
        title="Different Title",
        issuer="Guild A",
        issue_date=date(2025, 1, 1),
        credential_id="SC-1",
    )
    assert (
        check_certificate_duplicate(
            sha256_digest="sha256:" + ("2" * 64),
            fields=f_diff_title,
            existing_certifications=[cert_linked],
            existing_evidence=[],
        ).duplicate_kind
        == "conflicting_credential"
    )

    f_same_cred = _extracted_fields_helper(
        title="Sys Cert",
        issuer="Guild A",
        issue_date=date(2025, 1, 1),
        credential_id="SC-1",
    )
    assert (
        check_certificate_duplicate(
            sha256_digest="sha256:" + ("3" * 64),
            fields=f_same_cred,
            existing_certifications=[cert_linked],
            existing_evidence=[],
        ).duplicate_kind
        == "possible_semantic"
    )

    f_same_title_no_cred = _extracted_fields_helper(
        title="Sys Cert",
        issuer="Guild A",
        issue_date=date(2025, 1, 1),
        credential_id=None,
    )
    assert (
        check_certificate_duplicate(
            sha256_digest="sha256:" + ("4" * 64),
            fields=f_same_title_no_cred,
            existing_certifications=[cert_linked],
            existing_evidence=[],
        ).duplicate_kind
        == "possible_semantic"
    )

    f_later_issue = _extracted_fields_helper(
        title="Sys Cert",
        issuer="Guild A",
        issue_date=date(2026, 1, 1),
        credential_id=None,
    )
    assert (
        check_certificate_duplicate(
            sha256_digest="sha256:" + ("5" * 64),
            fields=f_later_issue,
            existing_certifications=[cert_linked],
            existing_evidence=[],
        ).duplicate_kind
        == "renewal_candidate"
    )


def _extracted_fields_helper(
    *,
    title: str | None,
    issuer: str | None,
    issue_date: date | None,
    credential_id: str | None,
) -> ExtractedCertificateFields:
    return ExtractedCertificateFields(
        title=title,
        issuer=issuer,
        issue_date=issue_date,
        credential_id=credential_id,
        overall_confidence=0.95,
        needs_review=False,
    )


@pytest.mark.parametrize(
    ("raw_url", "expected"),
    [
        ("", None),
        ("https://example.com/bad path", None),
        ("https://user:pass@example.com/a", None),
        ("https://invalid_host!.com/a", None),
        ("https://example.com:99999/a", None),
        ("https://example.com:443/verify", "https://example.com:443/verify"),
    ],
)
def test_fields_url_and_conflict_branches(raw_url: str, expected: str | None) -> None:
    assert normalize_verification_url(raw_url) == expected

    text = (
        "Title: Cert A\n"
        "Issuer: Guild A\nIssuer: Guild B\n"
        "Recipient: Alice\nRecipient: Bob\n"
        "Issue Date: 2026-05-10\nIssue Date: 2026-05-11\n"
        "Expiry Date: 2025-01-01\nExpiry Date: Does not expire\n"
        "Credential ID: ID-1\nCredential ID: ID-2\n"
        "Verification URL: https://a.example.com\n"
        "Verification URL: https://b.example.com\n"
    )
    fields = extract_certificate_fields(
        [
            PageExtractionResult(
                page_number=1,
                method=PageExtractionMethod.OCR_IMAGE,
                raw_text=text,
                char_count=len(text),
                mean_confidence=0.95,
                word_count=20,
            )
        ],
        policy=CertificateProcessingPolicy(),
        authorized_owner_names=["Alice"],
    )
    assert "issuer" in fields.conflicting_fields
    assert "recipient_name" in fields.conflicting_fields
    assert "issue_date" in fields.conflicting_fields
    assert "expiry_date" in fields.conflicting_fields
    assert "credential_id" in fields.conflicting_fields
    assert "verification_url" in fields.conflicting_fields
    assert fields.needs_review is True


def test_ocr_adapter_and_tsv_branches(tmp_path: Path) -> None:
    tsv = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\t"
        "width\theight\tconf\ttext\n"
        "bad_row\n"
        "5\t1\t1\t1\t1\t1\t0\t0\t0\t0\t95\t   \n"
        "5\t1\t1\t1\t1\t2\t0\t0\t0\t0\tbad\tWordA\n"
        "5\t1\t1\t1\t1\t3\t0\t0\t0\t0\t-1\tWordB\n"
    )
    parsed = parse_tesseract_tsv(tsv)
    assert parsed.word_count == 2
    assert parsed.mean_confidence == 0.0

    img = tmp_path / "x.png"
    img.write_bytes(_png_bytes())
    with pytest.raises(CertificateProcessingError) as exc_to:
        TesseractSubprocessEngine().recognize_image(img, timeout_seconds=0.0)
    assert exc_to.value.code == "INVALID_OCR_TIMEOUT"

    ok_proc = MagicMock()
    ok_proc.returncode = 0
    ok_proc.communicate.return_value = (tsv, "")
    with patch("careeros.certificates.ocr.subprocess.Popen", return_value=ok_proc):
        out = TesseractSubprocessEngine(executable_path="/usr/bin/tesseract").recognize_image(
            img, timeout_seconds=5.0
        )
    assert out.word_count == 2


def test_validation_branches(tmp_path: Path) -> None:
    # Symlink root_dir
    real_root = tmp_path / "real_root"
    real_root.mkdir()
    link_root = tmp_path / "link_root"
    link_root.symlink_to(real_root, target_is_directory=True)
    with pytest.raises(CertificateQuarantineError) as exc_root:
        acquire_immutable_certificate_input(real_root / "a.png", root_dir=link_root)
    assert exc_root.value.code == "INVALID_ROOT_DIR"

    # Non-regular file (directory)
    sub = real_root / "subdir.png"
    sub.mkdir()
    with pytest.raises(CertificateQuarantineError) as exc_dir:
        acquire_immutable_certificate_input(sub, root_dir=real_root)
    assert exc_dir.value.code == "NOT_A_FILE"

    # Unsupported extension & bad magic bytes
    bad_ext = real_root / "cert.txt"
    bad_ext.write_bytes(_png_bytes())
    with pytest.raises(CertificateQuarantineError) as exc_ext:
        acquire_immutable_certificate_input(bad_ext, root_dir=real_root)
    assert exc_ext.value.code == "UNSUPPORTED_EXTENSION"

    bad_hdr = real_root / "bad.png"
    bad_hdr.write_bytes(b"NOTPNG")
    with pytest.raises(CertificateQuarantineError) as exc_hdr:
        acquire_immutable_certificate_input(bad_hdr, root_dir=real_root)
    assert exc_hdr.value.code == "UNSUPPORTED_MAGIC_BYTES"


def test_integration_branches_and_materialization(tmp_path: Path) -> None:
    img = tmp_path / "doc.png"
    img.write_bytes(_png_bytes())

    class _QuarantineWorker:
        def process_document(
            self,
            staged_bytes: bytes,
            *,
            detected_format: CertificateDocumentFormat,
            policy: CertificateProcessingPolicy,
            deadline_monotonic: float,
        ) -> SandboxExtractionResult:
            del staged_bytes, detected_format, policy, deadline_monotonic
            raise CertificateQuarantineError("Bad", code="MALFORMED_IMAGE")

    out_q = process_certificate_file(img, root_dir=tmp_path, sandbox_worker=_QuarantineWorker())
    assert out_q.status == CertificateProcessingStatus.QUARANTINED

    class _ErrorWorker:
        def process_document(
            self,
            staged_bytes: bytes,
            *,
            detected_format: CertificateDocumentFormat,
            policy: CertificateProcessingPolicy,
            deadline_monotonic: float,
        ) -> SandboxExtractionResult:
            del staged_bytes, detected_format, policy, deadline_monotonic
            raise CertificateProcessingError("Failed", code="WORKER_FAILED")

    batch = process_certificate_batch([img], root_dir=tmp_path, sandbox_worker=_ErrorWorker())
    assert batch.error_count == 1
    assert batch.outcomes[0].status == CertificateProcessingStatus.PROCESSING_ERROR

    # Invalid snapshot triggers KnowledgeValidationError
    base = build_synthetic_demo_snapshot()
    broken = base.model_copy(update={"schema_version": "bad"})
    with pytest.raises(KnowledgeValidationError):
        materialize_certificate_outcomes_into_snapshot(broken, [])


def test_worker_entry_subprocess_and_main_branches(tmp_path: Path) -> None:
    # _run_bounded_subprocess success, timeout, overflow
    with pytest.raises(TimeoutError):
        worker_entry._run_bounded_subprocess(["echo"], timeout_seconds=0.0)

    proc_ok = MagicMock()
    proc_ok.stdout.read.side_effect = [b"hello", b""]
    proc_ok.stderr.read.return_value = b""
    proc_ok.wait.return_value = 0
    with patch("careeros.certificates.worker_entry.subprocess.Popen", return_value=proc_ok):
        rc, out = worker_entry._run_bounded_subprocess(["echo"], timeout_seconds=5.0)
    assert rc == 0 and out == b"hello"

    proc_ovf = MagicMock()
    proc_ovf.stdout.read.side_effect = [b"x" * 100, b""]
    proc_ovf.stderr.read.return_value = b""
    proc_ovf.wait.return_value = 0
    with patch("careeros.certificates.worker_entry.subprocess.Popen", return_value=proc_ovf):
        with pytest.raises(MemoryError):
            worker_entry._run_bounded_subprocess(
                ["echo"], timeout_seconds=5.0, max_stdout_bytes=10
            )

    proc_to = MagicMock()
    proc_to.stdout.read.return_value = b""
    proc_to.stderr.read.return_value = b""
    proc_to.wait.side_effect = [subprocess.TimeoutExpired(cmd=["x"], timeout=1.0), 1]
    with patch("careeros.certificates.worker_entry.subprocess.Popen", return_value=proc_to):
        with pytest.raises(TimeoutError):
            worker_entry._run_bounded_subprocess(["x"], timeout_seconds=1.0)

    # main() exit codes: 0, 3 (TimeoutError), 4 (MemoryError), 5 (RuntimeError), 1 (Exception)
    in_dir = tmp_path / "main_in"
    in_dir.mkdir()
    buf0 = BytesIO()
    with patch.object(worker_entry, "_process_request", return_value={"status": "ok"}):
        assert worker_entry.main(input_dir=in_dir, stdout_stream=buf0) == 0
    assert json.loads(buf0.getvalue().decode("utf-8"))["status"] == "ok"

    for exc, expected_rc in [
        (TimeoutError("t"), 3),
        (MemoryError("m"), 4),
        (RuntimeError("OCR_BINARY_MISSING"), 5),
        (ValueError("boom"), 1),
    ]:
        buf = BytesIO()
        with patch.object(worker_entry, "_process_request", side_effect=exc):
            assert worker_entry.main(input_dir=in_dir, stdout_stream=buf) == expected_rc
        assert json.loads(buf.getvalue().decode("utf-8"))["status"] == "error"

    # Sandbox expired deadline before launch
    with (
        patch("careeros.certificates.sandbox.shutil.which", return_value="/usr/bin/docker"),
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            return_value=MagicMock(returncode=0),
        ),
        patch("careeros.certificates.sandbox.time.monotonic", return_value=200.0),
    ):
        with pytest.raises(CertificateProcessingError) as exc_dl:
            DockerContainerSandboxWorker().process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=CertificateProcessingPolicy(),
                deadline_monotonic=100.0,
            )
        assert exc_dl.value.code == "DOCUMENT_OCR_TIMEOUT"
