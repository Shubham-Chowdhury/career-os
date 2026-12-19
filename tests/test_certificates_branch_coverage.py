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
    parse_bounded_worker_stdout,
)
from careeros.certificates.validation import (
    _read_bounded_bytes,
    acquire_immutable_certificate_input,
)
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
    proc_ovf.pid = 88881
    proc_ovf.stdout.read.side_effect = [b"x" * 100, b""]
    proc_ovf.stderr.read.return_value = b""
    proc_ovf.wait.return_value = 0
    with (
        patch("careeros.certificates.worker_entry.subprocess.Popen", return_value=proc_ovf),
        patch("careeros.certificates.worker_entry._kill_proc_group") as mock_kill_ovf,
    ):
        with pytest.raises(MemoryError):
            worker_entry._run_bounded_subprocess(["echo"], timeout_seconds=5.0, max_stdout_bytes=10)
    mock_kill_ovf.assert_called_once_with(proc_ovf)

    proc_to = MagicMock()
    proc_to.pid = 88882
    proc_to.stdout.read.return_value = b""
    proc_to.stderr.read.return_value = b""
    proc_to.wait.side_effect = [subprocess.TimeoutExpired(cmd=["x"], timeout=1.0), 1]
    with (
        patch("careeros.certificates.worker_entry.subprocess.Popen", return_value=proc_to),
        patch("careeros.certificates.worker_entry._kill_proc_group") as mock_kill_to,
    ):
        with pytest.raises(TimeoutError):
            worker_entry._run_bounded_subprocess(["x"], timeout_seconds=1.0)
    mock_kill_to.assert_called_once_with(proc_to)

    # main() exit codes: 0, 3 (TimeoutError), 4 (MemoryError), 5 (RuntimeError), 1 (Exception)
    in_dir = tmp_path / "main_in"
    in_dir.mkdir()
    buf0 = BytesIO()
    with (
        patch("careeros.certificates.worker_entry._apply_posix_rlimits"),
        patch.object(worker_entry, "_process_request", return_value={"status": "ok"}),
    ):
        assert worker_entry.main(input_dir=in_dir, stdout_stream=buf0) == 0
    assert json.loads(buf0.getvalue().decode("utf-8"))["status"] == "ok"

    for exc, expected_rc in [
        (TimeoutError("t"), 3),
        (MemoryError("m"), 4),
        (RuntimeError("OCR_BINARY_MISSING"), 5),
        (ValueError("boom"), 1),
    ]:
        buf = BytesIO()
        with (
            patch("careeros.certificates.worker_entry._apply_posix_rlimits"),
            patch.object(worker_entry, "_process_request", side_effect=exc),
        ):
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


@pytest.mark.parametrize(
    ("raw_date", "expected"),
    [
        ("", (None, False)),
        ("2026-02-30", (None, False)),
        ("31/02/2026", (None, False)),
        ("02/31/2026", (None, False)),
        ("04/04/2026", (date(2026, 4, 4), False)),
        ("35/35/2026", (None, False)),
        ("May 20, 2026", (date(2026, 5, 20), False)),
    ],
)
def test_fields_date_and_edge_branches(
    raw_date: str,
    expected: tuple[date | None, bool],
) -> None:
    assert parse_certificate_date(raw_date) == expected

    long_title = "T" * 300
    text = f"Title: {long_title}\nIssuer: Guild\nIssue Date: bad-date\n"
    res = extract_certificate_fields(
        [
            PageExtractionResult(
                page_number=1,
                method=PageExtractionMethod.OCR_IMAGE,
                raw_text=text,
                char_count=len(text),
                mean_confidence=0.95,
                word_count=5,
            )
        ],
        policy=CertificateProcessingPolicy(),
    )
    assert "title" in res.conflicting_fields
    assert res.issue_date is None
    assert res.needs_review is True


def test_sandbox_duplicate_keys_and_stream_failures(tmp_path: Path) -> None:
    del tmp_path
    with pytest.raises(CertificateProcessingError) as exc_dup_top:
        parse_bounded_worker_stdout(b'{"status": "ok", "status": "error"}')
    assert exc_dup_top.value.code == "WORKER_INVALID_OUTPUT"

    with pytest.raises(CertificateProcessingError) as exc_dup_nest:
        parse_bounded_worker_stdout(b'{"status": "ok", "nested": {"k": 1, "k": 2}}')
    assert exc_dup_nest.value.code == "WORKER_INVALID_OUTPUT"

    with pytest.raises(CertificateProcessingError) as exc_lang:
        DockerContainerSandboxWorker(language="123")
    assert exc_lang.value.code == "INVALID_OCR_LANGUAGE"

    # _verify_isolation_available timeout & non-zero inspect
    worker = DockerContainerSandboxWorker(docker_executable="/usr/bin/docker")
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["docker"], timeout=10.0),
    ):
        with pytest.raises(CertificateProcessingError) as exc_iso_to:
            worker._verify_isolation_available()
        assert exc_iso_to.value.code == "ISOLATION_UNAVAILABLE"

    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        return_value=MagicMock(returncode=1),
    ):
        with pytest.raises(CertificateProcessingError) as exc_iso_miss:
            worker._verify_isolation_available()
        assert exc_iso_miss.value.code == "ISOLATION_UNAVAILABLE"

    # _cleanup_container inspect timeout
    with patch(
        "careeros.certificates.sandbox.subprocess.run",
        side_effect=[
            MagicMock(returncode=0, stderr=""),
            subprocess.TimeoutExpired(cmd=["docker", "inspect"], timeout=10.0),
        ],
    ):
        with pytest.raises(CertificateProcessingError) as exc_ci_to:
            _cleanup_container("/usr/bin/docker", "careeros-cert-to")
        assert exc_ci_to.value.code == "CONTAINER_CLEANUP_FAILED"

    # Stream read OSError and stdout overflow in process_document
    def _fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        if cmd[1] == "inspect":
            return MagicMock(returncode=1, stdout="", stderr="No such container")
        return MagicMock(returncode=0, stdout="", stderr="")

    proc_ovf = MagicMock()
    proc_ovf.pid = 66661
    proc_ovf.stdout.read.side_effect = [b"a" * (1_048_577), b""]
    proc_ovf.stderr.read.return_value = b""
    proc_ovf.stdout.close.side_effect = OSError("closed")
    proc_ovf.wait.return_value = 0
    with (
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=_fake_run),
        patch("careeros.certificates.sandbox.subprocess.Popen", return_value=proc_ovf),
        patch("careeros.certificates.sandbox._kill_proc_group"),
    ):
        with pytest.raises(CertificateProcessingError) as exc_ovf:
            worker.process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=CertificateProcessingPolicy(),
                deadline_monotonic=9999999999.0,
            )
        assert exc_ovf.value.code == "WORKER_OUTPUT_LIMIT"

    proc_io = MagicMock()
    proc_io.pid = 66662
    proc_io.stdout.read.side_effect = OSError("io err")
    proc_io.stderr.read.return_value = b""
    proc_io.wait.return_value = 0
    with (
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=_fake_run),
        patch("careeros.certificates.sandbox.subprocess.Popen", return_value=proc_io),
    ):
        with pytest.raises(CertificateProcessingError) as exc_io:
            worker.process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=CertificateProcessingPolicy(),
                deadline_monotonic=9999999999.0,
            )
        assert exc_io.value.code == "WORKER_INVALID_OUTPUT"


def test_validation_io_and_mutation_branches(tmp_path: Path) -> None:
    missing = tmp_path / "missing.png"
    with pytest.raises(CertificateQuarantineError) as exc_unres:
        acquire_immutable_certificate_input(missing, root_dir=tmp_path)
    assert exc_unres.value.code == "UNRESOLVED_PATH"

    sample = tmp_path / "sample.png"
    sample.write_bytes(_png_bytes())
    with pytest.raises(CertificateQuarantineError) as exc_grow:
        _read_bounded_bytes(sample, max_bytes=5)
    assert exc_grow.value.code == "FILE_SIZE_LIMIT_EXCEEDED"

    with patch.object(Path, "open", side_effect=OSError("disk err")):
        with pytest.raises(CertificateQuarantineError) as exc_open:
            _read_bounded_bytes(sample, max_bytes=1000)
        assert exc_open.value.code == "UNREADABLE_FILE"


def test_integration_materialization_conflicts_and_owner_confirmed(tmp_path: Path) -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    base = build_synthetic_demo_snapshot()
    ev_id = base.evidence[0].id
    owner_cert = CertificationRecord(
        id="cert_owner_01",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        title="Owner Cert",
        issuer="Guild",
        issue_date=date(2026, 1, 1),
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=[ev_id],
    )
    snap = base.model_copy(update={"certifications": [*base.certifications, owner_cert]})

    # OWNER_CONFIRMED record preserved even if outcome shares ID
    outcome_owner = ProcessedCertificateOutcome(
        status=CertificateProcessingStatus.PROCESSED,
        relative_path="o.png",
        certification_record=owner_cert.model_copy(update={"title": "Mutated Title"}),
    )
    res_snap = materialize_certificate_outcomes_into_snapshot(snap, [outcome_owner])
    preserved = [c for c in res_snap.certifications if c.id == "cert_owner_01"][0]
    assert preserved.title == "Owner Cert"

    # Non-owner-confirmed cert ID collision with differing evidence_ids raises
    extracted_cert = owner_cert.model_copy(
        update={"id": "cert_ext_01", "verification_state": VerificationState.EXTRACTED}
    )
    snap2 = base.model_copy(update={"certifications": [*base.certifications, extracted_cert]})
    outcome_col = ProcessedCertificateOutcome(
        status=CertificateProcessingStatus.PROCESSED,
        relative_path="c.png",
        certification_record=extracted_cert.model_copy(update={"evidence_ids": ["ev_other_999"]}),
    )
    with pytest.raises(KnowledgeValidationError):
        materialize_certificate_outcomes_into_snapshot(snap2, [outcome_col])

    # _safe_relative_label outside root_dir
    outside = tmp_path.parent / "outside_label.png"
    out_q = process_certificate_file(outside, root_dir=tmp_path)
    assert out_q.status == CertificateProcessingStatus.QUARANTINED
    assert out_q.relative_path == "outside_label.png"


def test_deduplication_and_integration_remaining_branches(tmp_path: Path) -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    base = build_synthetic_demo_snapshot()
    ev_id = base.evidence[0].id
    cert_other = CertificationRecord(
        id="cert_other_99",
        privacy_tier=PrivacyClassification.PRIVATE,
        provenance=ProvenanceSource.OWNER_MANUAL,
        created_at=now,
        updated_at=now,
        title="Unrelated Cert",
        issuer="Other Guild",
        issue_date=date(2024, 1, 1),
        verification_state=VerificationState.OWNER_CONFIRMED,
        evidence_ids=[ev_id],
    )
    # _norm(None) and non-matching active cert
    f_none = _extracted_fields_helper(title=None, issuer=None, issue_date=None, credential_id=None)
    assert (
        check_certificate_duplicate(
            sha256_digest="sha256:" + ("9" * 64),
            fields=f_none,
            existing_certifications=[cert_other],
            existing_evidence=[],
        ).duplicate_kind
        == "none"
    )

    # check_exact_digest_duplicate with policy_version=None and non-current evidence
    ev_noncurrent = EvidenceRecord(
        id="ev_nc_01",
        privacy_tier=PrivacyClassification.RESTRICTED,
        provenance=ProvenanceSource.OCR_PIPELINE,
        created_at=now,
        updated_at=now,
        source_type=EvidenceSourceType.CERTIFICATE_DOCUMENT,
        stable_source_id="certdoc:nc",
        source_digest="sha256:" + ("8" * 64),
        observed_at=now,
        extraction_method="ocr_image",
        verification_state=VerificationState.EXTRACTED,
        contribution_scope=ContributionScope.UNSPECIFIED,
        is_current=False,
    )
    assert (
        check_exact_digest_duplicate(
            sha256_digest="sha256:" + ("8" * 64),
            existing_certifications=[cert_other],
            existing_evidence=[ev_noncurrent],
            policy_version=None,
        ).is_duplicate
        is False
    )

    # Batch with incomplete_pages=True, quarantined doc, and renewal_candidate
    good_img = tmp_path / "good.png"
    good_img.write_bytes(_png_bytes())
    bad_img = tmp_path / "bad.png"
    bad_img.write_bytes(b"")

    class _MixedWorker:
        def process_document(
            self,
            staged_bytes: bytes,
            *,
            detected_format: CertificateDocumentFormat,
            policy: CertificateProcessingPolicy,
            deadline_monotonic: float,
        ) -> SandboxExtractionResult:
            del staged_bytes, detected_format, policy, deadline_monotonic
            text = (
                "Title: Unrelated Cert\n"
                "Issuer: Other Guild\n"
                "Recipient: Synthetic Owner\n"
                "Issue Date: 2026-06-01\n"
            )
            return SandboxExtractionResult(
                page_count=1,
                image_width=32,
                image_height=32,
                truncated=False,
                incomplete_pages=True,
                pages=[
                    PageExtractionResult(
                        page_number=1,
                        method=PageExtractionMethod.OCR_IMAGE,
                        raw_text=text,
                        char_count=len(text),
                        mean_confidence=0.95,
                        word_count=12,
                    )
                ],
            )

    batch = process_certificate_batch(
        [bad_img, good_img],
        root_dir=tmp_path,
        existing_certifications=[cert_other],
        authorized_owner_names=["Synthetic Owner"],
        sandbox_worker=_MixedWorker(),
    )
    assert batch.quarantined_count == 1
    assert batch.needs_review_count == 1
    assert batch.outcomes[1].status == CertificateProcessingStatus.RENEWAL_CANDIDATE
    assert "Document processing stopped before all pages completed." in batch.outcomes[1].warnings

    # Materialization post-validation failure (cert referencing missing evidence_id)
    bad_cert = cert_other.model_copy(
        update={"id": "cert_bad_ref_01", "evidence_ids": ["ev_missing_999"]}
    )
    bad_outcome = ProcessedCertificateOutcome(
        status=CertificateProcessingStatus.PROCESSED,
        relative_path="badref.png",
        certification_record=bad_cert,
    )
    with pytest.raises(KnowledgeValidationError):
        materialize_certificate_outcomes_into_snapshot(base, [bad_outcome])
