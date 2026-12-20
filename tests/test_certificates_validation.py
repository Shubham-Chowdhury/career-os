"""Tests for immutable document acquisition, sandbox worker, and OCR adapter."""

from __future__ import annotations

import json
import os
import subprocess
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from PIL import Image
from pydantic import ValidationError
from pypdf import PdfWriter

from careeros.certificates.models import CertificateDocumentFormat, CertificateProcessingPolicy
from careeros.certificates.ocr import TesseractSubprocessEngine, parse_tesseract_tsv
from careeros.certificates.sandbox import DockerContainerSandboxWorker
from careeros.certificates.validation import (
    acquire_immutable_certificate_input,
    detect_magic_format,
    validate_certificate_file,
)
from careeros.errors import CertificateProcessingError, CertificateQuarantineError


def _png_bytes(width: int = 32, height: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (width, height), color=(255, 255, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _jpeg_bytes(width: int = 32, height: int = 32) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (width, height), color=(240, 240, 240)).save(buf, format="JPEG")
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


def test_policy_rejects_invalid_timeout_ordering() -> None:
    with pytest.raises(ValidationError):
        CertificateProcessingPolicy(
            ocr_timeout_per_page_seconds=40.0,
            ocr_timeout_per_document_seconds=20.0,
        )


def test_magic_byte_detection() -> None:
    assert detect_magic_format(_pdf_bytes()) == CertificateDocumentFormat.PDF
    assert detect_magic_format(_png_bytes()) == CertificateDocumentFormat.PNG
    assert detect_magic_format(_jpeg_bytes()) == CertificateDocumentFormat.JPEG
    assert detect_magic_format(b"NOT_A_CERT") is None


def test_acquire_immutable_input_tracks_digest_and_incomplete_provenance(tmp_path: Path) -> None:
    png_file = tmp_path / "cert.png"
    raw = _png_bytes(40, 20)
    png_file.write_bytes(raw)
    validated, acquired = acquire_immutable_certificate_input(png_file, root_dir=tmp_path)
    assert acquired == raw
    assert validated.sha256_digest.startswith("sha256:")
    assert validated.provenance_incomplete is True
    assert validated.provenance_note is not None

    with pytest.raises(CertificateQuarantineError) as exc_digest:
        acquire_immutable_certificate_input(
            png_file,
            root_dir=tmp_path,
            expected_digest="sha256:" + ("0" * 64),
        )
    assert exc_digest.value.code == "DIGEST_MISMATCH"


def test_validate_quarantines_empty_oversize_and_mismatch(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.pdf"
    empty_file.write_bytes(b"")
    with pytest.raises(CertificateQuarantineError) as exc_empty:
        validate_certificate_file(empty_file, root_dir=tmp_path)
    assert exc_empty.value.code == "EMPTY_FILE"

    mismatch_file = tmp_path / "fake.pdf"
    mismatch_file.write_bytes(_png_bytes())
    with pytest.raises(CertificateQuarantineError) as exc_mismatch:
        validate_certificate_file(mismatch_file, root_dir=tmp_path)
    assert exc_mismatch.value.code == "FORMAT_MISMATCH"

    policy = CertificateProcessingPolicy(max_document_bytes=1024)
    big_file = tmp_path / "big.pdf"
    big_file.write_bytes(_pdf_bytes(pages=1) + b"0" * 2048)
    with pytest.raises(CertificateQuarantineError) as exc_big:
        validate_certificate_file(big_file, root_dir=tmp_path, policy=policy)
    assert exc_big.value.code == "FILE_SIZE_LIMIT_EXCEEDED"


def test_validate_rejects_traversal_git_and_symlink(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside_cert.png"
    outside.write_bytes(_png_bytes())
    try:
        with pytest.raises(CertificateQuarantineError) as exc_trav:
            validate_certificate_file(outside, root_dir=tmp_path)
        assert exc_trav.value.code == "PATH_TRAVERSAL_REJECTED"
    finally:
        outside.unlink(missing_ok=True)

    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    git_cert = git_dir / "cert.png"
    git_cert.write_bytes(_png_bytes())
    with pytest.raises(CertificateQuarantineError) as exc_git:
        validate_certificate_file(git_cert, root_dir=tmp_path)
    assert exc_git.value.code == "GIT_PATH_REJECTED"

    sub_dir = tmp_path / "real_sub"
    sub_dir.mkdir()
    (sub_dir / "cert.png").write_bytes(_png_bytes())
    link_dir = tmp_path / "link_sub"
    try:
        link_dir.symlink_to(sub_dir, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this host.")
    with pytest.raises(CertificateQuarantineError) as exc_sym:
        validate_certificate_file(link_dir / "cert.png", root_dir=tmp_path)
    assert exc_sym.value.code == "SYMLINK_REJECTED"


def test_parse_tesseract_tsv_computes_confidence_and_text() -> None:
    tsv = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\t"
        "width\theight\tconf\ttext\n"
        "5\t1\t1\t1\t1\t1\t10\t10\t40\t12\t95\tTitle:\n"
        "5\t1\t1\t1\t1\t2\t60\t10\t60\t12\t90\tPython\n"
        "5\t1\t1\t1\t2\t1\t10\t30\t50\t12\t60\tIssuer:\n"
    )
    parsed = parse_tesseract_tsv(tsv)
    assert parsed.text == "Title: Python\nIssuer:"
    assert parsed.word_count == 3
    assert parsed.low_confidence_words == 1
    assert parsed.mean_confidence == pytest.approx(0.8167, abs=1e-4)


def test_tesseract_subprocess_timeout_and_errors(tmp_path: Path) -> None:
    img = tmp_path / "sample.png"
    img.write_bytes(_png_bytes())

    with pytest.raises(CertificateProcessingError) as exc_lang:
        TesseractSubprocessEngine(language="eng;rm")
    assert exc_lang.value.code == "INVALID_OCR_LANGUAGE"

    engine = TesseractSubprocessEngine(executable_path="/usr/bin/tesseract")
    mock_proc = MagicMock()
    mock_proc.pid = 424242
    mock_proc.communicate.side_effect = [
        subprocess.TimeoutExpired(cmd=["tesseract"], timeout=1.0),
        ("", ""),
    ]
    kill_patch = (
        patch.object(os, "killpg", create=True)
        if os.name != "nt"
        else patch.object(mock_proc, "kill")
    )
    with patch("careeros.certificates.ocr.subprocess.Popen", return_value=mock_proc), kill_patch:
        with pytest.raises(CertificateProcessingError) as exc_timeout:
            engine.recognize_image(img, timeout_seconds=1.0)
        assert exc_timeout.value.code == "OCR_TIMEOUT"


def test_docker_sandbox_fails_closed_when_unavailable_and_handles_limits() -> None:
    worker = DockerContainerSandboxWorker(docker_executable=None)
    with patch("careeros.certificates.sandbox.shutil.which", return_value=None):
        with pytest.raises(CertificateProcessingError) as exc_iso:
            worker.process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=CertificateProcessingPolicy(),
                deadline_monotonic=9999999999.0,
            )
        assert exc_iso.value.code == "ISOLATION_UNAVAILABLE"

    # Simulate timeout and stdout overflow in DockerContainerSandboxWorker
    mock_proc = MagicMock()
    mock_proc.pid = 99999
    mock_proc.stdout.read.return_value = b""
    mock_proc.stderr.read.return_value = b""
    mock_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd=["docker"], timeout=1.0), 1]

    kill_patch = (
        patch.object(os, "killpg", create=True)
        if os.name != "nt"
        else patch.object(mock_proc, "kill")
    )

    def _fake_run(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        if cmd[1] == "inspect":
            return MagicMock(returncode=1, stdout="", stderr="No such container")
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("careeros.certificates.sandbox.shutil.which", return_value="/usr/bin/docker"),
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=_fake_run),
        patch("careeros.certificates.sandbox.subprocess.Popen", return_value=mock_proc),
        patch("careeros.certificates.sandbox.time.monotonic", return_value=100.0),
        kill_patch,
    ):
        with pytest.raises(CertificateProcessingError) as exc_to:
            worker.process_document(
                _png_bytes(),
                detected_format=CertificateDocumentFormat.PNG,
                policy=CertificateProcessingPolicy(),
                deadline_monotonic=105.0,
            )
        assert exc_to.value.code == "DOCUMENT_OCR_TIMEOUT"

    # Simulate quarantined output JSON from worker stdout (no /output mount)
    def _fake_popen(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        assert not any("/output" in arg for arg in cmd)
        payload = json.dumps({"status": "quarantined", "code": "ENCRYPTED_PDF"}).encode("utf-8")
        proc = MagicMock()
        proc.stdout.read.side_effect = [payload, b""]
        proc.stderr.read.return_value = b""
        proc.wait.return_value = 0
        return proc

    def _fake_q_run(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        if cmd[1] == "inspect":
            return MagicMock(returncode=1, stdout="", stderr="No such container")
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("careeros.certificates.sandbox.shutil.which", return_value="/usr/bin/docker"),
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=_fake_q_run),
        patch("careeros.certificates.sandbox.subprocess.Popen", side_effect=_fake_popen),
        patch("careeros.certificates.sandbox.time.monotonic", return_value=100.0),
    ):
        with pytest.raises(CertificateQuarantineError) as exc_q:
            worker.process_document(
                _pdf_bytes(),
                detected_format=CertificateDocumentFormat.PDF,
                policy=CertificateProcessingPolicy(),
                deadline_monotonic=120.0,
            )
        assert exc_q.value.code == "ENCRYPTED_PDF"


def test_docker_cleanup_retries_exited_container_and_handles_create_races() -> None:
    from careeros.certificates.sandbox import _cleanup_container

    # 1. Exited-but-not-removed container retries and succeeds once absent
    responses = [
        MagicMock(returncode=0, stdout="", stderr=""),  # rm attempt 1
        MagicMock(returncode=0, stdout="exited|false", stderr=""),  # still exists!
        MagicMock(returncode=0, stdout="", stderr=""),  # rm attempt 2
        MagicMock(returncode=1, stdout="", stderr="Error: No such container"),  # absent!
    ]
    with (
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=responses) as mock_run,
        patch("careeros.certificates.sandbox.time.sleep"),
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-owned01")
    rm_calls = [c.args[0] for c in mock_run.call_args_list if c.args[0][1] == "rm"]
    assert all(cmd == ["/usr/bin/docker", "rm", "-f", "careeros-cert-owned01"] for cmd in rm_calls)
    assert len(rm_calls) == 2

    # 2. Exited container persisting across all attempts fails closed
    always_exited = [
        MagicMock(returncode=0, stdout="", stderr=""),
        MagicMock(returncode=0, stdout="exited|false", stderr=""),
    ] * 3
    with (
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=always_exited),
        patch("careeros.certificates.sandbox.time.sleep"),
        pytest.raises(CertificateProcessingError) as exc_persist,
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-owned02")
    assert exc_persist.value.code == "CONTAINER_CLEANUP_FAILED"

    # 3. Inspect error or rm timeout fails closed
    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=[
                MagicMock(returncode=0, stdout="", stderr=""),
                MagicMock(returncode=1, stdout="", stderr="permission denied"),
            ],
        ),
        pytest.raises(CertificateProcessingError) as exc_insp,
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-owned03")
    assert exc_insp.value.code == "CONTAINER_CLEANUP_FAILED"

    with (
        patch(
            "careeros.certificates.sandbox.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["docker", "rm"], timeout=10.0),
        ),
        pytest.raises(CertificateProcessingError) as exc_rm_to,
    ):
        _cleanup_container("/usr/bin/docker", "careeros-cert-owned04")
    assert exc_rm_to.value.code == "CONTAINER_CLEANUP_FAILED"

    # 4. Ambiguous timeout during `docker create` still runs cleanup
    worker = DockerContainerSandboxWorker()
    seen_cmds: list[list[str]] = []

    def _fake_create_timeout(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        seen_cmds.append(cmd)
        if cmd[1] == "create":
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=1.0)
        if cmd[1] == "inspect":
            return MagicMock(returncode=1, stdout="", stderr="No such container")
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("careeros.certificates.sandbox.shutil.which", return_value="/usr/bin/docker"),
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=_fake_create_timeout),
        patch("careeros.certificates.sandbox.time.monotonic", return_value=100.0),
        pytest.raises(CertificateProcessingError) as exc_create_to,
    ):
        worker.process_document(
            _png_bytes(),
            detected_format=CertificateDocumentFormat.PNG,
            policy=CertificateProcessingPolicy(),
            deadline_monotonic=105.0,
        )
    assert exc_create_to.value.code == "DOCUMENT_OCR_TIMEOUT"
    assert any(c[1] == "rm" for c in seen_cmds)

    # 5. Deadline expired after `create` prevents `start` and still cleans up
    seen_cmds_2: list[list[str]] = []

    def _fake_expired_after_create(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        seen_cmds_2.append(cmd)
        if cmd[1] == "inspect":
            return MagicMock(returncode=1, stdout="", stderr="No such container")
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("careeros.certificates.sandbox.shutil.which", return_value="/usr/bin/docker"),
        patch(
            "careeros.certificates.sandbox.subprocess.run", side_effect=_fake_expired_after_create
        ),
        patch("careeros.certificates.sandbox.subprocess.Popen") as mock_popen,
        patch("careeros.certificates.sandbox.time.monotonic", side_effect=[100.0, 100.5, 110.0]),
        pytest.raises(CertificateProcessingError) as exc_pre_start,
    ):
        worker.process_document(
            _png_bytes(),
            detected_format=CertificateDocumentFormat.PNG,
            policy=CertificateProcessingPolicy(),
            deadline_monotonic=105.0,
        )
    assert exc_pre_start.value.code == "DOCUMENT_OCR_TIMEOUT"
    mock_popen.assert_not_called()
    assert any(c[1] == "rm" for c in seen_cmds_2)

    # 6. `docker create` non-zero return fails with WORKER_FAILED and cleans up
    def _fake_create_fail(cmd: list[str], **kwargs: object) -> MagicMock:
        del kwargs
        if cmd[1] == "create":
            return MagicMock(returncode=1, stdout="", stderr="bad flag")
        if cmd[1] == "inspect":
            return MagicMock(returncode=1, stdout="", stderr="No such container")
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("careeros.certificates.sandbox.shutil.which", return_value="/usr/bin/docker"),
        patch("careeros.certificates.sandbox.subprocess.run", side_effect=_fake_create_fail),
        patch("careeros.certificates.sandbox.time.monotonic", return_value=100.0),
        pytest.raises(CertificateProcessingError) as exc_cfail,
    ):
        worker.process_document(
            _png_bytes(),
            detected_format=CertificateDocumentFormat.PNG,
            policy=CertificateProcessingPolicy(),
            deadline_monotonic=105.0,
        )
    assert exc_cfail.value.code == "WORKER_FAILED"
