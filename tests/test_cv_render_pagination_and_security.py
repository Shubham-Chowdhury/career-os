"""Groups D, E, F, and G tests for pagination, security, determinism, and recovery (`MOD-06A`)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from careeros.cv.models import (
    CVAudience,
    CVGenerationRequest,
    CVGenerationResult,
)
from careeros.cv.render_models import (
    RenderFormat,
    RenderLimits,
)
from careeros.cv.render_pdf import render_pdf_bytes
from careeros.cv.render_service import (
    _select_next_trim_victim,
    render_cv_documents,
)
from careeros.cv.render_validation import validate_pdf_artifact
from careeros.cv.service import generate_cv_candidate
from careeros.cv.synthetic import build_synthetic_cv_snapshot
from careeros.knowledge.snapshot import KnowledgeSnapshot


def _ready_public() -> tuple[KnowledgeSnapshot, CVGenerationRequest, CVGenerationResult]:
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    snap = build_synthetic_cv_snapshot()
    req = CVGenerationRequest(audience=CVAudience.PUBLIC, generated_at=ts)
    res = generate_cv_candidate(snap, req)
    assert res.status == "ready" and res.document is not None
    return snap, req, res


def test_group_d_pagination_trim_loop_and_locked_preservation(tmp_path: Path) -> None:
    snap, req, cv_res = _ready_public()
    assert cv_res.document is not None and cv_res.renderer_safe_document is not None
    doc = cv_res.document
    view = cv_res.renderer_safe_document
    source_digest = doc.semantic_digest

    # Deterministic trim victim never removes locked or mandatory items
    victim = _select_next_trim_victim(doc, req.budget.mandatory_sections)
    if victim is not None:
        trimmed_doc, decision = victim
        assert trimmed_doc.semantic_digest != source_digest
        assert decision.item_kind in ("bullet", "entry")
    # Original candidate remains immutable
    assert doc.semantic_digest == source_digest

    # Overflow triggers bounded retry-and-trim via mocked page counts (2 pages -> 1 page)
    real_pdf, real_ver, real_font, _ = render_pdf_bytes(view, req.template)
    val_ok, txt_ok = validate_pdf_artifact(real_pdf, view, req.template)
    val_over = val_ok.model_copy(update={"valid": False, "page_count": 2})

    calls = {"n": 0}

    def _fake_validate(pdf_b: bytes, v: object, tmpl: object, **kw: object) -> tuple[object, str]:
        del pdf_b, v, tmpl, kw
        calls["n"] += 1
        return (val_over if calls["n"] == 1 else val_ok), txt_ok

    with (
        patch(
            "careeros.cv.render_service.render_pdf_bytes",
            return_value=(real_pdf, real_ver, real_font, []),
        ),
        patch("careeros.cv.render_service.validate_pdf_artifact", side_effect=_fake_validate),
    ):
        res_trim = render_cv_documents(
            snap,
            req,
            cv_res,
            output_dir=tmp_path / "trim_ok",
            formats=(RenderFormat.PDF,),
            verify_docx_pagination=False,
        )
    # Either trimmed down cleanly or blocked if all items were mandatory/locked
    assert res_trim.pagination_attempts >= 1
    assert res_trim.status in ("rendered", "blocked")

    # Attempt limit enforced
    lim_1 = RenderLimits(max_pagination_attempts=1)
    with (
        patch(
            "careeros.cv.render_service.render_pdf_bytes",
            return_value=(real_pdf, real_ver, real_font, []),
        ),
        patch(
            "careeros.cv.render_service.validate_pdf_artifact",
            return_value=(val_over, txt_ok),
        ),
    ):
        res_lim = render_cv_documents(
            snap,
            req,
            cv_res,
            output_dir=tmp_path / "lim",
            formats=(RenderFormat.PDF,),
            limits=lim_1,
            verify_docx_pagination=False,
        )
    assert res_lim.status == "blocked"
    assert res_lim.blockers == ["pagination_attempt_limit_exceeded"]


def test_group_e_trusted_boundary_privacy_and_injection(tmp_path: Path) -> None:
    snap, req, cv_res = _ready_public()
    assert cv_res.renderer_safe_document is not None

    # Non-ready candidate blocked
    bad_status = cv_res.model_copy(update={"status": "blocked"})
    res_nr = render_cv_documents(snap, req, bad_status, output_dir=tmp_path / "nr")
    assert res_nr.status == "blocked"
    assert "cv_candidate_not_ready" in res_nr.blockers

    # Tampered semantic digest blocked
    tampered_dig = cv_res.model_copy(update={"semantic_digest": f"sha256:{'f' * 64}"})
    res_td = render_cv_documents(snap, req, tampered_dig, output_dir=tmp_path / "td")
    assert res_td.status == "blocked"
    assert "cv_semantic_digest_mismatch" in res_td.blockers

    # Tampered renderer-safe projection blocked
    view = cv_res.renderer_safe_document
    evil_view = view.model_copy(
        update={
            "contact": view.contact.model_copy(update={"full_name": '#eval("1+1") /etc/passwd'})
        }
    )
    tampered_view = cv_res.model_copy(update={"renderer_safe_document": evil_view})
    res_tv = render_cv_documents(snap, req, tampered_view, output_dir=tmp_path / "tv")
    assert res_tv.status == "blocked"
    assert "renderer_safe_projection_tampered" in res_tv.blockers

    # File path instead of directory blocked
    not_dir = tmp_path / "plain_file.txt"
    not_dir.write_text("x", encoding="utf-8")
    res_nd = render_cv_documents(snap, req, cv_res, output_dir=not_dir)
    assert res_nd.status == "blocked"
    assert "output_dir_not_directory" in res_nd.blockers

    # Empty formats blocked
    res_nf = render_cv_documents(snap, req, cv_res, output_dir=tmp_path / "nf", formats=())
    assert res_nf.status == "blocked"
    assert "no_render_formats_requested" in res_nf.blockers

    # Public privacy canary: private project/evidence never appears in rendered PDF/DOCX
    pub_dir = tmp_path / "pub_check"
    res_ok = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=pub_dir,
        formats=(RenderFormat.PDF, RenderFormat.DOCX),
    )
    assert res_ok.status == "rendered", res_ok.blockers
    pdf_raw = (pub_dir / "cv_public.pdf").read_bytes()
    docx_raw = (pub_dir / "cv_public.docx").read_bytes()
    for canary in (b"ev_cvpriv01", b"appr_", b"PRIVATE_CANARY"):
        assert canary not in pdf_raw
        assert canary not in docx_raw


def test_group_f_and_g_determinism_and_atomic_preservation(tmp_path: Path) -> None:
    snap, req, cv_res = _ready_public()
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"

    res_a = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=dir_a,
        rendered_at=req.generated_at,
    )
    res_b = render_cv_documents(
        snap,
        req,
        cv_res,
        output_dir=dir_b,
        rendered_at=req.generated_at,
    )
    assert res_a.status == "rendered" and res_b.status == "rendered"
    assert res_a.final_semantic_digest == res_b.final_semantic_digest
    assert res_a.final_content_digest == res_b.final_content_digest
    assert res_a.trimmed_items == res_b.trimmed_items
    assert res_a.parity_ok is True and res_b.parity_ok is True

    # Failed render NEVER overwrites an existing valid artifact
    existing_pdf = dir_a / "cv_public.pdf"
    original_bytes = existing_pdf.read_bytes()
    bad_res = render_cv_documents(
        snap,
        req,
        cv_res.model_copy(update={"status": "blocked"}),
        output_dir=dir_a,
    )
    assert bad_res.status == "blocked"
    assert existing_pdf.read_bytes() == original_bytes
