# CV Engine — CareerOS (`docs/CV_ENGINE.md`)

**Authoritative For:** `MOD-06A` CV content generation (`T-601` Part 1), privacy boundaries, role tailoring, locked content, content budgeting, semantic comparison, and future PDF/DOCX rendering (`T-601` Part 2).
**Related:** [docs/DATA_MODEL.md](DATA_MODEL.md) | [docs/AI_ML_STRATEGY.md](AI_ML_STRATEGY.md) | [docs/SECURITY.md](SECURITY.md) | [docs/TESTING.md](TESTING.md)

---

## 1. Dual-Variant Output Strategy (`src/careeros/cv/`)

CareerOS generates two synchronised, evidence-grounded variants without publishing automatically:
1. **Public CV (`CVAudience.PUBLIC` -> `PublicationDestination.PUBLIC_CV`):** Constructed strictly from `PUBLIC_APPROVED` records with valid destination-specific `PUBLIC_CV` `ApprovalRecord`s (`PUBLIC_PORTFOLIO` approvals are never substituted). Sensitive contact fields (emails, phone, links) require explicit `ContactDisclosurePolicy` authorization.
2. **Private / Tailored CVs (`CVAudience.PRIVATE`, `CVAudience.TAILORED_PRIVATE` -> `PublicationDestination.PRIVATE_CV`):** May include `PRIVATE`-tier records authorized for `PRIVATE_CV` (`CONFIDENTIAL`, `RESTRICTED`, and `UNKNOWN` remain excluded). Never enters the public export path.

### Package Architecture
- `models.py`: Versioned contracts (`CV_SCHEMA_VERSION="1.0.0"`), `CVTemplateConfig`, `ContactDisclosurePolicy`, `TargetRoleProfile`, `ContentBudgetPolicy`, `CVContentDocument` (timestamp-free `semantic_digest`), `RendererSafeCVDocument`, `CVComparisonReport`.
- `eligibility.py`: Destination approval verification for projects, claims, features, evidence, and profiles (`is_evidence_eligible_for_audience()`, `evaluate_claim_eligibility()`, explicit `PRIVATE_CV` denial blocking `PUBLIC_CV` fallback), repository availability/visibility recheck, canonical certificate lifecycle (`CertificateProcessingPolicy` `0.85` confidence / `30`-day window + `assess_certificate_lifecycle()`), hardened `is_safe_https_url()` (rejecting credentials, private/local hosts, encoded control chars), and trusted `owner_contact_policy` `ContactHeader` disclosure (request flags only narrow scope).
- `composition.py`: Evidence-backed section composition, omitting empty sections, rejecting ungrounded/unauthorized claims, features, and skills, validating `GroundedInferenceResult` against `build_authoritative_fact_registry()` from the current snapshot (`subject_id == target_project_id`, project-owned evidence, exact controlled rendering, `ContributionScope`, `ai_disclosure_allowed` for `GEMINI_FREE`), detecting hidden mandatory/locked section conflicts, and verifying `locked_bullet_digests`.
- `tailoring.py` & `budget.py`: Deterministic role-keyword reordering (`required * 3 + preferred * 1`) with effective priority reassignment so `apply_content_budget()` preserves role-relevant projects, never removes the last entry of a mandatory section, and blocks if mandatory/locked content overflows.
- `validation.py`: Schema, digest, stale-ranking, URL, expected-lock presence + `locked=True` + digest verification (independent of `bul.locked`), budget, and all-visible-field secret/path validation + `strip_to_renderer_safe()`.
- `service.py` & `synthetic.py`: `generate_cv_candidate()`, `generate_dual_cv_candidates()`, and `careeros cv demo`.

---

## 2. Rendering Stack & Limitations (`T-601` Part 2 / `OQ-05`)

- **PDF / DOCX Rendering (`T-601` Part 2, `IMPLEMENTED — DEPENDENCIES LOCKED — AWAITING HOSTED CLOUD VERIFICATION`):**
  - `templates/default_ats_v1.typ`: Static, data-only Typst `0.14.2` ATS-friendly template (A4 / US Letter, single-column, configurable margin/font/size/spacing/heading style/bullet marker), packaged as a wheel resource via `importlib.resources`.
  - `render_models.py`: Versioned contracts (`CV_RENDER_SCHEMA_VERSION="1.0.0"`), `RenderLimits`, `RenderArtifactReport`, `CVRenderTrimDecision`, `CVDocumentValidationResult`, and `CVRenderResult`.
  - `render_pdf.py`: Compiles PDFs via pinned Typst `v0.14.2` (asset `327933401`, size `15877252` bytes, SHA-256 `a6044cbad2a954deb921167e257e120ac0a16b20339ec01121194ff9d394996d`, replacing `v0.13.1` whose upstream release lacked an official digest in CI #55), passing structured JSON only (`shell=False`, isolated temp dir, bounded size/timeout, approved offline fonts with explicit fallback warnings).
  - `render_docx.py`: Builds editable DOCX files via `python-docx>=1.2.0,<2.0` with validated HTTPS OOXML hyperlinks, explicit Title/Heading styles, clean metadata, and optional LibreOffice headless PDF page-count verification (reported `unverified` if unavailable).
  - `render_validation.py`: Independently reopens PDF (`pypdf`) and DOCX (bounded ZIP/XML + `python-docx`) checking page limits, paper size, forbidden tokens/macros/external relationships, secret/internal-ID leaks, and NFC cross-format parity.
  - `render_service.py`: Re-verifies authorization from source snapshot & request before rendering (never trusts `status="ready"` alone), executes bounded render-and-trim pagination without removing locked/mandatory items, and writes artifacts atomically (`os.replace`) only after all validations pass.
- **Owner Template (`OQ-05`):** Provisional ATS-oriented defaults (`1` page target, `2` pages max, `A4`, single-column) apply until the owner supplies their preferred CV template.
- **Verification Status:** `T-601 Part 1` is **`CLOUD VERIFIED`** (`CI #54`, `d9a4ba1`). `CI #57` (`runs/50668684132`, `0d6289e`) passed real Typst PDF & `python-docx` DOCX rendering, LibreOffice, Ruff lint/format, strict mypy, CLI smoke, and `94.38%` aggregate protected coverage (`render_models.py` `100.00%`, `render_pdf.py` `96.00%`), failing only 1 global `Path` mock test and 3 module coverage gates (`render_docx.py` `84.35%`, `render_service.py` `84.41%`, `render_validation.py` `83.28%`). `Prompt 012-D` resolves the mock, hardens early resource-limit rejection in `render_validation.py`, and adds targeted coverage tests; **`T-601 Part 2`** is **`AWAITING FINAL CLOUD VERIFICATION`** (CI #58).
