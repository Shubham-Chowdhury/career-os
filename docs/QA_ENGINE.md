# Core Quality Assurance Engine (`docs/QA_ENGINE.md`)

**Module:** `MOD-07` (`src/careeros/qa/`)
**Task:** `T-701 Part 1` (Core privacy, grounding, artifact, and portfolio QA)
**Status:** `CORRECTED — AWAITING HOSTED CLOUD VERIFICATION AND MANDATORY SECURITY HARDENING` (CI #68; `Prompt 014-A2` `PENDING`)

---

## 1. Responsibilities & Boundaries

The Core QA Engine independently validates CareerOS-generated CV and portfolio release candidates **before** any future publication (`T-702`). It is a pure, zero-network, read-only verification service with no LLM calls, no credential requirements, and no side effects.

It **must not**:
- Deploy content or write to external repositories.
- Mutate `career-vault` state.
- Generate owner approvals or auto-repair failed content.
- Execute untrusted collected repository code.
- Mark a candidate `release_ready=True` while mandatory browser QA gates (`Prompt 014-B`) remain `NOT_RUN`.

---

## 2. Package Structure

| Module | Gate / Purpose |
| :--- | :--- |
| `models.py` | Strict versioned contracts (`QAFinding`, `QAGateResult`, `QAReportBindings`, `QAReport`, `verify_report_binding`) |
| `privacy.py` | `QA-001`: bounded secret, canary, local-path, internal-ID, and unapproved-contact leakage scanner |
| `grounding.py` | `QA-002` / `QA-003`: independent claim/evidence grounding and final post-trimming CV validation |
| `artifacts.py` | `QA-004`: actual PDF/DOCX byte integrity, SHA-256 verification, page-count verification, and parity |
| `portfolio.py` | `QA-005`–`QA-007`: retained portfolio authorization, presentation/patch scope, and inventory completeness |
| `service.py` | Fail-closed orchestration (`run_core_qa`) catching gate exceptions into sanitized `FAIL` outcomes |
| `synthetic.py` | Zero-network synthetic demo (`careeros qa demo`) with redacted canary negative probe |

---

## 3. Core QA Passed vs. Release Ready

- **Required Core Gates (7):** `qa_schema_integrity`, `qa_privacy_secret_scan`, `qa_claim_evidence_grounding`, `qa_final_cv_integrity`, `qa_artifact_byte_integrity`, `qa_portfolio_authorization`, `qa_inventory_completeness`.
- **Required Browser Gates (3, pending `Prompt 014-B`):** `qa_playwright_visual`, `qa_playwright_a11y`, `qa_playwright_links`.
- `core_qa_passed=True` (`QAStatus.CORE_PASSED`) means all 7 core gates passed on the bound digests.
- `release_ready` is **always `False`** in `T-701 Part 1` because the 3 mandatory browser gates are `QAGateStatus.NOT_RUN`.

---

## 4. Known Limitations & Future Integration

- Synthetic fixtures verify logic and hosted toolchains (Typst/LibreOffice), not live production data (`TEST-032`).
- Hosted Playwright visual, mobile, accessibility, and link verification (`TEST-015`/`TEST-016`/`TEST-017`) belong to `T-701 Part 2` (`Prompt 014-B`).
- Release signing, real approval enforcement, atomic deployment, and rollback belong to `T-702`.

---

## 5. Open Release-Blocking Security Findings (`Prompt 014-A2` — `PENDING`)

- **`QA-F01` (Missing required CV artifacts):** `run_artifact_integrity_gate()` passes when `pdf_bytes`, `docx_bytes`, and `render_result` are all `None` and lacks candidate-intent requirements distinguishing omitted mandatory artifacts.
- **`QA-F02` (Incomplete textual grounding):** `run_claim_grounding_gate()` validates CV claim IDs/evidence and portfolio highlights, but needs full authoritative matching of `bul.text` and portfolio summaries/factual fields.
- **`QA-F03` (DOCX page-count provenance):** `artifacts.py` trusts `page_count_verified`/`page_count_method` from `RenderArtifactReport` rather than independent physical pagination proof.
- **`QA-F04` (Public CV provenance):** `run_portfolio_qa_gate()` checks `public_cv_pdf_bytes` against `PortfolioPublicCV.sha256` without binding to a freshly validated public CV document and render result.
- **`QA-F05` (Inventory proof authenticity):** `InventoryCompletenessProof` validates shape and digest presence without binding to real collector/vault completion evidence.
- **`QA-F06` (Caller-controlled contact disclosure):** `allowed_public_emails`/`allowed_public_phones` are accepted from `QACandidateInput` without independent destination-specific approval derivation.
- **`QA-F07` (Scan-surface overwrite):** `surfaces.update(extra_public_surfaces)` in `run_core_qa()` can overwrite extracted artifact surfaces on duplicate keys.
- **`QA-F08` (Optional presentation context):** `run_portfolio_qa_gate()` skips presentation/baseline checks when `manifest` or `baseline` is omitted.
- **`QA-F09` (Renderer-safe projection binding):** Supplied `cv_view` is not compared to an independently reconstructed `strip_to_renderer_safe()` projection of the verified final semantic document.
- **`QA-F10` (Report trust boundary):** `verify_report_binding()` checks canonical digest/binding consistency, not trusted execution provenance; a digest alone does not prove gates actually ran.
