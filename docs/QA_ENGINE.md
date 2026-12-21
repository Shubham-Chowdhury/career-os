# Core Quality Assurance Engine (`docs/QA_ENGINE.md`)

**Module:** `MOD-07` (`src/careeros/qa/`)
**Task:** `T-701 Part 1` (Core privacy, grounding, artifact, and portfolio QA)
**Status:** `HARDENING IN PROGRESS — AWAITING HOSTED CLOUD VERIFICATION` (CI #72; `FIX-001`–`FIX-007` applied; `QA-F02`/`F04`–`F08`/`F10` OPEN)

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

## 5. Security Findings Status (`Prompt 014-A2`)

- **`QA-F01` (Missing required CV artifacts):** `CORRECTED — AWAITING HOSTED CLOUD VERIFICATION` (strict intent-specific schema/gate enforcement; `PORTFOLIO_ONLY` rejects `cv_template`/`expected_template_resource_digest`; `CV_RELEASE` rejects handoff/template conflicts).
- **`QA-F03` (DOCX page-count provenance):** `CORRECTED — AWAITING HOSTED CLOUD VERIFICATION` (mandatory declared PDF/DOCX page counts; LibreOffice short-circuited on any digest, size, structural, table, or recheck failure).
- **`QA-F09` (Renderer-safe projection binding):** `CORRECTED — AWAITING HOSTED CLOUD VERIFICATION` (mandatory `final_semantic_digest`/`final_content_digest`/`final_projection_digest`; exact token-boundary ordered equivalence including single-token non-URL segments).
- **Remaining OPEN Release-Blocking Findings:** `QA-F02`, `QA-F04`, `QA-F05`, `QA-F06`, `QA-F07`, `QA-F08`, `QA-F10`.
