# Core Quality Assurance Engine (`docs/QA_ENGINE.md`)

**Module:** `MOD-07` (`src/careeros/qa/`)
**Task:** `T-701 Part 1` (Core privacy, grounding, artifact, and portfolio QA)
**Status:** `HARDENING IN PROGRESS — AWAITING HOSTED CLOUD VERIFICATION` (`CI #79` PASSED at `e4ae754`: `385 passed`, `95.49%` aggregate; `Prompt 014-A2d` awaiting `CI #80`)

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

- **`QA-F01` (Missing required CV artifacts):** `CLOUD-VERIFIED` (`CI #72`, `4f0c8d0`).
- **`QA-F03` (DOCX page-count provenance):** `CLOUD-VERIFIED` (`CI #72`, `4f0c8d0`).
- **`QA-F09` (Renderer-safe projection binding):** `CLOUD-VERIFIED` (`CI #72`, `4f0c8d0`).
- **`QA-F02` (Authoritative CV/portfolio factual grounding):** `PARTIALLY CORRECTED` (`CI #76`: `grounding.py` `97.73%`; unused optional fields and full semantic normalization remain tracked).
- **`QA-F06` (Trusted contact disclosure boundary):** `CI #76 VERIFIED` (`privacy.py` `97.83%`, `service.py` `98.84%`, all privacy/contact tests passed).
- **`QA-F07` (Privacy scan-surface collision & bounds):** `CI #76 VERIFIED` (all collision/bound tests passed).
- **`QA-F04` (Public CV download provenance):** `IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION` (`CI #77` verified core provenance; `Prompt 014-A2c2` adds separate `public_cv_*` bindings on `QAReportBindings`).
- **`QA-F08` (Mandatory portfolio release context):** `IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION` (`CI #77` verified mandatory context; `Prompt 014-A2c2` adds `ChangePlan` digest/status/candidate ID, duplicate-op, `no_op` equality, and content-byte-length verification).
- **`QA-F05` (Authentic inventory completeness):** `IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION` (`Prompt 014-A2c2`: `AuthoritativeInventoryEvidence` over persisted `VaultStateBundle`/`VaultRevisionHandle`/`CollectionCycleSummary`; rejects uninitialized, manual preview, partial, pending continuation, inaccessible repos, stale evidence, and tampered manifests).
- **`QA-F10` (Trusted QA execution boundary):** `IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION` (`Prompt 014-A2c2`: `TrustedExecutionReceipt` & `verify_trusted_qa_report()` separating digest integrity from execution authenticity; production cryptographic signing remains pending `T-702`).
- **Implemented (`Prompt 014-A2d`, awaiting `CI #80`):** Mandatory `require_authoritative_evidence=True` for release intents in `run_core_qa()`, trusted `authoritative_storage: VaultStorage`, trusted `InventoryFreshnessPolicy` (overrides candidate time/age, rejects future checkpoints), `ReceiptVerifierProtocol` + `candidate_id` replay protection in `verify_trusted_qa_report()`, mandatory `change_plan`/`current_portfolio_content` when `require_release_context=True`, and `public_cv_provenance_verified` on `QAReportBindings`.
- **Remaining:** `QA-F02` partially corrected (optional-field/semantic normalization audit pending); live cryptographic receipt issuer and production `VaultStorage` wiring remain pending `T-702`.
