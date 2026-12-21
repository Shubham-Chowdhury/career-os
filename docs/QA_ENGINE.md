# Core Quality Assurance Engine (`docs/QA_ENGINE.md`)

**Module:** `MOD-07` (`src/careeros/qa/`)
**Task:** `T-701 Part 1` (Core QA) & `T-701 Part 2` (Hosted Playwright Browser QA)
**Status:** `T-701 Part 1` `HOSTED CI #82 VERIFIED (SYNTHETIC)` (`df94382`: `387 passed`, `95.50%` aggregate); `T-701 Part 2` `IMPLEMENTED — AWAITING HOSTED PACKAGE-LOCK BOOTSTRAP & CHROMIUM CI`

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
| `browser.py` | `T-701 Part 2`: viewport/a11y/link contracts, URL/origin/SSRF policy, digest verification, loopback fixture server |
| `synthetic.py` | Zero-network synthetic demo (`careeros qa demo`) with redacted canary negative probe |

---

## 3. Core QA Passed vs. Release Ready

- **Required Core Gates (7):** `qa_schema_integrity`, `qa_privacy_secret_scan`, `qa_claim_evidence_grounding`, `qa_final_cv_integrity`, `qa_artifact_byte_integrity`, `qa_portfolio_authorization`, `qa_inventory_completeness`.
- **Required Browser Gates (3, `Prompt 014-B`):** `qa_playwright_visual`, `qa_playwright_a11y`, `qa_playwright_links`.
- `core_qa_passed=True` (`QAStatus.CORE_PASSED`) means all 7 core gates passed on the bound digests.
- `release_ready` is **always `False`** until hosted Playwright browser QA runs cleanly with a committed `browser_qa/package-lock.json` and live `T-702` trust roots are wired.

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
- **Implemented (`Prompt 014-A2d1`, `CI #81` verified at `bd56809`):** Mandatory `authoritative_storage: VaultStorage` for release intents (candidate `summary` excluded), unconditional `require_freshness_policy=is_release_intent`, mandatory `expected_candidate_id` + `receipt.candidate_id` + explicit `TrustedExecutionReceipt` revalidation, `TrustedPortfolioContext` (separating managed-file byte digest from canonical content digest) + `ChangePlan.current_digest`/`merged_digest` checks.
- **Remaining:** Live cryptographic receipt issuer and production `VaultStorage`/`Portfolio-v2` wiring remain pending `T-702`.

---

## 6. `QA-F02` Optional-Field Grounding Audit (`HOSTED CI #82 VERIFIED (SYNTHETIC)` at `df94382`)

| Model | Field | Public Output | Status (`Prompt 014-A2e`) | Enforced Check |
| :--- | :--- | :--- | :--- | :--- |
| `CVEntry` | `subtitle` (`PROJECTS`/`SKILLS`) | CV PDF/DOCX | Implemented | Reject if not `None` (`cv_entry_unexpected_field`) |
| `CVEntry` | `date_range` (`PROJECTS`/`SKILLS`) | CV PDF/DOCX | Implemented | Reject if not `None` (`cv_entry_unexpected_field`) |
| `CVEntry` | `extra_urls` (non-`PROJECTS`) | CV PDF/DOCX | Implemented | Reject if non-empty (`cv_entry_unexpected_field`) |
| `CVEntry` | `status_badge` | CV PDF/DOCX | Implemented | Require `None` outside certs; bind certs to `assess_certificate_lifecycle()` |
| `PortfolioProject` | `image_ref`, `public_evidence_refs`, `category` | Portfolio JSON | Implemented | Allowlisted assets, eligible `PUBLIC_APPROVED` evidence, allowed categories |
| `PortfolioCertification` | `status`, `category`, `display_order` | Portfolio JSON | Implemented | Bind `status` to lifecycle, `category == "Certification"` (`display_order` presentation) |
| `PortfolioSkill` | `proficiency_label`, `project_ids` | Portfolio JSON | Implemented | Reject unsupported proficiency; bind `project_ids` to approved linked projects |
| `PortfolioAchievement` | `issuer_or_context`, `summary` | Portfolio JSON | Implemented | Match `AchievementRecord.issuer`/`description` when populated |
| `PortfolioContent` | `custom_sections` | Portfolio JSON | Implemented | Fail closed without matching `authorized_custom_sections` entry |

---

## 7. Hosted Playwright Browser QA (`T-701 Part 2` — `Prompt 014-B`)

- **Harness:** `browser_qa/run_playwright_qa.mjs` runs headless Chromium across `desktop` (`1440x900`), `tablet` (`768x1024`), and `mobile` (`375x812`) with `reducedMotion: "reduce"`, `animations: "disabled"`, `axe-core` automated accessibility checks (`manual_review_required: true`), controlled `page.route` origin interception, `/cv/resume.pdf` byte/MIME/SHA-256 verification, and negative controls (`/negative/{overflow,broken-link,missing-image,a11y,unsafe-link,bad-cv}`).
- **Workflow:** `.github/workflows/browser-qa.yml` (`workflow_dispatch`, `permissions: contents: read`, hash-verified Python lock install, Node 22, `retention-days: 7`). Fails cleanly until `browser_qa/package-lock.json` is generated and committed on hosted CI.
- **Contracts:** `src/careeros/qa/browser.py` enforces strict `BrowserGateEvidence` digest/binding/freshness/classification checks (`synthetic` rejected for production) and exact-origin `validate_browser_url_policy()`.
- **Remaining Limitations:** Numeric `proficiency` (1..5) to `proficiency_label` mapping, unverified portfolio `display_order` policy, lifecycle validation without authoritative `evaluation_date` on direct `run_claim_grounding_gate()` calls, live owner-approved assets & `custom_sections` authorization, live cryptographic `ReceiptVerifierProtocol` issuer, `VaultStorage` (`career-vault`) wiring, `Portfolio-v2` adapter integration, and `T-702`.
