# Testing & Acceptance Strategy — CareerOS (`docs/TESTING.md`)

**Authoritative For:** Traceable test requirements (`TEST-*`), scheduling edge tests, and evidence classification (`MOD-07`).  
**Related:** [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md) | [COST_CONTROL.md](COST_CONTROL.md) | [RECOVERY.md](RECOVERY.md)

---

## 1. Evidence Classification Rule (`REQ-TST-001`)

> **Mandatory Rule:** No synthetic test may ever be presented as proof of successful real-world integration.

| Evidence Type | Meaning | Allowed Scope |
| :--- | :--- | :--- |
| `SYNTHETIC` | Deterministic fixtures, mocked APIs, synthetic PDFs/JSON | Unit, contract, property-based, security, failure simulations |
| `HOSTED_CI` | Real toolchains running in GitHub Actions `ubuntu-latest` (Typst, Tesseract, Playwright) | Rendering, OCR, visual/a11y/mobile E2E, CI workflow checks |
| `PRODUCTION_AUTH` | Live authorised owner repos, `career-vault`, and live portfolio URL | Phase 8 qualification & post-deploy `VERIFYING` gates |

---

## 2. Traceable Test Suite (`TEST-001` – `TEST-032`)

| Test ID | Category | Scope & Assertion | Evidence Type | Linked Req |
| :--- | :--- | :--- | :--- | :--- |
| `TEST-001` | Static / Unit | `ruff` lint + `mypy` strict type check | `HOSTED_CI` | `REQ-CON-001` |
| `TEST-002` | Property-Based | `hypothesis` scoring weights always sum to `100%`, 5-pp threshold invariants | `SYNTHETIC` | `REQ-DEC-001` |
| `TEST-003` | Unit | Ranking tie-breakers, diversity cap, duplicate suppression, tutorial/fork cap | `SYNTHETIC` | `REQ-DEC-001` |
| `TEST-004` | Contract | JSON Schema Draft 2020-12 validation for all 21 `career-vault` entities | `SYNTHETIC` | `REQ-DAT-001` |
| `TEST-005` | Integration | Ephemeral SQLite load, FTS query, and clean teardown | `HOSTED_CI` | `REQ-DAT-001` |
| `TEST-006` | Security | Secret-scanner catches synthetic tokens/keys in candidate diffs | `SYNTHETIC` | `REQ-NFR-002` |
| `TEST-007` | Privacy | `AISanitiser` rejects `PRIVATE`/`CONFIDENTIAL`/`RESTRICTED`/`UNKNOWN` fields; allowlist builds from `{}` | `SYNTHETIC` | `REQ-SEC-001` |
| `TEST-008` | Privacy | Zero `PRIVATE` fields in public CV PDF or portfolio JSON output | `SYNTHETIC` | `REQ-CON-009` |
| `TEST-009` | AI Evaluation | `Unsupported claim rate == 0` (`evidence_id` grounding check), deterministic fallback parity | `SYNTHETIC` | `REQ-CON-008` |
| `TEST-010` | Prompt Injection | Malicious README/OCR instructions ignored and stripped before `AISanitiser` | `SYNTHETIC` | `REQ-SEC-002` |
| `TEST-011` | Doc Extraction | Tesseract OCR + `pypdf` field extraction, confidence `<0.85` $\rightarrow$ `needs_review`, corrupt PDF quarantine | `HOSTED_CI` | `REQ-CON-001` |
| `TEST-012` | CV Rendering | Typst PDF compile, `pypdf` text extraction, page-budget auto-trim | `HOSTED_CI` | `REQ-CON-001` |
| `TEST-013` | DOCX Package | `python-docx` XML integrity, heading styles, clickable hyperlink verification | `HOSTED_CI` | `REQ-CON-001` |
| `TEST-014` | Portfolio Conflict | 3-way merge (`A`, `B`, `C`) across all 13 conflict/deletion/move/redesign scenarios | `SYNTHETIC` | `REQ-CON-006` |
| `TEST-015` | Portfolio Visual | Playwright screenshot/layout integrity + diff-scope check (zero CSS/component edits) | `HOSTED_CI` | `REQ-CON-006` |
| `TEST-016` | Accessibility | Playwright axe/WCAG contrast, headings, landmarks, keyboard nav on built site | `HOSTED_CI` | `REQ-CON-001` |
| `TEST-017` | Mobile Layout | Playwright mobile viewport (`375x812`) overflow & tap-target checks | `HOSTED_CI` | `REQ-CON-001` |
| `TEST-018` | Failure Sim | Gemini `429`/outage/malformed JSON triggers `DeterministicProvider` cleanly | `SYNTHETIC` | `REQ-CON-008` |
| `TEST-019` | Cost Guard | Token/request cap enforced; workflow duration & artifact size within budget | `SYNTHETIC` | `REQ-CON-002` |
| `TEST-020` | Migration | `v1` $\rightarrow$ `v2` schema migration + pre-migration Git rollback verification | `SYNTHETIC` | `REQ-CON-010` |
| `TEST-021` | Deployment & Rollback | `DRAFT` $\rightarrow$ `PUBLISHED` $\rightarrow$ `ROLLING_BACK` $\rightarrow$ `RESTORED` state transitions + stale-approval `SUPERSEDED` | `SYNTHETIC` | `REQ-CON-010` |

---

## 3. Mandatory Scheduling & Edge-Case Tests (`TEST-022` – `TEST-032`)

| Test ID | Scenario | Expected Behaviour | Evidence Type | Linked Req |
| :--- | :--- | :--- | :--- | :--- |
| `TEST-022` | `239 hours and 59 minutes` elapsed | `Job 1` exits `0` (no-op); `last_successful_full_reconciliation` unchanged | `SYNTHETIC` | `REQ-CON-007` |
| `TEST-023` | `Exactly 240 hours` elapsed | `Job 1` triggers full reconciliation | `SYNTHETIC` | `REQ-CON-007` |
| `TEST-024` | `Delayed execution` (e.g., 265h elapsed) | Catch-up reconciliation executes; updates timestamp to current completion | `SYNTHETIC` | `REQ-CON-007` |
| `TEST-025` | `Month boundaries` (Jan 28 $\rightarrow$ Feb 7, 30/31-day months) | UTC timedelta `>= 240h` triggers accurately without calendar-day drift | `SYNTHETIC` | `REQ-CON-007` |
| `TEST-026` | `Leap-year boundaries` (Feb 24, 2028 $\rightarrow$ Mar 5, 2028) | Exact 240h UTC delta respected across Feb 29 | `SYNTHETIC` | `REQ-CON-007` |
| `TEST-027` | `Future timestamps` (clock skew / corrupt state) | Clamp/reject negative $\Delta t$; log `RECOVERY_REQUIRED` or alert without crash | `SYNTHETIC` | `REQ-NFR-001` |
| `TEST-028` | `Simultaneous manual & automatic execution` | GitHub Actions `concurrency` serialises runs; second run sees updated state | `HOSTED_CI` | `REQ-NFR-001` |
| `TEST-029` | `No meaningful changes` | `MOD-02` skips AI & rendering; updates `last_successful_full_reconciliation` only | `SYNTHETIC` | `REQ-NFR-003` |
| `TEST-030` | `First-ever execution` (`last_successful == null`) | Treated as due immediately; full baseline created | `SYNTHETIC` | `REQ-CON-007` |
| `TEST-031` | `Interrupted execution` (crash mid-run) | `last_attempted` set, `last_successful` unchanged; next check retries cleanly | `SYNTHETIC` | `REQ-NFR-001` |
| `TEST-032` | `Repeated identical execution` + **End-to-End Prod Qualification** | Idempotent no-op on identical inputs (`SYNTHETIC`); full live `preview` $\rightarrow$ `publish` $\rightarrow$ `rollback` on authorised repos (`PRODUCTION_AUTH`) | `SYNTHETIC` / `PRODUCTION_AUTH` | `REQ-CON-001`, `REQ-CON-010` |

---

## 4. Hosted Coverage & `CP-3` Verification Baseline

- **CI #20 (`7628a105ff599aef6cf76f16b0bd8f4f76d0200b`):** `133 passed, 1 warning in 1.37s`, `92%` overall combined coverage (`change_detection.py` `100%`, `knowledge/storage.py` `99%`, `collectors/models.py` `92%`, `collectors/github.py` `88%`, `collectors/transport.py` `86%`).
- **`Prompt 005-D` Coverage Enforcement:** `.github/workflows/ci.yml` runs `pytest -v --cov=careeros --cov-branch --cov-report=term-missing` followed by `python -m coverage report --include="src/careeros/collectors/*,src/careeros/change_detection.py,src/careeros/knowledge/*" --precision=2 --fail-under=90` (awaiting hosted CI verification).

- **CI #22 (`7fadca2fc7d8ce35b1fe8db5165399c531d43cc8`):** `140 passed in 1.59s` (`0` failed, `0` skipped, `0` warnings), `94%` overall, `93.93%` scoped `MOD-01`–`MOD-03` coverage (`CP-3` **VERIFIED**).
- **`Prompt 006` Integration Suite (Awaiting Hosted CI):** Added deterministic tests in `tests/test_vault_storage_and_github.py` and `tests/test_vault_orchestrator_and_sqlite.py` covering initial state, digest/schema validation, `GitHubVaultStorage` atomic commits & `422` conflicts, interrupted continuation across destroyed collector instances, checkpoint invariants, and `EphemeralSQLiteIndex` (`MOD-01`–`MOD-03` + `src/careeros/vault/*` `--fail-under=90`).
- **`Prompt 006-A` (`F-021`–`F-027`, Awaiting Hosted CI):** Fixed `CI #23` failures (`64ab53d`), added `materialize_collection_into_knowledge()`, `VaultUninitializedError`, `GitHubVaultStorage.initialize_empty_vault()`, `allow_retries=False` on `POST`/`PATCH`, and verified-evidence SQLite query filtering (`>= 90%` per-module target on `src/careeros/vault/*`).
- **`Prompt 006-B` (`F-028`–`F-034`, Awaiting Hosted CI):** Fixed `CI #24` (`abb6819`) Ruff/SQLite failures, added durable evidence fields with secret redaction, `internal` visibility, empty-repo lifecycle, historical evidence invalidation, `availability_status` separation from `privacy_tier`, and expanded `vault/*` branch tests.
- **`Prompt 006-C` (`FIX-001`–`FIX-008`, Awaiting Hosted CI):** Fixed `CI #25` (`f500c77`) Ruff formatting, `run_v001` ID, `FIRST_EXECUTION` / `MANUAL_PREVIEW` / pending-240h scheduling tests, `proj_telemetry` / `proj_internal_grades` IDs, authoritative `blocked_node_ids` availability, `source_commit_sha`/`source_file_digest`, and legacy `1.0.0` compatibility.
- **`Prompt 006-D` (`FIX-001`–`FIX-003` & Coverage Closure, Awaiting Hosted CI):** Recorded `CI #26` (`c99ddcd`: `154 passed, 1 failed`, Ruff/mypy/smoke passed, `93%` overall), fixed `proj_r001`/`appr_r001`, switched legacy bundle test to Option B digest-integrity rejection, and added `github_store.py`/`materializer.py` branch tests.
- **`Prompt 006-E` (`FIX-001`–`FIX-003`, Awaiting Hosted CI):** Recorded `CI #27` (`53f5942`: `156 passed, 1 failed`, `94%` overall, `github_store.py` `98%`, `materializer.py` `92%`, `store.py` `90%`), added entry validation boundary in `materialize_collection_into_knowledge()`, replaced `model_construct` with `model_copy`, and added `store.py` edge-case tests.
- **`CI #28` (`2b1022e4ea2b3452571b4e6f84dacc06ba618361`, FAILED solely on 1 `F401`):** `158 passed in 1.57s` (`0` failed, `0` skipped), `94.56%` scoped coverage (`95%` overall), every substantive scoped module `> 90.00%` (`github_store.py` `97.86%`, `materializer.py` `92.53%`, `models.py` `93.10%`, `orchestrator.py` `90.62%`, `sqlite_index.py` `91.43%`, `store.py` `99.47%`), Mypy strict passed (`44` files), Ruff format passed. `Prompt 006-F` removes the unused `KnowledgeSnapshot` import; final closure awaits `CI #29`.
- **Phase 4 (`CP-4`) & `CI #34` (`cc02411494c9dcdfc72abe35c338b1fde36ba422`, PASSED):** `212 passed in 18.72s`, all `8` real Docker certificate tests passed, `94.49%` aggregate protected coverage, `>= 91.76%` on all 9 certificate modules.
- **Phase 5 `MOD-04` (`CI #39`, `8afd4f48b97ef7043f05be7bbf252cfb3297560e`, PASSED):** `234 passed in 16.92s` (`0` failed, `0` skipped), `23` locked dependencies verified, Ruff lint/format passed (`71` files), strict mypy passed (`71` files), all `8` real Docker integration tests passed, CLI smoke tests passed, `95%` overall coverage, `94.74%` aggregate protected coverage, and every protected module `>= 90.00%` (`cache.py` `98.51%`, `disclosure.py` `92.23%`, `fallback.py` `100.00%`, `gemini.py` `96.56%`, `grounding.py` `95.45%`, `models.py` `100.00%`, `prompts.py` `100.00%`, `service.py` `90.54%`, `synthetic.py` `95.56%`). `T-501` and `T-502` are **CLOUD VERIFIED**; live Gemini integration remains unverified.
- **Phase 5 `MOD-05` (`CI #43`, `213fcd553c15849f0144fa810f4a771e4650788d`, PASSED):** `249 passed in 25.96s` (`0` failed, `0` skipped), `23` locked dependencies verified, Ruff lint/format passed, strict mypy passed (`87` files), `95%` overall coverage, `94.89%` aggregate protected coverage, all protected modules `>= 90%`, and CLI smoke passed. `T-503` is **CLOUD VERIFIED**.
- **Hosted Lock Bootstrap #4 (`45bb08fa37d3ddafd89430040202e6b1addb83b6`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50613542005` (`Job 156175135033`) regenerated `requirements-ci.lock` cleanly (`scikit-learn` included).
- **Hosted CI #44 (`45bb08fa37d3ddafd89430040202e6b1addb83b6`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50613736289` (`Job 156175704213`) — `252 passed, 2 failed`, `95%` overall, `94.51%` aggregate protected; failed Ruff format (`evaluation.py`), mypy strict (`Literal` defaults), `A_grounding_integrity` (`2/3`), CLI smoke, and `<90%` per-module coverage (`registry.py` `88.75%`, `splitting.py` `89.19%`, `trainer.py` `79.31%`).
- **Hosted CI #45 (`e3a7fa6356b0b41789f0bbe37cee16bffbc05c28`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50615363153` (`Job 156180822006`) — Docker cert build, hash-verified install (`29` packages), `pip check`, Ruff lint/format, CLI smoke, and `94.25%` aggregate protected coverage (`94%` overall) passed. Failed: mypy strict (`1` error in `test_learning_dataset_and_splitting.py`), pytest (`252 passed, 2 failed` in `30.80s`: duplicate `observation_id` fixture collision & retrospective `8.0s` deadline in `test_group_k_l_cp5_evaluation_harness`), and `< 90%` coverage (`dataset.py` `83.87%`, `registry.py` `85.00%`, `splitting.py` `89.19%`, `trainer.py` `89.17%`).
- **Hosted CI #48 (`20e817cba6856a560aa9e86e486ea7f28fe4027a`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50632123826` (`Job 156233084882`) — Docker cert build, `29` locked packages, `pip check`, Ruff lint/format (`100` files), strict mypy (`100` source files), `258` pytest tests in `37.39s` (`0` failed), CLI smoke, `95%` overall coverage, `94.90%` aggregate protected coverage, and every protected module `>= 90%` (`dataset.py` `93.50%`, `evaluation.py` `94.29%`, `models.py` `90.27%`, `registry.py` `98.00%`, `service.py` `91.75%`, `splitting.py` `93.69%`, `trainer.py` `100.00%`, `worker.py` `100.00%`, `intelligence/evaluation.py` `99.37%`). `T-504` and `CP-5` are **CLOUD VERIFIED**.
- **Hosted CI #51 (`e7b87ffe2be2afd97fd3e5ddf8bcdfc9760aa809`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50644742450` (`Job 156272662423`) — Docker build, `29` locked packages, parity, Ruff lint, strict mypy (`114` source files), CLI smoke, and `94.39%` aggregate protected coverage (`94%` overall) passed; failed Ruff format (`1` line), pytest (`270 passed, 3 failed` in `32.69s`: dangling profile approval in `res_noprof`, order-dependent `proj_sec.entries[0]`, and leaked `careeros-cert-71b274f51727` container on timeout), and `< 90%` coverage on `composition.py` (`79.84%`) and `eligibility.py` (`88.61%`).
- **Phase 6A `T-601` Part 1 & `F-056` (`Prompt 011-C`, `IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION`):** Fixed `FIX-001`–`FIX-003`, refactored Docker sandbox to `docker create` + `docker start -a` with bounded retry-until-absent `_cleanup_container()`, added mocked Docker cleanup race tests in `tests/test_certificates_validation.py`, and added `tests/test_cv_composition_and_eligibility_coverage.py`. Static review completed; hosted CI verification pending.
- **Hosted CI #52 (`eb602691cc90b88c93913882f2005c4f7ae28d9d`, FAILED solely on 1 obsolete mock):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50646806022` (`Job 156283288894`) — Docker worker build, `29` locked packages, Ruff lint/format, strict mypy (`115` source files), `275 passed, 1 failed` in `30.70s`, all `8` real Docker integration tests, CLI smoke, `95.21%` aggregate protected coverage (`95%` overall), and all CV module coverage gates (`budget.py` `100.00%`, `comparison.py` `97.89%`, `composition.py` `95.10%`, `eligibility.py` `97.15%`, `models.py` `97.61%`, `service.py` `100.00%`, `synthetic.py` `100.00%`, `tailoring.py` `100.00%`, `validation.py` `95.29%`; `sandbox.py` `94.41%`) passed. Sole failure: `tests/test_certificates_worker_and_coverage.py::test_fix006_cleanup_container_fail_closed_paths` (`StopIteration` due to 2-call mock expecting exited container acceptance).
- **Hosted CI #54 (`d9a4ba1c9e1b599c0d65cf3454e603980af124ec`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50650169874` (`Job 156289705681`) — `276 passed in 25.22s` (`0` failed), Ruff lint/format (`115` files), strict mypy (`115` source files), `29` locked packages, Docker cert worker build, CLI smoke, `95%` overall, `95.21%` aggregate protected coverage. **`T-601 Part 1` is CLOUD VERIFIED.**
- **Hosted CI #56 (`fa7d4c2711e0b24874de509922dc70fea4911bd4`, FAILED on template/format/typing):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50667299908` (`Job 156343206006`) — Typst `v0.14.2` installation (SHA-256 & size verified), LibreOffice, Docker build, `31` locked packages parity, Ruff lint, and `91.94%` aggregate protected coverage **PASSED**. **FAILED:** Ruff format (`cli.py`), strict mypy (`render_validation.py:122` unused ignore), pytest (`278 passed, 5 failed` in `30.40s` on `PDF_COMPILE_FAILED`), CLI smoke (`PDF_COMPILE_FAILED`), and `< 90%` coverage (`render_docx.py` `72.90%`, `render_pdf.py` `70.40%`, `render_service.py` `47.80%`, `render_validation.py` `50.46%`; `render_models.py` `100.00%`).
- **Hosted CI #57 (`0d6289e81fa135b46c0f7d84ebbc9301f5083003`, FAILED on 1 mock + 3 coverage gates):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50668684132` (`Job 156347540703`) — **PASSED:** real Typst `v0.14.2` PDF rendering, real `python-docx` DOCX rendering, LibreOffice, Ruff lint/format, strict mypy, synthetic compiler diagnostic, CLI smoke, and `94.38%` aggregate protected coverage. Pytest: `286 passed, 1 failed` (`287` collected in `37.68s`: global `Path.stat`/`Path.is_file` mock in `test_render_pdf_edge_branches`). Coverage: `render_models.py` `100.00%`, `render_pdf.py` `96.00%`, `render_docx.py` `84.35%`, `render_service.py` `84.41%`, `render_validation.py` `83.28%`.
- **Hosted CI #58 (`82c9da668d31555f45d209503977e577b31dcbd1`, FAILED on 1 format line + 1 mock):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50673931026` (`Job 156364061767`) — **PASSED:** all individual protected coverage gates (`render_models.py` `100.00%`, `render_pdf.py` `99.20%`, `render_docx.py` `98.47%`, `render_service.py` `95.25%`, `render_validation.py` `95.61%`), **`95.38%` aggregate protected coverage**, strict mypy (`124` source files), Ruff lint, real PDF/DOCX rendering, and CLI smoke. Pytest: `289 passed, 1 failed` (`290` collected in `31.51s`: full `Document` factory mock passed `MagicMock` `r_id` into `_add_validated_hyperlink`). Ruff format: 1 line (`test_cv_render_coverage_hardening.py:392`).
- **Prompt 012-E (`FIX-001`–`FIX-002`, `AWAITING FINAL CLOUD VERIFICATION`):** Collapsed `validate_docx_artifact(...)` call to exact Ruff format and narrowed the empty-DOCX test to `patch.object(DocxDocument, "save", autospec=True, return_value=None)` asserting `DOCX_EMPTY_OUTPUT`. Production code, workflows, and lockfiles unchanged. Awaiting hosted CI #59.
