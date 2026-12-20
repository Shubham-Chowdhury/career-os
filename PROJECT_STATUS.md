# PROJECT_STATUS.md — CareerOS Implementation Ledger

**Last Updated:** 2026-12-20
**Last Reviewed Prompt:** `PROMPT 012-A — VERIFIED HOSTED DEPENDENCY LOCK INTEGRATION`
**Current Phase:** `Phase 6 — T-601 Part 2 CV Rendering` (**`T-504` & `CP-5` CLOUD VERIFIED (`CI #48`); `T-601 Part 1` CLOUD VERIFIED (`CI #54`); `T-601 Part 2` IMPLEMENTED — DEPENDENCIES LOCKED — AWAITING HOSTED CLOUD VERIFICATION; `T-602` NOT STARTED; `CP-6` PENDING; `OQ-05` PENDING OWNER CV TEMPLATE INPUT**)
**Approved Local Root:** `G:\My Drive\ShadeProjects\CareerOS`

---

## 1. Completed & Verified Phases

- **Phase 0 (`Prompt 001`):** Environment and capability audit completed.
- **Phase 1 (`Prompt 002`, `002-A`):** Constitution, architecture, and 22 docs approved.
- **Phase 2 (`Prompt 003`, `003-A`, `003-D`, `003-E`):** **COMPLETE & EXTERNALLY APPROVED.**
  - **Verified Application Revision:** `c1cae71f2c7b83a209ba61e3a6997f5791cbeec3`
  - **Successful Cloud CI:** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50294176408`
  - **Results:** `61` passed, Ruff lint/format passed, mypy strict passed, hash-verified locks (`19` unique locked packages), standard package install passed, CLI smoke tests passed, zero errors/warnings.

---

## 2. Phase 3 (`Prompt 004`) Implementation Status

- **Implemented and Cloud-Verified:**
  - `src/careeros/knowledge/` (`enums.py`, `entities.py` covering all `21` canonical entities, `snapshot.py` with cross-ref validation/SHA-256 digest/schema export/migration check, `privacy.py` with allowlisted `PublicProjection` & digest-bound `ApprovalRecord`, `storage.py` with atomic `JsonFileKnowledgeStorage`, `diff.py` with privacy-safe change detection & evidence invalidation, `demo.py`).
  - Extended `src/careeros/cli.py` with `careeros knowledge validate|inspect|demo|export-schemas` and `src/careeros/errors.py` with KB/privacy/storage/migration errors.
  - Authored `19` new knowledge-base pytest functions across `tests/test_knowledge_entities.py`, `tests/test_knowledge_privacy.py`, `tests/test_knowledge_snapshot_storage.py`, and `tests/test_knowledge_cli.py` (total `80` tests).
  - Updated `.github/workflows/ci.yml` to verify `careeros knowledge demo` on the installed package.
  - **Dependencies:** No new external dependencies added; existing `requirements-build.lock` and `requirements-ci.lock` preserved unchanged.
  - **Verified application revision:** `5822248d1f4b36d400da1c7cb0e6ae12c4e54376` (direct constant import and schema-valid synthetic approval IDs).
  - **Hosted CI #9:** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50306022172 — all steps successful; 80 passed in 0.32s, Ruff lint/format passed, mypy strict passed on 26 files, 19 locked dependencies verified, installed-package CLI smoke passed. Non-blocking Node `punycode` deprecation message in raw logs.

---

## 2A. Repository Change Detection (`T-302`)

- `src/careeros/change_detection.py` implements private, versioned sync checkpoints keyed by immutable node ID; deterministic path-and-byte SHA-256; planned content fetches based on head, branch and pushed timestamp; rename/transfer, archival, visibility, partial/missing inventory, restoration, and cache invalidation decisions.
- Public projection accepts blocked node IDs and suppresses linked projects, skills and claims when repositories become private, archived or unconfirmed. No automatic public approval is granted.
- **Verified application revision:** `0a47884847d6284e8eeb2df36eebb38f8255dd72`.
- **Hosted CI #11:** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50307395851 — all quality gates successful; 95 tests passed in 0.48s, 28 files linted/formatted/type-checked, 19 locked packages verified, CLI smoke checks passed.
- **Remaining:** live collector integration, durable vault sync-state persistence, certificate expiry and portfolio/CV change detection in their integration stages, and CP-3 coverage gate. No real private records or provider credentials were used.

---

## 2B. GitHub Data Collection Engine (`T-303`, `MOD-01`)

- Implemented `src/careeros/collectors/` (`models.py`, `transport.py`, `github.py`) using Python 3.12 stdlib HTTPS transport (`0` new dependencies; existing lockfiles preserved).
- Enforces injectable `GitHubTokenCredential` redaction, restrictive-by-default `DiscoveryPolicy`, HTTPS/TLS/same-origin redirect & pagination validation, bounded `Retry-After`/`x-ratelimit-reset` backoff, empty repo (`409`) handling, immutable-SHA content fetching with stale-SHA race detection, bounded contribution sampling, and `MOD-02` `plan_content_fetch`/`reconcile` integration.
- Authored mocked unit, security, and integration tests across `tests/test_github_transport.py`, `tests/test_github_collector.py`, and `tests/test_github_reconciliation.py`, plus `careeros.collectors` smoke checks in `.github/workflows/ci.yml`.
- **Hosted CI #12 (`a1a8b47795aebea141b802f63a6e144bd1fbdd82`):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50327924214 — **113 passed in 0.31s**, Ruff lint/format passed (`35` files), mypy strict passed (`35` files), `19` locked packages verified, CLI smoke passed.
- **Prompt 005-A Audit Hardening (`F-001`–`F-010`):**
  - `F-001`: GitHub App routes to `/installation/repositories` (`repositories` array); PAT routes to `/user/repos` or `/users/{owner}/repos`.
  - `F-002`: Separated `404` (`GitHubNotFoundError`) from `409` empty repo (`"empty"` message check).
  - `F-003`: Private allowlist requires immutable `node_id` or `numeric_id`; case-normalised owner & `owner_provider_id` check.
  - `F-004`: Added `metadata_digest` + `ChangeReason.METADATA_CHANGED` to `MOD-02` without re-downloading READMEs.
  - `F-005`: Added `60s` secondary rate-limit fallback, non-finite/negative retry header rejection, and `max_total_wait_seconds` cap.
  - `F-006`: Added `CollectionContinuationState` for bounded budget resume (durable `career-vault` persistence pending Prompt 006).
  - `F-007`–`F-009`: Strict `owner_provider_id` precedence, authoritative `max_requests`, `bytes_transferred` accounting, symlink/truncation rejection.
  - `F-010`: Added `pytest-cov>=7.0,<8.0` and `--cov=careeros --cov-branch --cov-report=term-missing` in CI; refreshed hash-verified `requirements-ci.lock` via `CareerOS Lock Dependencies (Bootstrap) #2` (`coverage==7.18.0`, `pytest-cov==7.1.0`).
- **Hosted CI #22 (`7fadca2fc7d8ce35b1fe8db5165399c531d43cc8`):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50464697685 (`34s`) — **140 passed in 1.59s** (`0` failed, `0` skipped, `0` warnings), all quality gates passed, `21` locked packages verified, `94%` overall combined coverage, **`93.93%` scoped `MOD-01`–`MOD-03` coverage** (`collectors/github.py` `91.51%`, `collectors/transport.py` `92.81%`, `collectors/models.py` `93.42%`, `change_detection.py` `100.00%`, `knowledge/storage.py` `98.85%`, `knowledge/privacy.py` `90.34%`, `knowledge/snapshot.py` `91.92%`). **`CP-3` unit & mocked-integration checkpoint VERIFIED.**
- **Hosted CI #28 (`2b1022e4ea2b3452571b4e6f84dacc06ba618361`, FAILED solely on 1 `F401` lint error):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50476971513 — Lock parity (`21` packages), Ruff format, Mypy strict (`44` files), CLI smoke, and Pytest (**158 passed, 0 failed, 0 skipped in 1.57s**) all passed; **94.56% scoped coverage** (`95%` overall), with every substantive scoped module exceeding `90.00%` (`github_store.py` `97.86%`, `materializer.py` `92.53%`, `models.py` `93.10%`, `orchestrator.py` `90.62%`, `sqlite_index.py` `91.43%`, `store.py` `99.47%`).
- **Hosted CI #29 (`989062be65bd02a12e9cd0da9039bf2849c73d85`, PASSED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50478116444 — **Phase 3 (`T-301`, `T-302`, `T-303`, `MOD-01`–`MOD-03`) COMPLETE & VERIFIED.** `158 passed`, `95%` overall coverage, `94.56%` scoped coverage, Ruff/Mypy/CLI smoke all green.

---

## 2C. Certificate Intelligence Engine (`T-401`, `T-402`, `CP-4`)

- Implemented `src/careeros/certificates/` (`models.py`, `validation.py`, `ocr.py`, `extraction.py`, `fields.py`, `deduplication.py`, `lifecycle.py`, `integration.py`) with `CertificateProcessingError` / `CertificateQuarantineError` in `src/careeros/errors.py` and `careeros certificates demo` in `src/careeros/cli.py`.
- Updated `pyproject.toml` (`pypdf>=5.1,<7.0`, `Pillow>=11.0,<13.0`) and `.github/workflows/ci.yml` (`tesseract-ocr`, `poppler-utils`, `src/careeros/certificates/*` in scoped `--fail-under=90` coverage, `careeros certificates demo` smoke check).
- Authored `docs/CERTIFICATE_ENGINE.md` and `tests/test_certificates_validation.py` + `tests/test_certificates_pipeline.py` (Groups A–J including real hosted Tesseract/Poppler OCR).
- **Hosted Lock Bootstrap #3 (`5e740fe19c0f1cbbfdc4d9bae63c32ac6fa8f391`, PASSED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50480226796 (`requirements-build.lock`: 6 pkgs / 12 hashes, SHA-256 `259C11B177D158CD700377FC0C99C809560798F4999601A45A5092C182E8B664`; `requirements-ci.lock`: 20 pkgs / 622 hashes, 54,074 bytes, SHA-256 `FB9B3DBABB5F2DA8D0F316D7A634D2AB395646C4F72A0CEE79A56D2901BA4FF8`, including `pillow==12.3.0` & `pypdf==6.21.4`; 23 unique packages total). Exact `requirements-ci.lock` recovered via Git transfer branch `lock-transfer/bootstrap-3` (`fb1a2871014604d1a3f3f8bffdfb74fe34373fd6`, blob `98768e46735de88b5a106cda9be51a0168561160`) and verified byte-for-byte.
- **Hosted CI #30 (`a311d3b5921e4061c5568d160393e1af79bc8ec0`, FAILED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50522269819 (`172 passed, 2 failed`: Ruff `F401` unused `pytest`, Ruff format in `validation.py` & `test_certificates_pipeline.py`, mypy/pytest `ApprovalRecord` `approved_by` -> `approver`, `Dockerfile.cert-worker` Debian `python3-pil`/`python3-pypdf` 3.13 mismatch, and `< 90%` per-module certificate coverage).
- **Phase 4 (`T-401`, `T-402`, `CP-4`):** **COMPLETE & CLOUD-VERIFIED** at `cc02411494c9dcdfc72abe35c338b1fde36ba422` (`CI #34`: `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50529625155`). `212` pytest tests passed in `18.72s` (`0` failed), all `8` real Docker Group J tests passed, `23` locked packages verified, Ruff lint/format passed (`59` files), Mypy strict passed (`59` source files), CLI smoke passed, `94.49%` aggregate protected coverage (`94%` overall): `deduplication.py` `91.76%`, `fields.py` `92.51%`, `integration.py` `95.00%`, `lifecycle.py` `100.00%`, `models.py` `100.00%`, `ocr.py` `92.66%`, `sandbox.py` `94.82%`, `validation.py` `93.66%`, `worker_entry.py` `94.25%`.
  - *Outstanding reproducibility debt before cutover:* `Dockerfile.cert-worker` base image (`python:3.12-slim`) and `apt-get` system packages (`tesseract-ocr`, `poppler-utils`) use floating tags rather than pinned digests. Real certificate ingestion, live credentials, and production deployment remain unverified pending `T-801`.

---

## 2D. AI Intelligence Foundation (`T-501`, `T-502`, `MOD-04`)

- **Hosted CI #35 (`ec053ee4b60f237de01ed61dbafef1f9fbd73a52`, FAILED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50530814832 (`23` locked packages & Docker build passed; failed on `InferenceProvider` vs `IntelligenceProvider` import error, mypy duplicate test module import, Ruff `F401`/`I001`/format, and CLI smoke `ImportError`).
- **Hosted CI #36 (`8a8948d6599367722e023177de818f8dcf90b780`, FAILED on mypy/format/coverage gates):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50532578262 — `230` pytest tests passed in `24.44s` (`0` failed, all `8` Docker certificate tests passed), Ruff lint passed, `93.59%` aggregate protected coverage (`94%` overall), CLI smoke passed. Failed on: `1` mypy `HTTPError` header type error in `tests/test_intelligence_gemini_and_grounding.py`, `4` files Ruff formatting, and `4` intelligence modules `< 90%` (`cache.py` `83.33%`, `fallback.py` `86.67%`, `gemini.py` `80.85%`, `grounding.py` `89.87%`).
- **Hosted CI #39 (`8afd4f48b97ef7043f05be7bbf252cfb3297560e`, PASSED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50600077287 (Job `156132778708`) — **Overall workflow: SUCCESS.** `234` pytest tests passed in `16.92s` (`0` failed, `0` skipped), `23` locked dependencies verified, Ruff lint passed, `71` files formatted, strict mypy passed across `71` source files, all `8` real Docker integration tests passed, CLI smoke tests passed, `95%` overall coverage, `94.74%` aggregate protected coverage, and every protected module `>= 90%` (`cache.py` `98.51%`, `disclosure.py` `92.23%`, `fallback.py` `100.00%`, `gemini.py` `96.56%`, `grounding.py` `95.45%`, `models.py` `100.00%`, `prompts.py` `100.00%`, `service.py` `90.54%`, `synthetic.py` `95.56%`). **`T-501` and `T-502` are CLOUD VERIFIED.** Live Gemini integration remains unverified; `T-503`, `T-504`, `CP-5`, and production deployment remain separately tracked.

---

## 2E. Project Ranking & Decision Engine (`T-503`, `MOD-05`)

- **Hosted CI #43 (`213fcd553c15849f0144fa810f4a771e4650788d`, PASSED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50611638231 (Job `156169110291`) — **All hosted quality gates passed.** `249` pytest tests passed in `25.96s` (`0` failed, `0` skipped), `23` hash-locked packages verified, Ruff lint/format passed, strict mypy passed (`87` source files), `95%` overall coverage, `94.89%` aggregate protected coverage, all protected modules `>= 90%`, and installed CLI smoke passed. **`T-503` is CLOUD VERIFIED.** Live Gemini integration remains unverified.

---

## 2F. Personalized Preference Learning & AI Evaluation (`T-504`, `CP-5`)

- **Prompt 010 (`T-504` & `CP-5`):**
  - Implemented `src/careeros/learning/` (`models.py`, `dataset.py`, `splitting.py`, `trainer.py`, `evaluation.py`, `registry.py`, `service.py`) with `LearningError` in `src/careeros/errors.py`, CP-5 evaluation harness in `src/careeros/intelligence/evaluation.py`, and CLI commands `careeros learning demo` + `careeros intelligence evaluate-demo` in `src/careeros/cli.py`.
  - Declared optional `[project.optional-dependencies] ml = ["scikit-learn>=1.5,<1.8"]` in `pyproject.toml` and updated `.github/workflows/lock-dependencies.yml` (`--extra=dev --extra=ml`).
- **Hosted Lock Bootstrap #4 (`45bb08fa37d3ddafd89430040202e6b1addb83b6`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50613542005` (Job `156175135033`) regenerated `requirements-ci.lock` cleanly (`SUCCESS`).
- **Hosted CI #44 (`45bb08fa37d3ddafd89430040202e6b1addb83b6`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50613736289` (Job `156175704213`) — `252 passed, 2 failed`, `95%` overall coverage, `94.51%` aggregate protected coverage; failed Ruff format (`evaluation.py`), mypy strict (`Literal` defaults), `A_grounding_integrity` (`2/3`), CLI smoke, and per-module `<90%` coverage (`registry.py` `88.75%`, `splitting.py` `89.19%`, `trainer.py` `79.31%`).
- **Prompt 010-A Hardening (`FIX-001`–`FIX-010`):** Resolved CI #44 formatting, mypy `Final[Literal[...]]` constants, `A_grounding_integrity` (`4/4`), `parameter_digest` vs `artifact_digest`, contradictory label & duplicate `observation_id` rejection, `RecommendationRecord`, shared cohort evaluation, and coverage tests.
- **Hosted CI #45 (`e3a7fa6356b0b41789f0bbe37cee16bffbc05c28`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50615363153` (Job `156180822006`) — Docker cert build, hash-verified install (`29` packages), `pip check`, Ruff lint/format, CLI smoke, and `94.25%` aggregate protected coverage (`94%` overall) passed. Failed: mypy strict (`1` error in `test_learning_dataset_and_splitting.py` `model_construct`), pytest (`252 passed, 2 failed` in `30.80s`: duplicate `observation_id` fixture collision & retrospective `8.0s` training deadline in `test_group_k_l_cp5_evaluation_harness`), and per-module coverage (`dataset.py` `83.87%`, `registry.py` `85.00%`, `splitting.py` `89.19%`, `trainer.py` `89.17%`).
- **Prompt 010-B Corrections (`FIX-001`–`FIX-008`):** Replaced retrospective timing check with isolated CPU worker subprocess (`src/careeros/learning/worker.py`) and process-group reaping, corrected `LearningResourceMetrics`, added `revalidate_dataset_boundary()`, tightened `proposal_id` + `for_production=True` provenance, hardened CP-5 worker-failure reporting, and expanded tests.
- **Hosted CI #46 (`615cde82299949fba7798b982496ba43e563b40e`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50627356629` (Job `156218194271`) — Docker cert build, hash-verified install (`29` locked packages), Ruff lint, CLI smoke, and `94.28%` aggregate protected coverage (`94%` overall) passed. Failed: Ruff format (`1` file: `test_learning_dataset_and_splitting.py`), mypy strict (`3` errors in `test_learning_dataset_and_splitting.py`: `RepositoryRecord` `full_name`/`owner_login` and `FeedbackEvent` `target_kind`), pytest (`254 passed, 1 failed` in `28.46s`: `bad_eval_split.adequate` expected `False` while `chronological_group_split()` validly recovered an alternative earlier cutoff), and per-module coverage (`learning/registry.py` `87.00%`, `learning/trainer.py` `89.36%`, `learning/worker.py` `82.50%`).
- **Prompt 010-C Corrections (`FIX-001`–`FIX-007`):** Fixed Ruff format & `RepositoryRecord`/`FeedbackEvent` constructors, separated Scenario A/B splitting tests & provenance tests, and closed per-module branch coverage gaps.
- **Hosted CI #47 (`77ce497f741e3851be1294567eb1f695d476cb74`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50629011446` (Job `156223328485`) — Docker worker build, hash-verified install (`29` locked packages), Ruff lint, strict mypy (`100` source files), CLI smoke, `94.80%` aggregate protected coverage (`95%` overall), and **every protected module `>= 90%`** passed (`dataset.py` `93.50%`, `evaluation.py` `94.29%`, `models.py` `90.27%`, `registry.py` `98.00%`, `service.py` `91.75%`, `splitting.py` `93.69%`, `trainer.py` `100.00%`, `worker.py` `92.50%`, `intelligence/evaluation.py` `99.37%`). Only `2` failures remained: Ruff format (`1` line in `tests/test_learning_training_and_lifecycle.py`) and pytest (`257 passed, 1 failed` in `30.07s`: `_Arr` mock unsubscriptable in `_NanClf`/`_BadClsClf`).
- **Hosted CI #48 (`20e817cba6856a560aa9e86e486ea7f28fe4027a`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50632123826` (Job `156233084882`) — **Overall workflow: SUCCESS.** Docker worker build, `29` locked packages, `pip check`, Ruff lint/format (`100` files), strict mypy (`100` source files), `258` pytest tests in `37.39s` (`0` failed), CLI smoke, `95%` overall coverage, `94.90%` aggregate protected coverage, and every protected module `>= 90%` (`dataset.py` `93.50%`, `evaluation.py` `94.29%`, `models.py` `90.27%`, `registry.py` `98.00%`, `service.py` `91.75%`, `splitting.py` `93.69%`, `trainer.py` `100.00%`, `worker.py` `100.00%`, `intelligence/evaluation.py` `99.37%`). **`T-504` is COMPLETE AND HOSTED CLOUD-VERIFIED; `CP-5` PASSED FOR UNIT, SYNTHETIC EVALUATION AND HOSTED INTEGRATION CHECKPOINT; Phase 5 is COMPLETE AND CLOUD-VERIFIED WITHIN IMPLEMENTED SCOPE.** (Live Gemini integration, real-world predictive effectiveness, durable live learning feedback persistence, and production vault/credentials remain pending.)

---

## 2G. CV Content Generation Engine (`T-601` Part 1, `MOD-06A`)

- **Prompt 011 (`T-601` Part 1):** Implemented `src/careeros/cv/` (`models.py`, `eligibility.py`, `composition.py`, `tailoring.py`, `budget.py`, `comparison.py`, `validation.py`, `service.py`, `synthetic.py`), `careeros cv demo`, and Groups A–I tests.
- **Hosted CI #49 (`030ac4878d62e9bc585f6c92496fe8c7b77a39f4`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50635269938` (Job `156242979182`) — Docker worker build, hash-verified install (`29` packages), `pip check`, and CLI smoke passed. Failed: Ruff lint (`F401` unused `CVAudience`), Ruff format (`comparison.py`, `composition.py`, `eligibility.py`, `tailoring.py`), mypy strict (`CVEntry.title` frozen mutation), pytest (`262 passed, 3 failed` in `37.03s`: frozen model mutation, `snap_less` cross-ref failure, and `tailoring` vs `budget` priority conflict), aggregate coverage (`94.90%` omitted `src/careeros/cv/*`), and `< 90%` CV module coverage (`budget.py` `45.59%`, `comparison.py` `70.53%`, `composition.py` `64.02%`, `eligibility.py` `82.38%`, `service.py` `77.97%`, `validation.py` `59.84%`).
- **Prompt 011-A Hardening (`FIX-001`–`FIX-004`, `F-047`–`F-053`):** Implemented effective priority tailoring/budgeting, destination-aware claim/feature/evidence checks, `src/careeros/cv/*` in `aggregate_coverage`, `owner_contact_policy`, visible-field scanning, `CertificateProcessingPolicy` unification, and mandatory/locked section protection.
- **Hosted CI #50 (`acaff30246c994b23ad150b39408e291696c77a5`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50641643612` (Job `156262945787`) — Docker worker build, locked install (`29` packages), parity, strict mypy (`114` source files), CLI smoke, and `92.84%` aggregate protected coverage (`93%` overall) passed. Failed: Ruff lint (`2` errors: unused `CertificationRecord` `F401`, `setattr` `B010`), Ruff format (`2` files), pytest (`266 passed, 5 failed` in `25.65s`: stale claim approval after unlocking `claim_cvpub01`, invalid `ContentBudgetPolicy` `< 4` minimums, short `ach_01`/`ent_p1`/`exp_01` IDs), and `< 90%` CV module coverage (`budget.py` `40.60%`, `comparison.py` `78.95%`, `composition.py` `75.14%`, `eligibility.py` `89.32%`, `service.py` `85.00%`, `validation.py` `66.04%`).
- **Prompt 011-B Closure (`FIX-001`–`FIX-008`, `F-054`, `F-055`):** Resolved all CI #50 fixture/lint/format issues, implemented current-snapshot grounding verification via `build_authoritative_fact_registry()`, and enforced expected locked-bullet verification independently of `bul.locked`.
- **Hosted CI #51 (`e7b87ffe2be2afd97fd3e5ddf8bcdfc9760aa809`, FAILED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50644742450` (Job `156272662423`) — Docker worker build, locked install (`29` packages), parity, Ruff lint, strict mypy (`114` source files), CLI smoke, and `94.39%` aggregate protected coverage (`94%` overall) passed. Failed: Ruff format (`1` line: `edu_mand_4` in `test_cv_hardening_and_coverage.py`), pytest (`270 passed, 3 failed` in `32.69s`: dangling profile approval in `res_noprof`, order-dependent `proj_sec.entries[0]` in comparison test, and residual `careeros-cert-71b274f51727` container in `test_group_j_real_docker_hanging_container_cleanup`), and `< 90%` coverage on `composition.py` (`79.84%`) and `eligibility.py` (`88.61%`).
- **Prompt 011-C Closure (`FIX-001`–`FIX-003`, `F-056`, `T-601` Part 1 `IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION`):**
  - Fixed `edu_mand_4` Ruff format (`FIX-001`), reconciled removed profile approvals + dangling-approval negative test (`FIX-002`), and made comparison fixture select `ent_proj_cvpub01`/`bul_claim_cvpub01` by stable ID (`FIX-003`).
  - Hardened `src/careeros/certificates/sandbox.py` (`F-056`): separated `docker create` from `docker start -a` (always cleaning up even on ambiguous `create` timeout or pre-start deadline expiry), and updated `_cleanup_container()` to retry bounded `rm -f` + `inspect` until confirmed **absent** (never accepting an exited container as cleaned up). Enhanced `test_group_j_real_docker_hanging_container_cleanup` before/after diagnostics and added mocked Docker cleanup race tests in `tests/test_certificates_validation.py`.
  - Added `tests/test_cv_composition_and_eligibility_coverage.py` closing `composition.py` and `eligibility.py` branch coverage while preserving `F-047`–`F-055`. Static review completed; hosted CI verification pending.
  - `T-601 Part 2` (Typst PDF & `python-docx` rendering) remains **PENDING**; `T-602` is **NOT STARTED**; `CP-6` is **PENDING**; `OQ-05` is **PENDING OWNER CV TEMPLATE INPUT**.
- **Hosted CI #52 (`eb602691cc90b88c93913882f2005c4f7ae28d9d`, FAILED solely on 1 obsolete mock test):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50646806022` (Job `156283288894`) — Docker worker build, locked dependency install (`29` packages verified), Ruff lint/format, strict mypy (`115` source files), all `8` real Docker integration tests (including `test_group_j_real_docker_hanging_container_cleanup`), all protected individual module coverage gates, aggregate protected coverage (`95.21%`, `95%` overall), and CLI smoke **PASSED**. CV coverage: `budget.py` `100.00%`, `comparison.py` `97.89%`, `composition.py` `95.10%`, `eligibility.py` `97.15%`, `models.py` `97.61%`, `service.py` `100.00%`, `synthetic.py` `100.00%`, `tailoring.py` `100.00%`, `validation.py` `95.29%`. Certificate `sandbox.py` coverage: `94.41%`. **Sole failure:** `tests/test_certificates_worker_and_coverage.py::test_fix006_cleanup_container_fail_closed_paths` (`StopIteration` at line 200 / `sandbox.py:153`) because the old mock only supplied 2 subprocess responses and assumed a stopped container (`exited|false`) is accepted as cleaned up.
- **Hosted CI #54 (`d9a4ba1c9e1b599c0d65cf3454e603980af124ec`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50650169874` (Job `156289705681`) — **Overall workflow: SUCCESS.** `276 passed in 25.22s` (`0` failed), Ruff lint/format (`115` files), strict mypy (`115` source files), `29` locked dependencies, Docker cert worker build, CLI smoke, `95%` overall coverage, `95.21%` aggregate protected coverage, every protected individual module `>= 90%`. **`T-601 Part 1` is CLOUD VERIFIED.**
- **Prompt 012 (`T-601 Part 2`, `IMPLEMENTED — AWAITING HOSTED LOCK BOOTSTRAP AND CI VERIFICATION`):**
  - Implemented `src/careeros/cv/templates/default_ats_v1.typ` (provisional ATS-friendly A4/Letter single-column template packaged as wheel resource), `render_models.py`, `render_pdf.py` (pinned Typst `v0.13.1`, SHA-256 verified in CI, JSON-data-only isolation), `render_docx.py` (`python-docx>=1.2.0,<2.0`, validated HTTPS OOXML hyperlinks, optional LibreOffice headless page-count check), `render_validation.py` (independent `pypdf` & bounded ZIP/XML inspection + NFC cross-format parity), `render_service.py` (trusted re-authorization boundary, bounded render-and-trim pagination loop, atomic `os.replace` writes), and `careeros cv render-demo --output-dir <dir>`.
  - Added `CVRenderingError` in `src/careeros/errors.py`, added `python-docx>=1.2.0,<2.0` to `pyproject.toml` (hosted `lock-dependencies.yml` bootstrap required before Foundation CI), updated `.github/workflows/ci.yml`, and added Groups A–H tests in `tests/test_cv_render_pdf_and_docx.py` and `tests/test_cv_render_pagination_and_security.py`.
  - `T-602` remains **NOT STARTED**; `CP-6` remains **PENDING**; `OQ-05` remains **PENDING OWNER CV TEMPLATE INPUT**.
- **Hosted Lock Bootstrap #5 (`05210446ca6ee7893faf0b957ff4a93fd17944ce`, PASSED):** `https://github.com/Shubham-Chowdhury/career-os/actions/runs/50662474483` (Job `156328134283`) — Regenerated `requirements-ci.lock` adding `python-docx==1.2.0` and `lxml==6.2.1` (`28` packages, `952` SHA-256 hashes, `0` malformed hashes; pure additive `+171` lines, existing packages/hashes unchanged). Retrieved via transfer branch `lock-transfer/bootstrap-5` (`cd4e3e955059d6416e1ac2209aff9de1d2ea820c`), verified Git blob `6f31320763b2511f0fa8637c495017bd78a4e8a8` and local SHA-256 `8C14B346F5F0B5499CB4AF3F0887FB56FF6D0E1429DD5CF856F8519F63574E80`. **`T-601 Part 2`:** `IMPLEMENTED — DEPENDENCIES LOCKED — AWAITING HOSTED CLOUD VERIFICATION`.

---

## 3. Pending Work & Blockers

| ID | Type | Summary | Impact |
| :--- | :--- | :--- | :--- |
| `BLK-003` | Resolved | Hosted CI #9 passed on `5822248` | Knowledge Base foundation cloud-verified; full CP-3 remains pending. |
| `BLK-004` | Integration | Real private `career-vault` repo not yet created or connected | Live vault persistence and `OQ-01`–`OQ-08` remain pending for subsequent Phase 3 tasks (`T-302`, `T-303`). |

---

## 4. Next Permitted Task

**Next: Run `CareerOS Foundation CI` on `main` for `Prompt 011-C` (`T-601` Part 1 & `F-056` verification); await explicit owner authorisation for `Prompt 012` (`T-601` Part 2 PDF/DOCX rendering). `OQ-05` (owner CV template) and `T-801` (live `career-vault` & credentials) remain pending.**
