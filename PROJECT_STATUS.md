# PROJECT_STATUS.md — CareerOS Implementation Ledger

**Last Updated:** 2026-12-20
**Last Reviewed Prompt:** `PROMPT 009-B — RANKING ENGINE FINAL CORRECTNESS AND CLOUD QUALITY GATES`
**Current Phase:** `Phase 5 — MOD-05 Project Ranking & Decision Engine (T-503)` (**`CI #41` FAILED on 1 Ruff Format, 1 Mypy, 1 Pytest, CLI Smoke & `features.py` Coverage; `009-B` `FIX-001`–`FIX-004` & `R-010`–`R-014` IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION; `T-504` & `CP-5` PENDING**)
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

- **Hosted CI #41 (`2a43b9d915869c965a99480ba4eb95bfccd2b788`, FAILED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50604236805 (Job `156145844057`) — Docker worker build, hash-verified install, parity (`23` packages), Ruff lint, `94%` overall coverage, and `94.43%` aggregate protected coverage passed; `7/8` ranking modules `>= 90%` (`eligibility.py` `91.76%`, `metrics.py` `100.00%`, `models.py` `95.47%`, `scoring.py` `92.16%`, `selection.py` `93.63%`, `service.py` `94.55%`, `similarity.py` `100.00%`). Failed on: `1` Ruff format (`test_ranking_selection.py`), `1` strict mypy (`test_ranking_models.py:67`), `1` pytest (`246 passed, 1 failed` in `25.19s`: `test_group_r_cli_ranking_demo_and_error`), installed CLI smoke (`proj_priv_pin` conflict), and `features.py` coverage (`87.47%`).
- **Prompt 009-B (`FIX-001`–`FIX-004` & `R-010`–`R-014`, IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION):**
  - `FIX-001`–`FIX-002`: Applied single-line Ruff assertion format in `tests/test_ranking_selection.py` and typed `bad_bool: dict[ScoringDimension, object]` in `tests/test_ranking_models.py`.
  - `FIX-003`: Separated `run_synthetic_ranking_demo()` into Scenario A (valid ranking with non-pinned private project `proj_priv_nopin`) and Scenario B (private-pin conflict returning `conflict_blocked=True`, empty `selected_featured_ids`, and `status="blocked_conflict"`).
  - `R-010` (`selection.py`): Resolved eligible owner pins BEFORE ordinary incumbent reconciliation, counting pins toward stack occupancy and preventing non-pinned additions when pinned occupancy fills the stack.
  - `R-011` (`service.py`): Hardened `build_public_ranking_projection()` to reject stale `snapshot_digest`, non-public destinations, duplicate selected IDs, missing scores, and inconsistent decisions (`blocked_incomplete` / `blocked_conflict`).
  - `R-012`–`R-013` & `FIX-004` (`features.py`): Enforced full semantic-equivalence aliasing with pre-cap conflict detection, exact linked repository node-ID set comparison for multi-repo contribution aggregation, explicit `_KNOWN_TEST_STATUSES` checks, and added branch coverage tests for `features.py`.
  - `R-014` (`similarity.py`): Separated explicit `group_id` representative selection globally before non-transitive pairwise README similarity. `T-504` and `CP-5` remain pending.

---

## 3. Pending Work & Blockers

| ID | Type | Summary | Impact |
| :--- | :--- | :--- | :--- |
| `BLK-003` | Resolved | Hosted CI #9 passed on `5822248` | Knowledge Base foundation cloud-verified; full CP-3 remains pending. |
| `BLK-004` | Integration | Real private `career-vault` repo not yet created or connected | Live vault persistence and `OQ-01`–`OQ-08` remain pending for subsequent Phase 3 tasks (`T-302`, `T-303`). |

---

## 4. Next Permitted Task

**Next: Regenerate `requirements-ci.lock` via hosted `lock-dependencies.yml` and run `CareerOS Foundation CI` for `Prompt 007` (`CP-4`); await explicit owner authorisation before Phase 5. Live `career-vault` repo creation and real credentials remain governed by `T-801`.**
