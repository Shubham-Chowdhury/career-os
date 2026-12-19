# PROJECT_STATUS.md — CareerOS Implementation Ledger

**Last Updated:** 2026-12-19
**Last Reviewed Prompt:** `PROMPT 006-A — VAULT REGRESSION REPAIR, EVIDENCE PERSISTENCE AND TRANSACTION SAFETY`
**Current Phase:** `Phase 3 — Knowledge Base, Change Detection & GitHub Collection` (**`CP-3` Verified at `CI #22`; `CI #23` Failed on `64ab53d`; `Prompt 006-A` Fixes Authored — Awaiting Hosted CI**)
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
- **Hosted CI #23 (`64ab53d6b9f2b9de22b0f81ff2766826ef87cdbc`, FAILED):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50465710393 (`31s`) — `142 passed, 3 failed` (`91%` overall; Ruff format, mypy strict, and pytest failed on `evidence_records`, `_GitHubVaultMockTransport` typing, `VaultStateBundle` manifest validation order, and manifest-vs-migration test fixture).
- **Prompt 006-A (`FIX-001`–`FIX-004`, `F-021`–`F-027`, Authored — Awaiting Hosted CI):**
  - `FIX-001`–`FIX-004`: Applied exact Ruff formatting, fixed `validated.evidence` in `sqlite_index.py`, typed `_GitHubVaultMockTransport` handler with `Callable[[str, str, Any], HttpResponse]`, and separated manifest-integrity vs schema-migration tests.
  - `F-021` & `F-022`: Added `VaultStateBundle.build_validated(...)` and `materialize_collection_into_knowledge(...)` (`src/careeros/vault/materializer.py`) so collected `RepositoryRecord` and `EvidenceRecord` entries persist atomically with `SyncState` without AI claims or auto-approval.
  - `F-023` & `F-024`: Added `VaultUninitializedError` and `GitHubVaultStorage.initialize_empty_vault(...)`; `run_vault_collection_cycle(..., allow_initialize=False)` requires explicit authorization and never treats repo/branch `404` as uninitialized.
  - `F-025` & `F-026`: Restricted `FileVaultStorage` to non-concurrent CI test fixtures (writing `vault_manifest.json` last), disabled blind retries (`allow_retries=False`) on mutating `POST`/`PATCH`, and enforced `max_bundle_bytes` on `GitHubVaultStorage`.
  - `F-027`: Enforced `verification_state IN ('owner_confirmed', 'source_supported', 'issuer_verified')` in `list_verified_skills()` and `list_evidence_backed_claims()`.

---

## 3. Pending Work & Blockers

| ID | Type | Summary | Impact |
| :--- | :--- | :--- | :--- |
| `BLK-003` | Resolved | Hosted CI #9 passed on `5822248` | Knowledge Base foundation cloud-verified; full CP-3 remains pending. |
| `BLK-004` | Integration | Real private `career-vault` repo not yet created or connected | Live vault persistence and `OQ-01`–`OQ-08` remain pending for subsequent Phase 3 tasks (`T-302`, `T-303`). |

---

## 4. Next Permitted Task

**Next: Verify `Prompt 006` on hosted `CareerOS Foundation CI`; then await owner approval of `OQ-02` / `OQ-06` before Phase 4 (`T-401`/`T-402` Certificate Engine). Live `career-vault` repo creation and real credentials remain governed by `T-801`.**
