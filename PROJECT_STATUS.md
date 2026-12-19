# PROJECT_STATUS.md — CareerOS Implementation Ledger

**Last Updated:** 2026-12-19
**Last Reviewed Prompt:** `PROMPT 005-D — FINAL COLLECTOR HARDENING AND CP-3 COVERAGE CLOSURE`
**Current Phase:** `Phase 3 — Knowledge Base, Change Detection & GitHub Collection` (**`CI #20` Verified at `7628a10`; `Prompt 005-D` Authored — Awaiting Hosted CI Verification**)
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
- **Hosted CI #20 (`7628a105ff599aef6cf76f16b0bd8f4f76d0200b`):** https://github.com/Shubham-Chowdhury/career-os/actions/runs/50463369475 (`33s`) — **133 passed, 1 warning in 1.37s** (0 failed, 0 skipped), Ruff lint/format passed (`35` files), mypy strict passed (`35` files), `21` locked packages verified, CLI smoke passed; combined coverage: `92%` overall (`change_detection.py` `100%`, `knowledge/storage.py` `99%`, `collectors/models.py` `92%`, `collectors/github.py` `88%`, `collectors/transport.py` `86%`).
- **Prompt 005-D (`F-019`, `F-020` & `CP-3` Closure, Pending Hosted CI):**
  - `F-019`: Initialized `complete_inventory = discovery_complete and not blocked_or_inaccessible` and handled `403`/`404` during mutable analysis refresh & content collection without infinite continuation loops; added Scenarios A–D regression tests.
  - `F-020`: Updated `JsonFileKnowledgeStorage.save()` to use `snapshot.model_dump(mode="python", warnings="error")` and catch `PydanticSerializationError` into sanitized `KnowledgeValidationError`; added zero-warning privacy-canary test.
  - Added mocked `UrllibGitHubTransport`, collector validation/permission, and `MOD-01`–`MOD-03` `--precision=2 --fail-under=90` CI coverage enforcement.

---

## 3. Pending Work & Blockers

| ID | Type | Summary | Impact |
| :--- | :--- | :--- | :--- |
| `BLK-003` | Resolved | Hosted CI #9 passed on `5822248` | Knowledge Base foundation cloud-verified; full CP-3 remains pending. |
| `BLK-004` | Integration | Real private `career-vault` repo not yet created or connected | Live vault persistence and `OQ-01`–`OQ-08` remain pending for subsequent Phase 3 tasks (`T-302`, `T-303`). |

---

## 4. Next Permitted Task

**Next: Verify `Prompt 005-D` on hosted `CareerOS Foundation CI`; then resolve `OQ-02`, provision real GitHub credentials, and implement durable `career-vault` persistence (`T-301` live integration). Do not begin Phase 4 until `CP-3` is verified.**
