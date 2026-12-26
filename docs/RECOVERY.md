# Failure Recovery — CareerOS (`docs/RECOVERY.md`)

**Authoritative For:** 30-scenario failure recovery matrix, interrupted execution recovery, atomic Git revert rollback, and credential rotation (`MOD-08`, `Job 11`).  
**Related:** [DEPLOYMENT.md](DEPLOYMENT.md) | [AUTOMATION.md](AUTOMATION.md) | [SECURITY.md](SECURITY.md)

---

## 1. Zero-Cost Recovery Principles
CareerOS uses **no paid recovery infrastructure**. All recovery relies on Git commit history in `career-vault` and the portfolio repo, immutable `release_manifest.json` snapshots, and `Job 11` (Recovery Worker).

---

## 2. Comprehensive 30-Scenario Failure Matrix

| # | Scenario | Detection | Immediate Action | Retry Eligible | Max Retry Strategy | State Preservation | Publication Impact | Owner Notification | Recovery Steps | Recovery Verification |
| :- | :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **GitHub API timeout** | `httpx` timeout | Abort repo fetch | Yes | 3x exp backoff | Keep `sync_state` | Blocked/deferred | Log warning | Re-run `Job 2` | HTTP 200 & SHA read |
| 2 | **GitHub rate-limit exhaustion** | HTTP `403/429` + `X-RateLimit-Remaining: 0` | Save partial `sync_state` | Yes | Wait until reset or next daily | Partial checkpoint | Deferred | Log warning | Resume from checkpoint | Remaining quota > 0 |
| 3 | **GitHub Actions quota exhaustion** | Runner fails to start / billing $0 stop | None (platform halt) | No | Next billing cycle | Git state intact | Paused | GitHub email | Wait or manual local/paid decision | Workflow runs again |
| 4 | **Gemini quota exhaustion** | HTTP `429` | Switch to `DeterministicProvider` | Yes (fallback) | 2x backoff then fallback | Cache unaffected | **None** (deterministic completes) | Log info | Deterministic bullets used | `QAReport` passes |
| 5 | **Gemini malformed response** | JSON Schema / grounding fail | Reject `AIProposal`, fallback | Yes | 1 retry then fallback | Discard bad output | **None** (deterministic completes) | Log warning | Use `DeterministicProvider` | Valid schema + grounded |
| 6 | **Gemini service outage** | HTTP `5xx` / DNS fail | Switch to `DeterministicProvider` | Yes | 2x backoff then fallback | Cache intact | **None** | Log warning | Deterministic pipeline | `QAReport` passes |
| 7 | **Certificate extraction failure** | Confidence $< 0.85$ | Mark `needs_review` | No | Manual review | Keep raw cert | Excluded from public | `AWAITING_APPROVAL` flag | Owner edits JSON metadata | Schema valid & `verified` |
| 8 | **Corrupt PDF input** | `pypdf`/Tesseract exception | Quarantine file, mark `needs_review` | No | Manual replace | Skip file | Excluded | Issue/log alert | Owner uploads valid PDF | Clean extraction |
| 9 | **Invalid JSON in `career-vault`** | JSON Schema validation error | Halt `Job 5` immediately | No | Fix required | Preserve prior commit | **Blocked** | Workflow failure alert | Fix JSON or `git revert` | Schema suite passes |
| 10 | **Missing private repo access** | HTTP `404/401` on `node_id` | Mark `archived_or_missing` | Yes | 1 retry | Retain history | Removed from new candidates | Log warning | Re-grant token or confirm archive | Repo readable or archived |
| 11 | **Repo visibility change (`public`→`private`)** | `visibility == private` | Downgrade to `PRIVATE` | No | Immediate | Update `Repository` | Removed from next public release | Log info | Re-render & publish | Absent from public diff |
| 12 | **Portfolio build failure** | `Job 7` non-zero exit | Halt before `Job 8/9` | Yes | 1 retry | No repo mutation | **Blocked** | Workflow failure alert | Inspect build log & fix | Clean site build |
| 13 | **CV rendering failure** | Typst / `python-docx` error | Halt `Job 6` | Yes | 1 retry | No repo mutation | **Blocked** | Workflow failure alert | Fix template/escaping | `pypdf` + `docx` pass |
| 14 | **CV page overflow** | `pypdf` page count > budget | Auto-trim lowest-ranked optional bullets | Yes | Max 3 trim passes | Keep full `CareerProfile` | Adjusted CV only | Log info | Re-render & re-check | Page count $\le$ budget |
| 15 | **Website deployment failure** | `Job 9` push/deploy error | Transition $\rightarrow$ `ROLLING_BACK` | Yes | 1 retry then rollback | Keep `pending_candidate_release` | Restored to prior | Alert owner | `Job 11` restores prior SHA | Live HTTP `200` |
| 16 | **Runner terminated during deploy** | Incomplete `Job 9` / missing `PUBLISHED` | Next run detects stale state | Yes | Resume/verify | `last_verified` unchanged | Check live vs manifest | Alert on next check | Reconcile live SHA or rollback | Live matches manifest |
| 17 | **Runner terminated after deploy** | Live updated, `Job 10` didn't commit | Next run sees live == candidate | Yes | Re-commit state | `pending_candidate_release` | Live already updated | Log warning | `Job 10` records `PUBLISHED` | State matches live |
| 18 | **Failed state persistence (`Job 10`)** | `git push` to `career-vault` fails | Retry push; else `RECOVERY_REQUIRED` | Yes | 3x pull-rebase-push | Artifact preserved | Site may be ahead | **Urgent alert** | Manual state sync | `career-vault` clean |
| 19 | **Database migration failure** | Post-migration schema fail | `git revert` `career-vault` to pre-migration SHA | No | Fix migration script | Pre-migration snapshot | **Blocked** | Workflow failure alert | Fix & re-test migration | 100% records validate |
| 20 | **Conflicting manual edits** | 3-way `A != B != C` | Halt auto-publish; `AWAITING_APPROVAL` | No | Wait for owner | Preserve `B` | **Blocked** | PR / approval request | Owner resolves diff | `B == A` or approved |
| 21 | **Duplicate scheduled runs** | GitHub Actions `concurrency` group | Queue/drop duplicate | N/A | N/A | Single writer | **None** | None | Automatic | Single `SynchronisationRun` |
| 22 | **Missed scheduled runs** | $\Delta t \ge 240\text{h}$ on next check | Trigger catch-up run | Yes | Automatic | `last_successful` intact | Delayed only | Log info | Automatic catch-up | `last_successful` updated |
| 23 | **Invalid / stale approval** | `Approval.manifest_digest != manifest` | Transition $\rightarrow$ `SUPERSEDED` | No | Re-run preview | Clear stale approval | **Blocked** | Notify owner | Approve new candidate | Digest match |
| 24 | **Accidental private data exposure** | `MOD-07` privacy gate or post-deploy check | Block `Job 9` or immediate `Job 11` rollback | No | Immediate rollback | Audit `RecoveryRecord` | Reverted immediately | **Critical alert** | Purge from public repo + rotate if needed | Live scan clean |
| 25 | **Compromised credentials** | Anomalous commits / alert | Revoke keys/tokens immediately | No | Manual | Audit Git logs | Freeze auto-publish | **Critical alert** | Rotate secrets, revert unauthorised commits | New secrets verified |
| 26 | **Corrupted backup / release snapshot** | Manifest SHA-256 mismatch | Refuse restore from bad snapshot; use prior Git tag | No | Step back 1 release | Keep Git history | Prior good release | **Critical alert** | Restore from `N-1` Git SHA | SHA-256 + live `200` |
| 27 | **Model regression** | Offline eval fails or high churn | Reject candidate `ModelVersion` | No | Keep deterministic | `rolled_back` status | **None** | Log warning | Revert to deterministic baseline | Eval metrics pass |
| 28 | **Unavailable hosting provider** | `VERIFYING` HTTP 5xx/timeout | Retry poll; if persistent $\rightarrow$ `RECOVERY_REQUIRED` | Yes | 5x backoff | Keep `ReleaseManifest` | Site down externally | Alert owner | Retry `VERIFYING` when host recovers | Live HTTP `200` |
| 29 | **Broken downloadable CV** | Live CV URL $\ne 200$ or SHA mismatch | Immediate `Job 11` rollback | Yes | 1 retry verify then rollback | `RecoveryRecord` | Restored to prior CV | Alert owner | Revert portfolio commit | Live CV `200` + SHA match |
| 30 | **Failed rollback** | `Job 11` push or verify fails | Transition $\rightarrow$ `RECOVERY_REQUIRED` | No | Manual only | Preserve logs | Manual intervention needed | **Critical alert** | Owner manually reverts portfolio repo | Live site + CV verified |

---

## 3. State-Machine & Authoritative Recovery Enforcement (`T-702 Part 2A` — `Prompt 015-B3`)

- `src/careeros/release/state_machine.py` enforces explicit `RecoveryVerificationContext` for **both** `ROLLING_BACK -> RESTORED` and `RECOVERY_REQUIRED -> RESTORED`: verifies prior manifest integrity, `prior_release_id`, live HTTP `200` for site and CV, `cv_live_sha256 == prior_manifest.cv_pdf_digest`, freshness window, optional restored content digest & artifact inventory, and `prior_content_still_public_authorized=True` (revoked/private prior content fails closed with `PRIOR_CONTENT_REVOKED`).
- `src/careeros/release/orchestrator.py` (`restore_from_authoritative_prior_release()`) and `src/careeros/release/persistence.py` (`AuthenticatedReleasePersistence`, `CI #99` verified `persistence.py` `94.20%`) resolve the prior working release and all expected deployment target/commit/ID/manifest/binding values strictly from `ReleaseStorage.last_verified_release_id`, reconstruct `RecoveryPayloadContext` from authoritative records and the canonical recovery event, require `PUBLISHED` state, independent `PriorContentAuthorizationProtocol`, `RecoveryVerificationEvidence`, `RecoveryVerifierProtocol`, and a signed `recovery_verification` receipt authenticated at persistence time, reject synthetic evidence when `allow_synthetic=False`, and preserve `last_verified_release_id` on failure.
- **Controller Recovery Precedence (`Prompt 016`, `T-703`):** `evaluate_pipeline_eligibility()` checks `recovery_required` / `ROLLING_BACK` / `RECOVERY_REQUIRED` **before** normal scheduling or deployment, blocking non-rollback execution (`recovery_blocks_non_rollback_execution`) and routing `DEPLOYING` lifecycles to `RESUME_DEPLOYMENT` without starting a conflicting release.
- `src/careeros/release/rollback.py` (`execute_forward_rollback()`, `finalize_rollback_recovery()`, verified synthetically in `CI #108` at `e4ee6f5`: `96.94%` branch coverage) durably persists all forward rollback intent fields (`rollback_repository`, `rollback_branch`, `rollback_base_commit_sha`, `rollback_commit_sha`, `rollback_tree_sha`, `rollback_prior_release_id`, `rollback_incident_reference`, `rollback_authorization_receipt_id`, `rollback_deleted_managed_paths`) before mutating the branch ref. `finalize_rollback_recovery()` derives expected rollback identity strictly from persisted state and requires `forward_rollback_commit_sha`/`forward_rollback_tree_sha` on `RecoveryVerificationEvidence` and its signed receipt. `Prompt 016-B1` strengthens `execute_coordinated_pipeline()` to reload persistence after `rollback_handler` returns `True` and confirm `RESTORED` state, preserved `last_verified_release_id`, and `recovery_required=False`. Real GitHub/hosting recovery remains Phase 8 work.
