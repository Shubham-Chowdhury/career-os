# Deployment & Release Lifecycle — CareerOS (`docs/DEPLOYMENT.md`)

**Authoritative For:** Formal 13-state release lifecycle, release manifest contract, race/partial-publish prevention, and live verification (`MOD-08`).  
**Related:** [AUTOMATION.md](AUTOMATION.md) | [RECOVERY.md](RECOVERY.md) | [PORTFOLIO_INTEGRATION.md](PORTFOLIO_INTEGRATION.md)

---

## 1. Formal Release State Machine (13 States)

```mermaid
stateDiagram-v2
    [*] --> DRAFT
    DRAFT --> VALIDATING : Artifacts & manifest built
    VALIDATING --> VALIDATION_FAILED : MOD-07 gate fails
    VALIDATING --> AWAITING_APPROVAL : QA passed (preview/conflict)
    VALIDATING --> APPROVED : QA passed (auto-publish authorised)
    AWAITING_APPROVAL --> APPROVED : Owner approves exact digest
    AWAITING_APPROVAL --> REJECTED : Owner rejects
    AWAITING_APPROVAL --> SUPERSEDED : Newer run or source change
    APPROVED --> DEPLOYING : Job 9 acquires lock
    APPROVED --> SUPERSEDED : Source changed before deploy
    DEPLOYING --> VERIFYING : Git push / host trigger ok
    DEPLOYING --> ROLLING_BACK : Deploy error
    VERIFYING --> PUBLISHED : Live site + CV verified 200
    VERIFYING --> ROLLING_BACK : Live check fails
    ROLLING_BACK --> RESTORED : Revert verified live
    ROLLING_BACK --> RECOVERY_REQUIRED : Rollback failed
    RECOVERY_REQUIRED --> RESTORED : Manual restore verified
    VALIDATION_FAILED --> [*]
    REJECTED --> [*]
    SUPERSEDED --> [*]
    PUBLISHED --> [*]
    RESTORED --> [*]
```

| State | Permitted Next | Component | Preconditions | Persisted Info | Retry Policy | Failure Behaviour | Approval | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `DRAFT` | `VALIDATING` | `MOD-06` | `SelectionDecision` ready | `release_id`, input digest | Re-run safe | Abort run | None | Re-run pipeline |
| `VALIDATING` | `VALIDATION_FAILED`, `AWAITING_APPROVAL`, `APPROVED` | `MOD-07` (`Job 8`) | Candidate PDF/DOCX/site built | `validation_results` | No auto-retry on fail | $\rightarrow$ `VALIDATION_FAILED` | None | Fix input/template |
| `VALIDATION_FAILED` | Terminal (new `DRAFT`) | `MOD-07` | Critical gate failed | Failure report in `career-vault` | Manual/next cycle | Block `Job 9` | None | Inspect QA log |
| `AWAITING_APPROVAL` | `APPROVED`, `REJECTED`, `SUPERSEDED` | `MOD-08` (`Job 10`) | QA passed; preview stored | `pending_candidate_release` | Wait for owner | Expire $\rightarrow$ `SUPERSEDED` | Owner required | Re-generate if stale |
| `APPROVED` | `DEPLOYING`, `SUPERSEDED` | `MOD-08` | Digest matches `Approval` | `approval_id`, `manifest_digest` | Max 2 deploy attempts | $\rightarrow$ `RECOVERY_REQUIRED` | Verified | Re-validate if source changed |
| `DEPLOYING` | `VERIFYING`, `ROLLING_BACK` | `MOD-08` (`Job 9`) | Concurrency lock held | `deployment_id`, target SHA | 1 transient retry | $\rightarrow$ `ROLLING_BACK` | Verified | Revert commit |
| `VERIFYING` | `PUBLISHED`, `ROLLING_BACK` | `MOD-08` (`Job 9`) | Host deploy settled | `live_verification` evidence | Poll 5x w/ backoff | $\rightarrow$ `ROLLING_BACK` | Verified | Automatic rollback |
| `PUBLISHED` | Terminal (until next cycle) | `MOD-08` (`Job 10`) | Live site + CV HTTP `200` | `last_verified_working_release` | N/A | N/A | Verified | Manual rollback if needed |
| `REJECTED` | Terminal | `MOD-08` | Owner rejected | `Approval` (`rejected`) | N/A | Clear pending | Owner | Next cycle |
| `ROLLING_BACK` | `RESTORED`, `RECOVERY_REQUIRED` | `Job 11` | `last_verified_working_release` exists | `RecoveryRecord` | Max 2 revert retries | $\rightarrow$ `RECOVERY_REQUIRED` | Auto/Owner | Manual intervention |
| `RESTORED` | Terminal | `Job 11` | Live check matches prior release | `restored_release_id` | N/A | N/A | Auto/Owner | Audit incident |
| `RECOVERY_REQUIRED` | `RESTORED` (manual) | Owner + `Job 11` | Automated recovery failed | Incident log | Manual only | Halt all auto-publishes | Owner | Manual Git restore |
| `SUPERSEDED` | Terminal | `MOD-08` | Newer source/run invalidated | `superseded_by` ID | N/A | N/A | None | Use newer release |

---

## 2. Release Manifest Contract (12 Required Fields)

Stored at `career-vault/releases/<release_id>/release_manifest.json`:
1. `release_id` (`rel_<utc_ts>`)
2. `previous_release_id`
3. `input_snapshot_digest` (`sha256` of `career-vault` input state)
4. `expected_portfolio_revision` (Git SHA of portfolio `HEAD` before deploy)
5. `approved_content_digest` (`sha256` of portfolio content patch)
6. `cv_pdf_digest` (`sha256` of public CV PDF)
7. `public_asset_digests` (`dict[path, sha256]`)
8. `rendering_tool_versions` (`python`, `typst`, `python-docx`, `playwright`)
9. `approval_identity_or_policy` (`owner_manual:<id>` or `auto_policy:<rule>`)
10. `validation_results` (per-gate `MOD-07` summary)
11. `deployment_identifier` (portfolio commit SHA / hosting deploy ID)
12. `live_verification_evidence` (`timestamp`, `site_http_status`, `cv_http_status`, `cv_live_sha256`)

---

## 3. Publication Safety Guarantees & Non-Atomic Hosting Caveat

* **Preventing Duplicate Deployment:** GitHub Actions `concurrency` lock + checking `release_id` not already in `PUBLISHED` state.
* **Preventing Stale Approvals & Source-Change Races:** `Approval.manifest_digest` must equal current `ReleaseManifest` digest, and portfolio `HEAD` must equal `expected_portfolio_revision`; otherwise transition to `SUPERSEDED`.
* **Preventing Incorrect Success Records & Timeout Re-runs:** `PUBLISHED` is written to `Job 10` **only after** `VERIFYING` confirms live HTTP `200` and matching `cv_live_sha256`. Timeouts preserve `pending_candidate_release` so retries resume `DEPLOYING` without regenerating AI/CVs.
* **Preventing Restoration of Withdrawn Private Data:** Rollback restores from `career-vault/releases/<id>/` snapshots that already passed `MOD-07` `PUBLIC_APPROVED` filtering, and re-runs `MOD-07` privacy scan on the revert diff.
* **Non-Atomic Hosting Caveat:** Because third-party static hosts (GitHub Pages/Vercel/Cloudflare) may not guarantee atomic multi-file deployment across repositories, CareerOS **must verify** the target hosting provider's capabilities before enabling automated deployment. An unsupported deployment model must use a versioned release strategy (e.g., single-commit Git release + `VERIFYING` live check + `ROLLING_BACK` revert) or remain blocked.

---

## 4. Implementation Status (`T-702` — `Prompt 015-C2`)

- **Verified Baselines:** `CI #97` (`a46865d`, `428 passed`, `95.70%` agg), `CI #98` (`43427ef`, `432 passed`, `95.71%` agg), and `CI #99` (`49831ca`, `runs/51134293928`, Job `157912965421`: `SUCCESS`, `432 passed in 52.32s`, Ruff lint/format passed, strict mypy `172` files, `31` locked packages, `96%` overall, `95.68%` aggregate protected, `persistence.py` `94.20%`).
- **`Prompt 015-C2` (`T-702 Part 2B` — `IMPLEMENTED — AWAITING HOSTED CI #100`):** Added `src/careeros/release/deployment.py` with `DeploymentTargetConfig`, `DeploymentPlan`, `DeploymentExecutionResult`, `DeploymentTransportProtocol`, `SyntheticGitDeploymentTransport`, `DisabledProductionDeploymentTransport`, `build_deployment_plan()`, and `execute_atomic_deployment()`. Persists `DEPLOYING` through `AuthenticatedReleasePersistence` before external write, reconciles ambiguous timeouts without duplicate commits, persists `VERIFYING` (never `PUBLISHED`), preserves unrelated files, and keeps `hosting_atomicity_verified=False` (an atomic Git commit does not guarantee atomic hosting deployment).
- **Still Pending (`T-702 Part 2B` / `T-801`):** External deployment adapter, atomic portfolio deployment, independent live HTTP/artifact verification, authenticated rollback execution, production vault integration, and final production trust qualification. Residual Docker limitation: a daemon completing creation after the bounded reconciliation window may still require infrastructure-level recovery. **Production publishing remains DISABLED (`release_ready=False`).**
- **Hardening Status (`Prompt 015-B3b1`, `IMPLEMENTED — AWAITING HOSTED CI #96`; `CI #95` `runs/51119661991` failed on test typing, recovery matrix, & `orchestrator.py`/`state_machine.py` coverage):**
  - **`REL-P01` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** `DeploymentRecord` persists `deployment_target`, full `DeploymentVerificationEvidence`, `verification_evidence_digest`, `verifier_id`, `verification_evidence_classification`, `verification_receipt_id`, and `verified_at`; established deployment metadata is immutable; `deployment_verification` receipt purpose added; incomplete legacy publication records remain unverified.
  - **`REL-P02` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** Shared `validate_snapshot_transition()` enforced by both `InMemoryReleaseStorage` and `FileReleaseStorage`: append-only audit history, canonical `ReleaseTransitionEvent` payload embedded on `ReleaseAuditEntry` for digest recomputation, immutable bindings/receipts/approvals/manifests, monotonic timestamps, no deletion, and no arbitrary insertion of `PUBLISHED`/`RESTORED` lifecycles.
  - **`REL-P03` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** `RecoveryVerificationEvidence`, `RecoveryVerifierProtocol`, `SyntheticRecoveryVerifier`, and `RecoveryPayloadContext` enforce independently authenticated `recovery_verification` receipts on both `ROLLING_BACK -> RESTORED` and `RECOVERY_REQUIRED -> RESTORED`, resolving all expected prior release metadata strictly from `ReleaseStorage`.
  - **`REL-P04` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** `publish_pending_release()` authoritatively transitions pending `VERIFYING -> PUBLISHED`, verifies historical approval/deployment audit entries, validates manifest/evidence/receipt, and atomically advances `last_verified_release_id` (idempotent on identical replay). Generic `commit_snapshot()` rejects advancing `last_verified_release_id` without a stored `VERIFYING` predecessor.
- **HTTP Verification, Publication & Forward Rollback Identity (`T-702 Part 2B`, `CI #108` at `e4ee6f5` & `Prompt 016-D2a`, `CI #122` at `fb88e1f` / `Browser QA #4` `runs/51949334171`):** Hosted synthetic verification complete (`CI #122`: `509 passed`, `95.83%` aggregate, `release_stage.py` `92.33%`, `persistence.py` `90.99%`; `Browser QA #4` `candidate_release_integration` `SUCCESS`, artifact `17912816404`, ZIP SHA-256 `fcabaf230a7b8cb7280786e5fc272fad0fb40d756c31e88ae88566de398486f8`). Confirmed owner policy (`OQ-07`): **manual approval is mandatory before every publication** (no automatic low-risk publishing is authorized). `T-801 Part 1` (`CI #127`) & `Part 2` (`CI #129`, `014db66`) are hosted synthetic CI-verified; `Prompt 017-C` (`AWAITING CI #130`) prepares read-only private vault qualification (`qualify_private_vault_readonly()` + pinned `docs/templates/career-vault-bootstrap.yml`). Real `career-vault` runtime initialization, `OQ-08` billing verification, GitHub/hosting integration, real portfolio adapter/CV template integration, and interactive manual accessibility review remain pending. **Production publishing remains DISABLED.**

---

## 5. Owner Live Initialization Runbook (`T-801` IN PROGRESS — Steps 3–11 Future Only)

- **Hosted & Actual Baselines:** `Prompts 017-C4`–`017-C6b` (`CI #145` at `713ab58`: `596 passed`, `95.65%` agg, `live_init.py` `93.93%`) are **HOSTED SYNTHETIC CI-VERIFIED**; **Private Preparation #2 is VERIFIED** (`rev=0`, `6` files, `5` non-secret auth vars configured, zero mutations, historical only); `Prompt 017-C6c` (mandatory `execution_context`, `expected_repo_id`, `approved_run_id`/`attempt`/`workflow_sha`, `production`-only auth, `in_progress` run check, `qualify_live_init_authorization_readonly()`, `qualify_authorization` job) is **IMPLEMENTED — AWAITING HOSTED CI #146**.
- **11-Step Pre-Activation, One-Time Initialization & Disarming Sequence:** (1) Public `CI #146` verifies `017-C6c`; (2) Independent review of implementation, provider contract, & blockers; (3) Freshly verify GitHub `$0` billing, allowance & paid-usage blocking (`cost_verification_source="owner_attestation_only"`); (4) Install reviewed private workflow (`vault-live-initialize.yml` with `if: false` removed, `LIVE_VAULT_INIT_ENABLED: "true"`, and minimum `contents: write` + `actions: read` scoped ONLY to `live_initialize`; `prepare_plan` remains `contents: read` and `qualify_authorization` remains `contents: read` + `actions: read`); (5) Run `prepare_plan` and `qualify_authorization` with fixed `fixed_init_timestamp` and `fixed_init_run_id` against the final post-workflow-install private `HEAD` (previously generated plans cannot authorize changed workflow or app revisions); (6) Present immutable target, app SHA, frozen `plan_digest` & validity window to owner; (7) Owner approves exact frozen plan; (8) Confirm private workflow SHA & `TRUSTED_EXPECTED_WORKFLOW_SHA` match; (9) Owner performs first manual dispatch; (10) Independently verify all 6 state files & history; (11) Disarm `live_initialize` (`if: false`, `LIVE_VAULT_INIT_ENABLED: "false"`, remove `contents: write`) immediately after confirmed readback, with scheduling & publishing still **DISABLED**.
- **Statuses:** `T-801` `IN PROGRESS`, actual private vault initialization `NOT STARTED`, live collector credentials `NOT PROVISIONED`, live GitHub collection `NOT QUALIFIED`, `T-802` `NOT STARTED`, `CP-6`/`CP-7` `PENDING`, Gemini cost qualification `PENDING`, production scheduling & publishing `DISABLED`.
