# Automation & Scheduling — CareerOS (`docs/AUTOMATION.md`)

**Authoritative For:** Daily lightweight eligibility check, 240-hour elapsed-time reconciliation, concurrency, and retry orchestration.  
**Related:** [DECISIONS.md](DECISIONS.md) | [DEPLOYMENT.md](DEPLOYMENT.md) | [RECOVERY.md](RECOVERY.md)

---

## 1. Scheduling Architecture (`ADR-005`)

- **Daily Lightweight Check:** GitHub Actions `schedule` (`0 2 * * *` UTC) runs `Job 1` (Controller), reading `career-vault/state/execution_state.json`:
  $$\Delta t = t_{\text{now}} - \text{last\_successful\_full\_reconciliation}$$
  If $\Delta t < 240\text{ hours}$ and no pending retry/catch-up flag is set, `Job 1` exits `0` in ~15 seconds.
- **Manual Execution:** `workflow_dispatch` supports `mode`: `preview`, `publish`, `reconcile_only`, `approve`, or `rollback`.
- **GitHub Policy Note (verified `2026-12-17`):** GitHub disables scheduled workflows on **public** repos after 60 days of inactivity (`https://docs.github.com/en/actions/using-workflows/disabling-and-enabling-a-workflow`). CareerOS avoids artificial heartbeat commits; regular 10-day `career-vault` commits keep activity current, and `workflow_dispatch` guarantees manual recovery.

---

## 2. State Tracking & Concurrency

`execution_state.json` tracks five independent fields:
1. `last_attempted_execution`
2. `last_successful_full_reconciliation`
3. `last_successful_publication`
4. `pending_candidate_release`
5. `last_verified_working_release`

* **Concurrency:** `concurrency: { group: careeros-pipeline, cancel-in-progress: false }` prevents simultaneous scheduled and manual runs from racing.
* **Eligibility vs. Execution Semantics:** `evaluate_reconciliation_due()` determines eligibility (`A`: automatic due, `B`: manual preview permitted) purely and deterministically without executing reconciliation (`C`) or persisting checkpoints (`D`). Manual previews never advance `last_successful_full_reconciliation`.
* **Execution Identifiers:** Deterministic `run_YYYYMMDDTHHMMSSZ` IDs are for synthetic evaluation tests only; production runs must pass an explicit unique controller ID (e.g., `run_gh_<workflow_run_id>_<attempt>`).
* **Missed / Delayed Runs:** $\Delta t \ge 240\text{h}$ automatically triggers catch-up on the next daily check.
* **Release State Transitions:** Governed by the 13-state machine in [DEPLOYMENT.md](DEPLOYMENT.md).

---

## Cloud Restart, Continuation & Checkpoint Semantics (`Prompt 006`)

- **Interrupted Runner Recovery:** `CollectionContinuationState` is persisted at `state/collection_continuation.json` inside the atomic `VaultStateBundle` commit, enabling a fresh GitHub-hosted runner to resume pending discovery, head lookups, revalidation, and evidence fetches without losing work.
- **Checkpoint Invariants:** `last_successful_full_reconciliation` advances **only** when `result.complete_inventory is True` and `result.reconciliation is not None`. Partial scans, inaccessible repositories, and failed runs update `last_attempted_execution` and `state/execution_state.json` without advancing `last_successful_full_reconciliation` or altering `last_successful_publication`.

---

## Pipeline Controller, CLI & Disabled-by-Default Workflow (`Prompt 016`, `T-703`)

- **Controller (`src/careeros/automation/`):** Reuses `evaluate_reconciliation_due()` as the canonical 240-hour evaluator, separating eligibility (`evaluate_pipeline_eligibility()`), authorization/action selection (`select_permitted_action()`), and synthetic E2E demo (`run_synthetic_pipeline_demo()`, which sets `reconciliation_complete=False` and uses synthetic QA report fixture evidence rather than executing live QA gates or a full durable collection/reconciliation cycle). Pending `recovery_required`, `DEPLOYING` resumption, and `pending_continuation` take precedence over the 240-hour wait.
- **CLI Usage:** `careeros automation evaluate --mode <preview|reconcile_only|approve|publish|rollback> --now <ISO-8601-UTC> [--last-reconciled <ISO>] [--trigger <trigger>] [--run-id <id>] [--pending-continuation] [--recovery-required] [--pending-state <state>] [--has-last-verified]` (exit `0` eligible/`not_due`, `2` blocked/validation/production disabled). `careeros automation demo` runs the synthetic pipeline demo reusing real CareerOS modules.
- **GitHub Actions (`.github/workflows/pipeline.yml`):** Planned daily `cron: '0 2 * * *'` (`02:00 UTC = 07:30 AM IST`) is **disabled by default** via `vars.CAREEROS_PIPELINE_SCHEDULE_ENABLED == 'true'`. Lightweight `eligibility` job (`timeout-minutes: 2`) distinguishes `status=eligible`, `status=not_due`, `status=blocked`, and `status=failed` — exiting `2` when blocked so blocked/invalid runs never appear successful. The `execute_synthetic` job (`timeout-minutes: 10`) runs only when `status == 'eligible' && expensive == 'true'` and explicitly executes `executed_mode: "synthetic_demo"` (never live `approve`/`publish`/`rollback`). Uses SHA-pinned actions, `contents: read`, `concurrency: { group: careeros-pipeline, cancel-in-progress: false }`, and never interpolates untrusted inputs directly into shell scripts.
- **Vault-Backed Coordinator & Integrated Pipeline (`Prompt 016-B` / `016-B1`, `src/careeros/automation/pipeline.py`):** `execute_coordinated_pipeline()` loads authoritative `VaultStateBundle` and `ReleaseStoreSnapshot` state, derives continuation/recovery/pending-release flags from storage, enforces distinct `preview`/`reconcile_only`/`approve`/`publish`/`rollback` behavior, prevents overwriting nonterminal pending releases, and **reloads authoritative release persistence** after handlers succeed (`FIX-003`) to verify durable `APPROVED`, `PUBLISHED` (with `last_verified_release_id` + `deployment_verification_evidence`), or `RESTORED` (preserving prior verified release and clearing `recovery_required`) outcomes — failing closed on misleading `True` handlers. `run_integrated_synthetic_pipeline()` (`careeros automation integrated-demo`) connects real vault collection, CV/portfolio generation, optional real PDF/DOCX rendering, real `run_core_qa()` (`SEMANTIC_PREVIEW`, `release_ready=False`, `browser_qa_status="not_run"`), and a separate synthetic fixture release/rollback lifecycle (**limitation `FIX-005`:** not yet an end-to-end candidate-to-QA-to-release bound publication).
- **Authoritative Candidate Preparation (`Prompt 016-C` / `016-C1`, `src/careeros/automation/candidate.py`):** `prepare_authoritative_candidate()` runs the single authoritative chain (persisted vault -> complete reconciliation -> CV generation -> real PDF/DOCX rendering with zero placeholder fallback -> portfolio composition -> 3-way change & patch planning -> real `CV_RELEASE` `run_core_qa()` with both `InventoryCompletenessProof` and `AuthoritativeInventoryEvidence` plus `allowed_public_phones=None`, requiring all 7 core gates PASS while keeping `release_ready=False` and browser gates `NOT_RUN`) and returns a strict `VerifiedCandidateHandoff` ready for subsequent browser QA only. Legacy fixture demos (`controller.py`, `pipeline.py` Stage 4) remain explicitly fixture-only. No deployment, receipts, or publication occur here.
- **Candidate-Bound Browser QA (`Prompt 016-D1` / `016-D1a1`, `src/careeros/automation/browser_stage.py`):** Independently validates `AuthoritativeCandidatePreparationResult` and persisted vault/artifact digests, serves escaped real candidate HTML, canonical JSON, and exact PDF bytes over loopback (rejecting private probes with `404`), independently reconstructs canonical HTML/JSON digests (blocking coordinated expected/observed forgery), enforces required `screenshot_dir` with strict viewport-matrix and symlink/path-traversal validation, and produces a **new** complete synthetic `QAReport` (all 10 gates `PASS`, `release_ready=True`, `evidence_classification="synthetic"`) while leaving the original core report untouched at `release_ready=False`. Verified in `CI #120` (`938f118`: `504 passed`, `95.90%` agg, `browser_stage.py` `98.52%`) and `Browser QA #2` (`runs/51941929438`, artifact `17910046390`, archive SHA-256 `67c9776b232361df523d4448762f76103e6f9f43e521a93d29f787cf01b685a4`). Manual accessibility review remains pending.
- **Authenticated Candidate-to-Release & Rollback (`Prompt 016-D2` / `016-D2a`, `src/careeros/automation/release_stage.py`, `AWAITING HOSTED CI #122`):** Connects genuine candidate preparation and reconstructed `finalize_candidate_browser_qa()` output to deterministic `cand_<16hex> -> rel_<16hex>` identity binding, authenticated synthetic QA execution receipt, explicit synthetic owner approval, `AuthenticatedReleasePersistence` (explicitly initialized at revision `0` via `FileReleaseStorage.initialize()` with immutable `expected_issuers_by_purpose` policy), `DRAFT -> VALIDATING -> AWAITING_APPROVAL`, native Git preparation binding via `authorize_deployment_transition(..., native_preparation_digest=...)`, `MockGitHubNativeTransport` exact-CAS deployment, byte-level HTTP verification backed by actual landed mock commit bytes (`NativeCommitHttpTransport`) with `require_release_identity_header=True`, atomic `PUBLISHED` finalization, and a second candidate (rebuilt with `with_updated_manifest(...)` and fresh `PUBLIC_PORTFOLIO` + `PUBLIC_CV` approvals) with controlled post-deployment HTTP failure triggering forward-only `RESTORED` rollback preserving unrelated presentation files and `last_verified_release_id`. Hosted `browser-qa.yml` adds manually dispatched `mode=candidate_release_integration` (wait for `CI #122` first).
- **Phase 8 Activation (Deferred / NOT STARTED):** Do not set `CAREEROS_PIPELINE_SCHEDULE_ENABLED` or enable production publishing until Phase 8 completes live vault/portfolio/credential wiring and owner sign-off.
