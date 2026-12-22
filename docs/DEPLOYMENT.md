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

## 4. Implementation Status (`T-702` — `Prompt 015-B3`)

- **Verified Baseline (`CI #92` at `35aaa64`, `runs/51082560176`, Job `157731278071`):** `SUCCESS` — `413 passed in 34.72s`, Ruff lint/format passed (`165` files), strict mypy zero issues (`165` source files), `31` locked packages verified, `96%` overall, `95.62%` aggregate protected (`approval.py` `93.56%`, `models.py` `95.11%`, `receipts.py` `100.00%`, `state_machine.py` `94.07%`, `store.py` `100.00%`).
- **Hardening Status (`Prompt 015-B3a`, `IMPLEMENTED — AWAITING HOSTED CI #94`; `CI #93` `runs/51085558395` failed solely on `store.py` mypy lines 216/238 & `verification.py` `86.34%`):**
  - **`REL-P01` (`OPEN` — `Prompt 015-B3b`):** Persist complete verified `DeploymentVerificationEvidence` and `deployment_target` on `DeploymentRecord`.
  - **`REL-P02` (`OPEN` — `Prompt 015-B3b`):** Enforce append-only lifecycle audit history against previously committed snapshots in storage adapters.
  - **`REL-P03` (`OPEN` — `Prompt 015-B3b`):** Independently authenticate recovery evidence tied to authoritative previous deployment and current privacy authorization.
  - **`REL-P04` (`OPEN` — `Prompt 015-B3b`):** Bind `commit_published_release()` to authoritative predecessor lifecycle and complete verified deployment evidence (plus deployment metadata immutability & event payload reconstruction).
  - **`REL-F05`, `REL-F06`, `REL-F08`:** Not yet production-qualified while `REL-P01`–`REL-P04` remain `OPEN`.
  - **`REL-F01`–`REL-F04`, `REL-F07`:** Verified in `CI #92` (`35aaa64`).
  - **Persisted Authorization Orchestration (`orchestrator.py`):** `IMPLEMENTED — AWAITING HOSTED CI #93` — Loads lifecycle, original approval, and receipt envelope from trusted `ReleaseStorage`, reconstructs expected approval payload digest from persisted records & audit entry, and mandates `event_digest`.
  - **`REL-F05` (`IMPLEMENTED — AWAITING HOSTED CI #93`):** `restore_from_authoritative_prior_release()` resolves prior working release strictly from `ReleaseStorage.last_verified_release_id`, enforces `PUBLISHED` state, independent `PriorContentAuthorizationProtocol`, deployment ID/commit/target match, content/artifact inventory match, and preserves `last_verified_release_id` on failure.
  - **`REL-F06` (`IMPLEMENTED — AWAITING HOSTED CI #93`):** `validate_release_audit_history()` and strengthened `validate_release_store_snapshot()` enforce contiguous sequence/revision, legal transition chain, monotonic UTC timestamps, matching `event_digest`s, cross-record binding consistency, and `PUBLISHED`-only `last_verified_release_id`. `commit_published_release()` updates `last_verified_release_id` atomically.
  - **`REL-F08` (`IMPLEMENTED — AWAITING HOSTED CI #93`):** `DeploymentVerificationEvidence` and `verify_deployment_evidence()` enforce non-circular candidate/target/commit/deploy/content/CV/inventory/freshness/verifier checks; `VERIFYING -> PUBLISHED` fails closed without authoritative verification evidence.
- **Still Open:** Live production key provisioning, distributed GitHub-backed release store adapter, real external deployment adapter, live HTTP verification, and automated rollback execution (`T-702 Part 2B`). **Production publishing remains DISABLED (`release_ready=False`).**
