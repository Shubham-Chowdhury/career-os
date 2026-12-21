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

## 4. Implementation Status (`T-702 Part 1` — `Prompt 015-A`)

- **`src/careeros/release/` (`IMPLEMENTED — AWAITING HOSTED CI`):** Implements the 13-state `ReleaseState` lifecycle (`state_machine.py`) with duplicate-event idempotency, stale/concurrent revision rejection, monotonic UTC timestamps, explicit `ManualRecoveryContext`, and `OQ-07` manual-approval default; the 12-field `ReleaseManifestV2` (`models.py`) with `CandidateApprovalBinding` separated from mutable `DeploymentRecord`, canonical SHA-256 integrity, safe public asset path validation, and strict stage-dependent validation; and read-only `CandidatePreview` + fail-closed `ApprovalVerifierProtocol` boundary (`approval.py`).
- **Boundaries:** Digest integrity does not establish issuer authenticity. Synthetic QA and approval evidence never authorize production publication (`release_ready=False`). Durable persistence, trusted cryptographic signing, atomic deployment, live HTTP verification, and recovery execution remain pending in later `T-702` prompts.
