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

## 4. Implementation Status (`T-702` — `Prompt 015-B2a`)

- **Part 1 (`CI #87`) & Part 2A (`CI #89` at `878fa46`, `CI #90` at `e3d49c5`, `runs/51076186626`):** `409 passed in 53.20s`, `96%` overall, `95.57%` aggregate protected (`approval.py` `97.44%`, `models.py` `95.11%`, `receipts.py` `91.67%`, `state_machine.py` `92.09%`, `store.py` `100.00%`).
- **Hardening Status (`Prompt 015-B2a1`, awaiting hosted `CI #92`; `CI #91` `runs/51080639130` failed 1 diagnostic test + `receipts.py` `84.55%`):**
  - **Remaining Orchestration Debt (`Prompt 015-B3`):** Reconstruct operation payload and original approval digests from authoritative persisted lifecycle/approval state, and make `event_digest` mandatory in the authoritative orchestration path.
  - **`REL-F01`** (`CORRECTED — AWAITING CI #91`): Removed optional fallback on `expected_payload_digest` in `transition_release_state()`; `auth_context` and `expected_lifecycle_revision` mandatory in authorization functions.
  - **`REL-F02`** (`CORRECTED — AWAITING CI #91`): `authorize_deployment_transition()` mandates `original_approval` and `approval_issuer_verifier`; checks required QA bindings (`source_revision`, `portfolio_content_digest`, `public_cv_pdf_digest`) and `candidate_id` in `HmacReceiptVerifierAdapter`.
  - **`REL-F03`** (`CORRECTED — AWAITING CI #91`): Removed `event.occurred_at` fallback; mandates timezone-aware `trusted_evaluation_time`, rejects future-skewed events, and propagates bounded `max_clock_skew_seconds`.
  - **`REL-F04`** (`CORRECTED — AWAITING CI #91`): `verify_designated_artifact_bytes()` always inspects actual `artifact_bytes[designated_content_path]` via `PortfolioContent.model_validate_json()` + `compute_digest()`, requires distinct safe paths, and uses `expected_content_bytes` only as an additional constraint.
  - **`REL-F07`** (`CORRECTED — AWAITING CI #91`): `HmacReceiptAuthority` requires mandatory `key_policies` (no empty-policy bypass), validates `policy.key_id` & rotation window, enforces `expires_at <= policy.not_after`, and bounds `max_lifetime_seconds` / `max_clock_skew_seconds`.
  - **`REL-F05`** (`OPEN` — `Prompt 015-B3`): Authoritative recovery context resolved from trusted storage.
  - **`REL-F06`** (`OPEN` — `Prompt 015-B3`): Cross-record release-store integrity & `PUBLISHED` `last_verified_release_id` check.
  - **`REL-F08`** (`OPEN` — `Prompt 015-B3`): Authoritative, fresh, candidate-bound deployment verification evidence on `VERIFYING -> PUBLISHED`.
- **Still Open:** Live production key provisioning, distributed GitHub-backed release store adapter, real external deployment adapter, live HTTP verification, and automated rollback execution (`T-702 Part 2B`). **Production publishing remains DISABLED (`release_ready=False`).**
