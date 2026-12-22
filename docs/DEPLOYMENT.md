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

## 4. Implementation Status (`T-702` — `Prompt 015-C1`)

- **Verified Baseline (`CI #97` at `a46865d`, `runs/51130359169`, Job `157899174565`):** `SUCCESS` — `428 passed in 45.46s`, Ruff lint/format passed, strict mypy passed (`170` source files), `31` locked packages, `96%` overall, `95.70%` aggregate protected (`sandbox.py` `94.92%`, `approval.py` `94.07%`, `models.py` `95.51%`, `orchestrator.py` `100%`, `receipts.py` `100%`, `state_machine.py` `98.50%`, `store.py` `90.79%`, `verification.py` `100%`). `T-702 Part 2A` is hosted synthetic CI-verified (**not production-qualified**).
- **`Prompt 015-C1` (`T-702 Part 2B` — `IMPLEMENTED — AWAITING HOSTED CI #98`):** Added `src/careeros/release/persistence.py` (`AuthenticatedReleasePersistence`) enforcing HMAC receipt authentication, key policy, issuer/purpose/release/payload bindings, expiry, trusted evaluation time, append-only history, and `for_production=True` fail-closed rejection (`PRODUCTION_PUBLISHING_DISABLED`) ahead of `ReleaseStorage.commit_snapshot()`.
- **Still Pending (`T-702 Part 2B` / `T-801`):** External deployment adapter, atomic portfolio deployment, independent live HTTP/artifact verification, authenticated rollback execution, production vault integration, and final production trust qualification. Residual Docker limitation: a daemon completing creation after the bounded reconciliation window may still require infrastructure-level recovery. **Production publishing remains DISABLED (`release_ready=False`).**
- **Hardening Status (`Prompt 015-B3b1`, `IMPLEMENTED — AWAITING HOSTED CI #96`; `CI #95` `runs/51119661991` failed on test typing, recovery matrix, & `orchestrator.py`/`state_machine.py` coverage):**
  - **`REL-P01` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** `DeploymentRecord` persists `deployment_target`, full `DeploymentVerificationEvidence`, `verification_evidence_digest`, `verifier_id`, `verification_evidence_classification`, `verification_receipt_id`, and `verified_at`; established deployment metadata is immutable; `deployment_verification` receipt purpose added; incomplete legacy publication records remain unverified.
  - **`REL-P02` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** Shared `validate_snapshot_transition()` enforced by both `InMemoryReleaseStorage` and `FileReleaseStorage`: append-only audit history, canonical `ReleaseTransitionEvent` payload embedded on `ReleaseAuditEntry` for digest recomputation, immutable bindings/receipts/approvals/manifests, monotonic timestamps, no deletion, and no arbitrary insertion of `PUBLISHED`/`RESTORED` lifecycles.
  - **`REL-P03` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** `RecoveryVerificationEvidence`, `RecoveryVerifierProtocol`, `SyntheticRecoveryVerifier`, and `RecoveryPayloadContext` enforce independently authenticated `recovery_verification` receipts on both `ROLLING_BACK -> RESTORED` and `RECOVERY_REQUIRED -> RESTORED`, resolving all expected prior release metadata strictly from `ReleaseStorage`.
  - **`REL-P04` (`IMPLEMENTED — AWAITING HOSTED CI #96`):** `publish_pending_release()` authoritatively transitions pending `VERIFYING -> PUBLISHED`, verifies historical approval/deployment audit entries, validates manifest/evidence/receipt, and atomically advances `last_verified_release_id` (idempotent on identical replay). Generic `commit_snapshot()` rejects advancing `last_verified_release_id` without a stored `VERIFYING` predecessor.
- **Residual Production Trust Boundary (`T-702 Part 2B`):** Generic release-store CAS validates structural integrity and receipt consistency, but does not independently authenticate receipt HMAC signatures. Before production qualification, the deployment adapter must enforce a trusted write boundary against caller-constructed snapshots, forged matching receipts, and unauthorized lifecycle advancement. **Production publishing remains DISABLED (`release_ready=False`).**
