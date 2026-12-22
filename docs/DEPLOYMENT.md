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

## 4. Implementation Status (`T-702` — `Prompt 015-B`)

- **Part 1 (`HOSTED CI #87 VERIFIED — SYNTHETIC` at `2de8981`, `runs/51063719636`):** `399 passed in 43.50s`, `95.66%` aggregate protected coverage (`release/approval.py` `97.30%`, `release/models.py` `96.92%`, `release/state_machine.py` `100.00%`).
- **Part 2A (`CORRECTED — AWAITING HOSTED CI #89`, `CI #88` `runs/51066549898` failed mypy + `store.py` `88.57%`):**
  1. `FIX-001`: **IMPLEMENTED** — `AWAITING_APPROVAL -> APPROVED` requires `AuthenticatedTransitionToken` issued by `authorize_approval_transition()`; `VALIDATING -> APPROVED` unconditionally blocked while `OQ-07` unresolved.
  2. `FIX-002`: **IMPLEMENTED** — `APPROVED -> DEPLOYING` requires `AuthenticatedTransitionToken` from `authorize_deployment_transition()` (simulation only; `for_production=True` fails closed with `production_publishing_disabled`).
  3. `FIX-003`: **IMPLEMENTED** — Reuses `verify_trusted_qa_report()` via `HmacReceiptAuthority` / `HmacReceiptVerifierAdapter` (domain-separated HMAC-SHA256, `hmac.compare_digest()`, injected keys, fail-closed exceptions).
  4. `FIX-004`: **IMPLEMENTED** — `verify_artifact_inventory()` rejects missing, modified, and unexpected undeclared artifacts; `validate_safe_public_asset_path()` & `validate_asset_path_map()` block traversal, encoded paths, alternate streams, repeated slashes, and case collisions.
  5. `FIX-005`: **IMPLEMENTED** — Both `ROLLING_BACK -> RESTORED` and `RECOVERY_REQUIRED -> RESTORED` require `RecoveryVerificationContext` (verified prior manifest, prior CV digest match, fresh HTTP `200`, `prior_content_still_public_authorized=True`).
  6. `FIX-006`: **IMPLEMENTED** — `processed_event_digests` distinguishes exact replay from conflicting reuse (`CONFLICTING_EVENT_REPLAY`); `_revalidate_record()` verifies `binding_digest` before every transition.
  7. `FIX-007`: **IMPLEMENTED** — Dedicated `ReleaseStorage` (`ReleaseStoreSnapshot` `1.0.0`, separate from `VaultStateBundle` `1.0.0`) with `InMemoryReleaseStorage` and `FileReleaseStorage` (single-host lockfile + atomic rename fixture; not distributed cloud locking).
- **Open Release-Security Findings (`REL-F01`–`REL-F08`, NOT yet implemented):**
  - **`REL-F01`** (Deployment receipt binding): Bind exact deployment target, expected lifecycle revision, and transition intent.
  - **`REL-F02`** (QA and approval revalidation): Independently confirm QA report digest matches approved QA digest and recheck original approval identity & revocation status.
  - **`REL-F03`** (Trusted evaluation time): Supply evaluation time from trusted orchestration, not caller-provided `event.occurred_at`.
  - **`REL-F04`** (Actual content and CV byte binding): Require independent verification of designated CV and canonical portfolio content bytes against candidate digests.
  - **`REL-F05`** (Authoritative recovery context): Independently resolve last verified working release from trusted storage and revalidate current privacy permissions.
  - **`REL-F06`** (Persistence integrity): Cross-check approvals, receipts, manifest bindings, lifecycle history, and require `last_verified_release_id` to reference a verified `PUBLISHED` lifecycle (update positive `DRAFT` fixture when hardened).
  - **`REL-F07`** (Signing key policy): Enforce minimum key length, issuer/key authorization, bounded validity periods, rotation, and safe invalid-key handling.
  - **`REL-F08`** (Publication evidence): Require authoritative, fresh, candidate-bound deployment verification evidence including managed portfolio content integrity on `VERIFYING -> PUBLISHED`.
- **Still Open:** Live production key provisioning, distributed GitHub-backed release store adapter, real external deployment adapter, live HTTP verification, and automated rollback execution (`T-702 Part 2B`). **Production publishing remains DISABLED (`release_ready=False`).**
