# Cost Control — CareerOS (`docs/COST_CONTROL.md`)

**Authoritative For:** Zero incremental expenditure enforcement, free-tier allowances, billing safeguards, and graceful degradation.  
**Last Verified:** `2026-12-17` | **Related:** [AI_ML_STRATEGY.md](AI_ML_STRATEGY.md) | [AUTOMATION.md](AUTOMATION.md) | [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md)

---

## 1. Cost Boundary Definition (`REQ-CON-002`)

* **Zero Incremental Expenditure:** CareerOS must add **$0.00/month** in recurring software, compute, AI, or database fees.
* **Existing Hosting Distinction:** Any pre-existing website hosting or custom domain expenses maintained independently by the owner for their portfolio are **outside** CareerOS's incremental cost scope.

---

## 2. Verified Provider Allowances & Quotas (as of `2026-12-17`)

> **Policy:** Free-tier allowances and quotas can change without notice. Usage alerts are **not** guaranteed spending prevention. Do **not** presume the owner's current account settings; any external service without verified cost protection remains **disabled** until reviewed (`OQ-08`).

| Service | Official Allowance (`2026-12-17`) | Official Source | Shared Account Scope & Notes |
| :--- | :--- | :--- | :--- |
| **GitHub Actions Compute (Private Repos)** | **$12/month** compute pool (~`2,000` Linux mins at `$0.006/min`; Windows ~1.7x, macOS ~10x) | `https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions` | Pooled across **all private repos** on the owner's GitHub account. |
| **GitHub Actions Artifact Storage** | **500 MB** (GitHub Free) | `https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions` | Pooled across account/org and shared with GitHub Packages; expires up to 90 days. |
| **GitHub Actions Cache Storage** | **10 GB per repository** | `https://docs.github.com/en/actions/using-workflows/caching-dependencies-to-speed-up-workflows` | Separate from artifact storage; LRU eviction + 7-day unused eviction. |
| **Gemini API (Unpaid Tier)** | No credit card required; eligible free-tier models; strict per-project **RPM / TPM / RPD** | `https://ai.google.dev/gemini-api/docs/rate-limits` | Quotas are enforced **per Google Cloud project** (not per API key). |
| **GitHub REST / GraphQL API** | `5,000` REST req/hr; `5,000` GraphQL points/hr | `https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api` | Shared across tokens on the same user/GitHub App installation. |

---

## 3. Enforced Resource Budgets & Guardrails

| Resource | Hard Limit / Budget | Retention & Growth Control |
| :--- | :--- | :--- |
| **Workflow Duration** | Max `10 min` timeout on full run; `2 min` on daily `Job 1` check | Prevents runaway loops from draining the shared 2,000-min pool |
| **API Request & Token Budget** | Max `30` Gemini requests & `100,000` input tokens per 10-day run | `content_hash` caching skips unchanged repos; `429` triggers immediate `DeterministicProvider` |
| **Retry Limits** | Max `2` Gemini retries; max `3` GitHub API retries; max `1` build retry | Bounded exponential backoff only; no infinite retry loops |
| **Artifact Retention** | `7` days on preview/QA artifacts (`< 20 MB` per run) | Keeps pooled artifact storage well under `500 MB` |
| **Vault Storage Growth** | Raw certs $\le 20\text{ MB}$ each; release snapshots store text/PDFs only | Prevents Git repo bloat in `career-vault` |

---

## 4. Account-Level Billing Verification & Free-Tier Change Response

1. **Mandatory Pre-Enablement Check (`OQ-08`):** Before running any hosted workflow (`ci.yml`, `Job 1`, or `Job 4`), the owner must confirm:
   - GitHub account plan, current Actions usage, whether a payment method is on file, and that an enforced `$0.00` spending limit (or no-payment-method free-tier cap) blocks paid overages.
   - Standard `ubuntu-latest` runners only (no larger paid runners).
   - Google AI Studio project has **no Cloud Billing account linked** (when AI is enabled in later phases).
2. **If Free Tiers Change or Shrink:**
   - If GitHub Actions free private minutes drop: reduce Playwright runs to portfolio-change PRs only.
   - If Gemini free tier is discontinued or tightened: disable `GeminiFreeTierProvider` via config flag; CareerOS continues operating 100% deterministically at `$0`.
- **ML Training Resource Limits (`T-504`, `010-B`):** `scikit-learn` CPU-only `LogisticRegression` (`ml` optional extra) is isolated inside `python -m careeros.learning.worker` (`>= 20` adequate observations only, `max_samples` & `<= 2,000,000` byte payload limits, single-thread BLAS env vars, `20.0s` default / `<= 30.0s` max subprocess wall-clock timeout with process-group reaping, `ConvergenceWarning` rejected), recording `LearningResourceMetrics` (`cold_import_seconds`, `training_seconds`, `total_seconds`, fitting-scoped `tracemalloc` peak, Linux worker `process_peak_rss_bytes` with `rss_status="measured"|"unavailable"`, `dataset_size_bytes`, and `artifact_size_bytes`) on GitHub-hosted `ubuntu-latest` runners (`$0`, zero GPU).
- **Private Vault Qualification & Live-Init Templates (`T-801` IN PROGRESS, `docs/templates/career-vault-bootstrap.yml`, `career-vault-initialize.yml`, `career-vault-live-initialize.yml`):** Enforce `timeout-minutes: 5`, `workflow_dispatch` only (no scheduled polling), `ubuntu-latest` standard runner, hash-verified locks with zero private caches or private artifact uploads, and built-in `GITHUB_TOKEN` (zero PATs). **Zero-Cost Pre-Activation Checklist (`OQ-08`):** GitHub `$0` billing evidence dated `2026-12-27` (Pro `$0/mo`, `$18.00` Actions allowance, `$1.81` used, `$16.19` remaining, `$0.00` billable, `$0.00` budget blocking paid overages, alerts enabled) is **historical only**; before dispatching any new private workflow or activating live initialization, the owner must freshly confirm current GitHub plan, remaining allowance, paid-usage blocking, `$0` spending protection, and no unexpected charges (`LiveVaultInitializationResult.cost_verification_source` records `"owner_attestation_only"` rather than claiming an independent Billing API query; `Prompt 017-C6b` awaits `CI #145`). Gemini cost qualification remains **PENDING**; live `career-vault` initialization remains **NOT STARTED**.
