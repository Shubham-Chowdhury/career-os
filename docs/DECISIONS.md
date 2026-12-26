# Architecture Decision Records — CareerOS (`docs/DECISIONS.md`)

**Authoritative For:** Major architectural, infrastructure, and technology decisions.  
**Last Updated:** 2026-12-17

---

### `ADR-001` — Modular Monolith on Ephemeral GitHub Actions Runners
* **Context:** CareerOS requires zero recurring cost, zero laptop dependency, and cloud-only execution.
* **Alternatives Considered:** (a) Always-on FastAPI + PostgreSQL + Redis/Celery on cloud VMs; (b) Serverless microservices (AWS Lambda + DynamoDB); (c) Python modular monolith on GitHub Actions Linux runners.
* **Selected Approach:** Python 3.12 modular monolith (8 internal modules) executed on `ubuntu-latest` GitHub Actions runners.
* **Technical Justification:** Eliminates server ops, idle billing, and distributed-system failure modes while fitting comfortably within GitHub Free compute allowances.
* **Consequences:** All state must be persisted to Git (`career-vault`) between runs; execution must be idempotent.
* **Reconsideration:** If execution frequency shifts from 10-day batching to real-time sub-second webhooks.

### `ADR-002` — Three-Repository Separation (`career-os`, `career-vault`, `portfolio`)
* **Context:** Application logic, private personal data/certificates, and public website code have different security and lifecycle boundaries.
* **Alternatives Considered:** Single monorepo vs. three logical repositories.
* **Selected Approach:** `career-os` (confirmed **Public** by owner; originally assumed private in Phase 1), `career-vault` (**Private** personal data), and existing portfolio repo (website). Public `career-os` must never contain personal records, private repo IDs, credentials, or raw private CI artifacts.
* **Technical Justification:** Prevents accidental leakage of private certificates/PII into public website history or application code.
* **Consequences:** Requires cross-repo GitHub App / fine-grained PAT permissions in CI.
* **Reconsideration:** Never merge `career-vault` into a public repository.

### `ADR-003` — Versioned JSON in Git + Ephemeral SQLite in CI
* **Context:** Need structured storage with full audit history and relational querying at $0 cost.
* **Alternatives Considered:** Hosted Supabase/Neon Postgres vs. Git-versioned JSON + ephemeral SQLite.
* **Selected Approach:** Canonical JSON files in `career-vault` loaded into ephemeral SQLite during CI runs.
* **Technical Justification:** Zero recurring cost, native Git diffs/rollbacks, no cold-start or free-tier DB pause issues.
* **Consequences:** Write concurrency is managed by GitHub Actions concurrency groups.
* **Reconsideration:** If profile size exceeds ~100 MB of structured JSON.

### `ADR-004` — Eligible Gemini Free-Tier API with Deterministic Fallback
* **Context:** AI enhances project understanding and writing, but free-tier quotas (RPM/TPM/RPD) are strict and can change.
* **Alternatives Considered:** Paid OpenAI/Anthropic APIs; local LLM inference; Gemini free-tier + deterministic fallback.
* **Selected Approach:** Provider-independent interface preferring eligible Gemini free-tier models, falling back to deterministic rules/templates.
* **Technical Justification:** Guarantees $0 cost and 100% pipeline availability even during `429` rate limits.
* **Consequences:** PII must be stripped from prompts due to free-tier data usage terms.
* **Reconsideration:** If owner explicitly authorises a paid, zero-data-retention API tier.

### `ADR-005` — Daily Lightweight Check + 240-Hour Elapsed-Time Reconciliation
* **Context:** Standard cron expressions (e.g., `0 0 */10 * *`) drift across month boundaries (running on 1st, 11th, 21st, 31st).
* **Alternatives Considered:** Calendar-day cron; Antigravity desktop scheduler; daily CI check comparing `now - last_successful_full_reconciliation >= 240h`.
* **Selected Approach:** Daily lightweight GitHub Actions schedule checking elapsed hours in `execution_state.json`, plus `workflow_dispatch`.
* **Technical Justification:** True 240-hour cadence, handles missed/delayed runs, no heartbeat commits, ~15s no-op cost on non-due days.
* **Consequences:** Relies on GitHub Actions `schedule` availability (with manual `workflow_dispatch` fallback).
* **Reconsideration:** If GitHub changes free-tier cron policies on private repos.

### `ADR-006` — Typst (Primary Evaluation) + `python-docx` for CV Generation
* **Context:** Need deterministic, ATS-friendly, publication-grade PDF and DOCX CVs on Linux CI.
* **Alternatives Considered:** LaTeX (heavy ~2–4 GB TeXLive image), WeasyPrint (HTML/CSS), Typst (fast single binary).
* **Selected Approach:** Evaluate **Typst** as primary PDF renderer (with LaTeX/WeasyPrint fallback if needed) and `python-docx` for DOCX.
* **Technical Justification:** Typst compiles in milliseconds from a single lightweight binary, avoiding multi-GB TeXLive downloads on CI runners.
* **Consequences:** Requires deterministic Typst template authoring and `pypdf` text-extraction verification.
* **Reconsideration:** If an existing owner CV template strictly requires LaTeX.

### `ADR-007` — REST-First GitHub Collector (`MOD-01`) with Stdlib HTTPS Transport
* **Context:** `MOD-01` needs reliable, auditable repository discovery, immutable-SHA content retrieval, and bounded rate-limit handling with minimal dependencies.
* **Alternatives Considered:** (a) GraphQL-first + `httpx`/`PyGithub`; (b) REST-first using Python 3.12 stdlib `urllib.request` + `ssl`.
* **Selected Approach:** REST-first collector (`src/careeros/collectors/`) over stdlib HTTPS transport with same-origin redirect enforcement, leaving GraphQL batching as a future optimisation.
* **Technical Justification:** Zero new runtime/locked dependencies, full control over redirect/TLS/byte-size limits, and direct compatibility with immutable `?ref=<sha>` content endpoints.
* **Consequences:** Uses 1–N REST calls per changed repo; bounded by `max_requests` and `MOD-02` `plan_content_fetch()`.
* **Reconsideration:** If monitored repository count grows large enough to warrant GraphQL head-SHA batching.
