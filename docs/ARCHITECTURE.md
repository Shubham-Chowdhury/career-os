# Architecture — CareerOS (`docs/ARCHITECTURE.md`)

**Authoritative For:** 8-module modular monolith, logical CI job separation, trust boundaries, and execution lifecycle.  
**Related:** [../content.md](../content.md) | [DATA_MODEL.md](DATA_MODEL.md) | [SECURITY.md](SECURITY.md) | [AUTOMATION.md](AUTOMATION.md) | [DECISIONS.md](DECISIONS.md)

---

## 1. Architectural Style & Three-Repository Topology (`ADR-001`, `ADR-002`)

CareerOS is a **Python 3.12 Modular Monolith** (8 internal modules; no independently deployed microservices) executed on ephemeral **GitHub Actions `ubuntu-latest` runners**.

```mermaid
flowchart LR
    subgraph Local["Local Dev (Antigravity / Windows 11)"]
        W["G:\\My Drive\\ShadeProjects\\CareerOS"]
    end
    subgraph Cloud["GitHub Cloud & Isolated Runner Jobs"]
        A["Repo A: career-os (Public; originally assumed Private)"]
        B["Repo B: career-vault (Private)"]
        C["Repo C: Existing Portfolio"]
        R["GitHub Actions Isolated Jobs (1..11)"]
    end
    subgraph External["External Services"]
        GH["GitHub API"]
        GEM["Gemini Free-Tier API"]
        HOST["Existing Portfolio Hosting"]
    end
    W -->|git push| A
    R -->|reads| A
    R -->|reads/writes state| B
    R -->|content-only updates| C
    R -->|read-only discovery| GH
    R -->|PUBLIC_APPROVED only| GEM
    C -->|deploys| HOST
```

---

## 2. Eight Internal Modules & Dependency Rules

Strict **acyclic downward dependency** rule via typed dataclasses/Pydantic contracts:

```mermaid
flowchart TD
    M1["MOD-01: Data Collection Engine"] --> M2["MOD-02: Change Detection Engine"]
    M2 --> M3["MOD-03: Career Knowledge Base (JSON + Ephemeral SQLite)"]
    M3 --> M4["MOD-04: AI & ML Intelligence Engine (+ AISanitiser)"]
    M4 --> M5["MOD-05: Decision Engine"]
    M5 --> M6A["MOD-06A: CV Generator"]
    M5 --> M6B["MOD-06B: Portfolio Generator"]
    M6A --> M7["MOD-07: Quality Assurance Engine"]
    M6B --> M7
    M7 -->|All Critical Gates Pass| M8["MOD-08: Release & Recovery Manager"]
```

---

## 3. Logical Cloud Jobs & Runner Isolation (`REQ-ARC-001`)

While CareerOS is a single Python codebase, GitHub Actions separates execution into **11 logical jobs** so no single runner holds every credential:

| # | Logical Job | Purpose | Inputs | Outputs | Required Perms | Forbidden Perms | Network | Secrets | Trust Class | Failure Behaviour | Cost Note | Allowed Deps |
| :- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Controller & Scheduler** | Check 240h eligibility & lock | `execution_state.json` | `should_run`, `run_id` | `contents: read` (vault) | Write to any repo | GitHub API | `VAULT_READ_TOKEN` | Trusted | Exit non-zero; no state mutation | ~15s (`<0.1` min) | Python stdlib |
| 2 | **Read-Only Repo Collector** | Discover repos, commits, manifests | `sync_state.json` | `RawSourceBundle` artifact | `contents: read` (repos) | Write to any repo; Gemini | GitHub API | `REPO_READ_TOKEN` | Semi-trusted | Save partial state; retry next run | GraphQL batching | `httpx` |
| 3 | **Private Doc Processor** | OCR & PDF text extraction | `career-vault/certificates/raw` | `CertificateExtracts` | `contents: read` (vault) | External network; Deploy | **None (offline)** | None | Isolated-Private | Flag `needs_review`; never fail whole run | Tesseract apt pkg | `pypdf`, `pytesseract` |
| 4 | **Sanitised Inference Processor** | Optional Gemini enrichment | `PUBLIC_APPROVED` allowlist | `EnrichedProposals` | None | Repo write; Vault raw read | Gemini API | `GEMINI_API_KEY` | Isolated-External | Fallback to `DeterministicProvider` | Client token cap | `google-genai` |
| 5 | **Deterministic Decision Processor** | Score, rank, select projects | `CareerProfile`, proposals | `SelectionDecision` | None | Network; Secrets | None | None | Trusted | Abort run if weights $\ne 100\%$ | `<5s` CPU | `scikit-learn` |
| 6 | **CV Renderer** | Render PDF & DOCX CVs | `SelectionDecision`, templates | Candidate PDF & DOCX | None | External network; Deploy | None | None | Trusted | Trim page budget or abort | Typst binary cache | `typst`, `python-docx` |
| 7 | **Portfolio Builder** | Apply content patch & build site | `SelectionDecision`, Portfolio | Built site + diff | `contents: read` (portfolio) | Portfolio write | `npm` registry (cached) | None | Semi-trusted | Abort if layout/CSS touched | Cached `node_modules` | Portfolio toolchain |
| 8 | **Quality Assurance** | Schema, privacy, PDF, Playwright | Artifacts, built site | `QAReport` (pass/fail) | None | Repo write; Deploy | Localhost only | None | Trusted Gate | Block `Job 9` on any critical fail | Playwright cache | `pytest`, `playwright` |
| 9 | **Privileged Publisher** | Commit portfolio content & CV | Verified `QAReport` + digests | Live deploy + verify | `contents: write` (portfolio) | Vault raw secrets; Gemini | GitHub + Live URL | `PORTFOLIO_WRITE_TOKEN` | High-Privilege | Trigger `Job 11` on verify fail | `<1` min | `git`, `httpx` |
| 10 | **Private State Writer** | Commit `career-vault` & manifest | `release_manifest.json`, logs | Updated `career-vault` | `contents: write` (vault) | Portfolio write | GitHub API | `VAULT_WRITE_TOKEN` | High-Privilege | Retry push; mark `RECOVERY_REQUIRED` | `<15s` | `git` |
| 11 | **Recovery Worker** | Atomic rollback to verified release | `last_verified_working_release` | Restored portfolio + state | `contents: write` (port+vault) | Gemini | GitHub + Live URL | `PORTFOLIO_WRITE_TOKEN`, `VAULT_WRITE_TOKEN` | High-Privilege | Alert owner; `RECOVERY_REQUIRED` | `<1` min | `git`, `httpx` |

### Runner Sharing vs. Mandatory Isolation
* **Isolation Distinction:** CareerOS distinguishes **logical isolation** (separate workflow jobs), **credential isolation** (scoped tokens per job), **process isolation** (separate runner VMs), and **actual network isolation**. A hosted runner without write credentials is **not** automatically network-isolated. Where network restrictions are required (e.g., `Job 3`, `Job 5`, `Job 6`), an enforceable technical mechanism (such as container `--network none` or firewall rules) must be implemented and tested; until verified, network isolation is **unverified**.
* **Safe to Share:** `Job 5` (Decision), `Job 6` (CV Renderer), and `Job 8` (QA) can share a secret-free runner after inputs are verified.
* **Mandatory Isolation:** `Job 2` (untrusted external repos), `Job 3` (offline untrusted PDF/OCR), `Job 4` (holds `GEMINI_API_KEY`, sees only `PUBLIC_APPROVED` + `ai_disclosure_allowed` data), and `Job 9`/`10`/`11` (hold write/deploy credentials) MUST run in separate GitHub Actions job boundaries.

---

## 4. Execution Sequence (High-Level)

```mermaid
sequenceDiagram
    participant J1 as Job 1 (Controller)
    participant J234 as Jobs 2-4 (Collect/OCR/AI)
    participant J5678 as Jobs 5-8 (Decide/Render/QA)
    participant J910 as Jobs 9-10 (Publish/State)

    J1->>J1: Check elapsed >= 240h since last_successful_full_reconciliation
    alt Not Due & Not Manual
        J1-->>J1: Exit 0 (~15s)
    else Due or Manual
        J1->>J234: Dispatch isolated collection, offline OCR, sanitised AI
        J234->>J5678: Pass verified artifacts (SHA-256 checked)
        J5678->>J5678: Score, render CV/Portfolio, run QA gates
        alt QA Passed & mode == publish
            J5678->>J910: Deploy Portfolio + Public CV, verify live, persist state
        else QA Failed or mode == preview
            J5678->>J10: Persist AWAITING_APPROVAL or VALIDATION_FAILED state
        end
    end
```

---

## Durable Vault & GitHub Git Data Transaction (`Prompt 006`)

- **`VaultStorage` (`src/careeros/vault/store.py`):** Revision-checked persistence interface (`load_bundle`, `commit_bundle`) implemented by `InMemoryVaultStorage`, `FileVaultStorage` (for isolated Linux CI tests), and `GitHubVaultStorage` (`src/careeros/vault/github_store.py`).
- **Atomic GitHub Commit Semantics:** `GitHubVaultStorage.commit_bundle()` reads from an immutable commit SHA, detects unchanged canonical data, creates a single tree (`POST /git/trees` with `base_tree` to preserve `certificates/raw/`), creates one commit (`POST /git/commits`), and updates the branch ref with `PATCH /git/refs/heads/{branch}` (`force: false`). `409`/`422` conflicts raise `StaleRevisionError`; ambiguous network failures re-read the authoritative branch ref before deciding.
- **Orchestrator (`src/careeros/vault/orchestrator.py`):** `run_vault_collection_cycle()` loads `VaultStateBundle`, evaluates `evaluate_reconciliation_due()`, executes `GitHubCollector`, and commits updated state atomically.
- **Core QA Engine (`src/careeros/qa/`, `MOD-07`, `T-701`):** Pure, read-only, zero-network verification boundary separating untrusted candidate inputs from trusted orchestration policy (`owner_contact_policy`, mandatory release `authoritative_storage: VaultStorage`, unconditional `InventoryFreshnessPolicy`, `TrustedPortfolioContext`, `ReceiptVerifierProtocol`). `T-701` synthetic implementation and hosted verification are complete (`CI #85` at `5fa6015`: `393 passed`, `95.59%` aggregate, `browser.py` `99.26%`; Browser QA #1 verified on its original commit `15aa259`, Chromium `161.0.8219.4`, `6/6` negative controls, `synthetic`). Live production and manual review remain pending. See [QA_ENGINE.md](QA_ENGINE.md).
- **Scheduled Pipeline, Candidate Prep, Browser QA & Release Integration (`src/careeros/automation/`, `T-703`, `Prompt 016-D2a` / `016-D3`):** **Hosted synthetic verification COMPLETE (not production-qualified).** `candidate.py` (`CI #117`: `98.48%`), `browser_stage.py` (`CI #120`: `98.52%`), and `release_stage.py` (`CI #122` at `fb88e1f`: `509 passed`, `96%` overall, `95.83%` agg, `release_stage.py` `92.33%`, `persistence.py` `90.99%`; `Browser QA #4` `runs/51949334171` `SUCCESS` in `candidate_release_integration` mode, artifact `17912816404`, ZIP SHA-256 `fcabaf230a7b8cb7280786e5fc272fad0fb40d756c31e88ae88566de398486f8`) verify two-candidate preparation, hosted Playwright QA, authenticated synthetic publication, post-deployment HTTP 503 failure, and forward-only rollback. Production scheduling & publishing remain **disabled**; Phase 8 is **NOT STARTED**. See [AUTOMATION.md](AUTOMATION.md).

---

## Phase 8 Production Architecture Requirements (Documented Only — NOT STARTED)

1. **Public Application / Private Data Isolation:** Public `career-os` code must never contain personal records, private repository names/IDs, credentials, or raw private CV contents; CI logs and public artifacts must be strictly sanitized; runtime private data must never be exposed through public CI; GitHub Actions logs, artifacts, credentials, and permissions must be assessed before enabling live private data processing.
2. **Versioned CV Templates:** Separate semantic career data from visual templates; allow new CV templates (including the externally supplied owner CV reference) to be registered and validated; preserve approved content and privacy restrictions; re-run template-specific PDF/DOCX quality checks.
3. **Versioned Portfolio Data Contracts:** Keep structured content independent of frontend design (`React`, `TypeScript`, `Vite`, `Tailwind`); never overwrite animations, styling, or presentation code; detect incompatible structure changes before deployment; preserve `last_verified_release_id`.
4. **Production Readiness Gates (`T-801`–`T-802`):** `T-801` is **IN PROGRESS**: `Prompts 017-C4`–`017-C6b` (`CI #145` at `713ab58`: `596 passed`, `95.65%` agg, `live_init.py` `93.93%`) are **HOSTED SYNTHETIC CI-VERIFIED**, **Private Preparation #2 is VERIFIED**, and `Prompt 017-C6c` (mandatory `execution_context`, `expected_repo_id`, `approved_run_id`/`attempt`/`workflow_sha`, `production`-only auth, `in_progress` run check, `qualify_live_init_authorization_readonly()`, `qualify_authorization` job) is **IMPLEMENTED — AWAITING HOSTED CI #146**. Still pending before cutover: mandatory final private read-only authorization qualification, fresh deterministic plan against final activation workflow/app revision, actual private vault initialization (**NOT STARTED**) + subsequent disarming, least-privilege credential separation & provisioning (**NOT PROVISIONED**), live GraphQL `updateRefs` write-permission qualification, live GitHub collection (**NOT QUALIFIED**), fresh `OQ-08` `$0` billing recheck (`2026-12-27` historical) + Gemini cost qualification (**PENDING**), `T-802` (**NOT STARTED**), `CP-6` & `CP-7` (**PENDING**), interactive manual accessibility review, and explicit manual owner approval before every real publication. Production publishing & scheduling remain **DISABLED**.
- **Release Contracts, Authorization, Persistence, Deployment, HTTP Verification & Rollback (`src/careeros/release/`, `MOD-08`, `T-702`):** **Hosted Synthetic Implementation & Verification Complete (NOT production-qualified)** (`CI #108` at `e4ee6f5`, `runs/51383008810`: `467 passed`, `95.68%` aggregate, `rollback.py` `96.94%`, `http_verify.py` `98.22%`, `publication.py` `91.43%`, `persistence.py` `90.54%`). Production publishing remains disabled. See [DEPLOYMENT.md](DEPLOYMENT.md) and [RECOVERY.md](RECOVERY.md).
