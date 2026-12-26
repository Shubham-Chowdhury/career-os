<div align="center">

# CareerOS

### Cloud-Native, Privacy-by-Default AI Career Intelligence & Profile Management Platform

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-E92063?style=for-the-badge&logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-CPU_ML-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Playwright](https://img.shields.io/badge/Playwright-Visual_QA-2EAD33?style=for-the-badge&logo=playwright&logoColor=white)](https://playwright.dev/)
[![Ruff & Mypy](https://img.shields.io/badge/Ruff_+_Mypy-Strict-000000?style=for-the-badge&logo=ruff&logoColor=white)](pyproject.toml)
[![CI Tests](https://img.shields.io/badge/Pytest-509%20Passed%20·%2096%25%20Cov-22C55E?style=for-the-badge)](tests)

*Automates GitHub project discovery, certificate OCR ingestion, 9-dimensional project ranking, ATS-friendly PDF/DOCX CV generation, and design-preserving portfolio updates at **$0 recurring operating cost**.*

[Architecture](#architecture) · [Core Engines](#core-engines) · [Quick Start](#quick-start) · [Verification](#verification) · [Documentation](#documentation-index)

</div>

---

> **Current Status:** Phases 2–5, `T-601` (`CI #59`), `T-602` (`CI #66`), `T-701` (`CI #85`), `T-702` (`CI #108`: `467 passed`), `T-703` (`CI #122` at `fb88e1f`: `509 passed`, `96%` overall, `95.83%` agg; `Browser QA #4` `runs/51949334171` `SUCCESS`), and `T-801` live-init engine (`CI #142` at `13f599b`: `585 passed`, `95.73%` agg, `cas.py` `100.00%`, `live_init.py` `99.15%`, `store.py` `99.47%`) are **Hosted Synthetic CI-Verified (not production write-qualified)**. **Private vault read-only pre-activation qualification is ACTUAL READ-ONLY QUALIFIED** (`qualified_uninitialized`, `mutated=false`); `Prompt 017-C6` (deterministic frozen-plan workflow orchestration `run_live_init_prepare_from_env()` / `run_live_init_execute_from_env()`, hardened platform authorization, completed disabled `career-vault-live-initialize.yml`) is **implemented and awaiting `CI #143`**. `T-801` is **IN PROGRESS**: actual private vault initialization is **NOT STARTED**, live collector credentials are **NOT PROVISIONED**, and live GitHub collection is **NOT QUALIFIED**. `OQ-08` GitHub `$0` billing was verified `2026-12-27` (historical only; fresh owner recheck required before activation; Gemini cost qualification remains **PENDING**). `CP-6`, `CP-7`, interactive manual accessibility review, and `T-802` remain **PENDING / NOT STARTED**. **Production scheduling & publishing are DISABLED.** Zero modifications have been made to the live Portfolio.

---

## About

**CareerOS** automates the end-to-end lifecycle of keeping a developer's professional profile accurate, evidence-backed, and synchronized—without sacrificing privacy, deterministic reliability, or existing site design:

- **Discover & Analyse:** Monitors authorized public and private GitHub repositories, commits, dependencies, and READMEs with incremental hashing.
- **Ingest Credentials:** Processes certificates from a private `career-vault` repository via isolated OCR and PDF parsing (`Dockerfile.cert-worker`).
- **Evaluate & Rank:** Scores projects across nine weighted dimensions (`100%` total) with a `5`-percentage-point replacement threshold, CPU preference learning (`LogisticRegression`), deterministic fallbacks, and eligible Gemini free-tier AI assistance.
- **Generate & Preserve:** Renders ATS-friendly PDF (Typst) and DOCX (`python-docx`) CVs and updates an existing portfolio's structured content without altering its visual layout.
- **Verify & Release:** Enforces strict QA gates (schema, privacy/PII, grounding/hallucination, PDF/DOCX, Playwright) and supports atomic releases, previews, and forward-only rollback every **240 elapsed hours** (10 days) or via manual dispatch.

---

## Architecture

CareerOS runs as a **Python 3.12 modular monolith** on ephemeral **GitHub Actions Linux runners**, backed by three logical repositories:

```mermaid
flowchart LR
    GH["GitHub Collectors &<br/>Career Vault (OCR)"] --> INT["Intelligence &<br/>9-D Ranking + CPU ML"]
    INT --> GEN["Typst PDF / DOCX CV &<br/>Portfolio Content Adapter"]
    GEN --> QA["MOD-07 QA Gates<br/>(Privacy · Grounding · Playwright)"]
    QA --> REL["Release State Machine<br/>(Preview · Approve · Rollback)"]
```

1. **`career-os`** *(Public)*: Application source code (`src/careeros/`), Pydantic v2 schemas, Typst templates, QA suites, and workflows (no personal records or secrets; originally assumed private in Phase 1, confirmed public by owner).
2. **`career-vault`** *(Private)*: Canonical JSON career knowledge base, certificates, preferences, and release history.
3. **Existing Portfolio** *(Owner's repo)*: Existing website implementation + content-only adapter + downloadable public CV.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full module boundaries and deployment topology.

---

## Core Engines

| Module | Responsibility | Key Stack |
| :--- | :--- | :--- |
| **Collectors & Vault** | GitHub API discovery, incremental hashing, PII-safe state storage | Python 3.12, Pydantic v2, SQLite |
| **Certificate Engine** | Isolated OCR worker, field extraction, confidence & expiry tracking | Docker, `pypdf`, Pillow |
| **Intelligence & Ranking** | Grounded Gemini free-tier contracts, deterministic fallbacks, 9-D scoring | Gemini API, `scikit-learn` |
| **Preference Learning** | Leakage-safe historical feedback dataset, CPU `LogisticRegression` | `scikit-learn`, JSON artifacts |
| **CV Engine** | Tailored project/skill selection, Typst PDF & `python-docx` rendering, ATS check | Typst, `python-docx`, `pypdf` |
| **Portfolio Integration** | Content-only discovery & patching with zero visual design drift | Content adapter contracts |
| **QA Engine (`MOD-07`)** | Privacy/PII scan, hallucination grounding, artifact & Playwright checks | Pytest, Playwright (`browser_qa/`) |
| **Release Orchestrator** | Atomic state machine, preview verification, authenticated publish & rollback | GitHub Actions, HTTP verifier |
| **Pipeline Integration** | Authoritative vault -> CV render -> portfolio -> `CV_RELEASE` core QA -> candidate-bound browser QA -> release & rollback (`automation/candidate.py`, `browser_stage.py`, `release_stage.py`) | `CI #122` & `Browser QA #4` Synthetic-Verified; Phase 8 Pending |

---

## Quick Start

### Prerequisites
- **Python 3.12+**
- **Node.js 20+** *(optional, for `browser_qa/` Playwright visual verification)*

```powershell
# 1. Clone & create virtual environment
git clone https://github.com/Shubham-Chowdhury/career-os.git
cd career-os

py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements-ci.lock
pip install -e ".[dev,ml]"
```

### Run CLI

```powershell
careeros --help
```

---

## Verification

```powershell
# Run full test suite with branch coverage
.\.venv\Scripts\pytest -q

# Lint & strict static type checking
.\.venv\Scripts\ruff check src tests
.\.venv\Scripts\mypy src
```

---

## Documentation Index

<details>
<summary><strong>Full Specification, Architecture & Engineering Docs (25 Files)</strong></summary>

| Document | Purpose |
| :--- | :--- |
| [AGENTS.md](AGENTS.md) | Permanent rules for Antigravity and coding agents (storage, PowerShell, security, review gates) |
| [content.md](content.md) | Master product specification, requirements, user journeys, and production definition |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Persistent implementation ledger, decisions, risks, and next permitted task |
| [TASKS.md](TASKS.md) | Hierarchical development roadmap with dependencies and acceptance criteria |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 8-module architecture, boundaries, deployment topology, and Mermaid diagrams |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Canonical JSON schemas, privacy tiers, evidence tracking, and ephemeral SQLite |
| [docs/AI_ML_STRATEGY.md](docs/AI_ML_STRATEGY.md) | Gemini free-tier contracts, deterministic fallbacks, scoring, and CPU ML |
| [docs/RANKING_ENGINE.md](docs/RANKING_ENGINE.md) | Nine-dimensional scoring, eligibility, duplicate suppression, diversity, and 5-pp replacement |
| [docs/PREFERENCE_LEARNING.md](docs/PREFERENCE_LEARNING.md) | Historical feedback dataset, leakage-safe splitting, CPU `LogisticRegression`, JSON artifacts, and lifecycle |
| [docs/AI_EVALUATION.md](docs/AI_EVALUATION.md) | CP-5 five-pillar synthetic evaluation harness for grounding, privacy, fallback, ranking, and ML |
| [docs/GITHUB_INTEGRATION.md](docs/GITHUB_INTEGRATION.md) | GitHub API discovery, incremental hashing, rate limits, and repo lifecycle |
| [docs/CERTIFICATE_ENGINE.md](docs/CERTIFICATE_ENGINE.md) | Certificate OCR, field extraction, confidence scoring, and expiry handling |
| [docs/CV_ENGINE.md](docs/CV_ENGINE.md) | CV selection, Typst/LaTeX PDF & `python-docx` rendering, and ATS validation |
| [docs/PORTFOLIO_INTEGRATION.md](docs/PORTFOLIO_INTEGRATION.md) | Portfolio discovery, content-only adapter contract, and design preservation |
| [docs/QA_ENGINE.md](docs/QA_ENGINE.md) | Core release-candidate QA gates (`MOD-07`), privacy scan, grounding, and artifact verification |
| [docs/AUTOMATION.md](docs/AUTOMATION.md) | Daily lightweight check, 240-hour cadence, idempotency, and state transitions |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, least-privilege auth, prompt-injection defence, and PII boundaries |
| [docs/COST_CONTROL.md](docs/COST_CONTROL.md) | Free-tier quotas, resource budgets, and graceful degradation |
| [docs/TESTING.md](docs/TESTING.md) | Unit, integration, AI eval, security, visual Playwright, and failure tests |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Cloud deployment topology, environments, and release verification |
| [docs/RECOVERY.md](docs/RECOVERY.md) | Interrupted workflow recovery, atomic rollback, and credential rotation |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture Decision Records (`ADR-001` through `ADR-006`) |
| [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md) | Unresolved owner-specific inputs required before integration phases |
| [docs/REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md) | End-to-end mapping of `REQ-*` IDs, modules, tasks, and `TEST-*` IDs |
| [docs/AGENT_TOOLING.md](docs/AGENT_TOOLING.md) | Verified vs. configured Antigravity tools, MCP servers, skills, and subagents |

</details>
