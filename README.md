# CareerOS

A personal, production-grade, cloud-native, AI-assisted career intelligence and professional profile management platform.

> **Current Status:** Phase 2 (`c1cae71f2c7b83a209ba61e3a6997f5791cbeec3`) is **Complete** and Phase 3 `CP-3` is **Verified** (`CI #22` at `7fadca2`: `140 passed`, `94%` overall / `93.93%` scoped `MOD-01`–`MOD-03` coverage). `Prompt 006` (`src/careeros/vault/` durable vault contract, GitHub Git Data adapter, ephemeral SQLite index, and collection orchestrator) passed all `158` tests and `94.56%` scoped coverage in `CI #28` (`2b1022e`, failed solely on 1 `F401` unused import); `Prompt 006-F` is **Authored — Awaiting `CI #29`**. Live `career-vault`, `OQ-02`, real GitHub credentials, Gemini API, CV/Portfolio generation, and production scheduling are **not** connected yet.

---

## Objectives

CareerOS automates the end-to-end lifecycle of keeping a developer's professional profile accurate, evidence-backed, and synchronised at **$0 additional recurring operating cost**:

- **Discover & Analyse:** Monitor authorised public and private GitHub repositories, commits, dependencies, and READMEs.
- **Ingest Credentials:** Process certificates from a private `career-vault` repository via OCR and PDF parsing.
- **Evaluate & Rank:** Score projects using configurable weighted criteria (`100%` total) with a `5`-percentage-point replacement threshold, deterministic fallbacks, and eligible Gemini free-tier AI assistance.
- **Generate & Preserve:** Produce ATS-friendly PDF and DOCX CVs and update an existing portfolio website's structured content without altering its visual design.
- **Verify & Release:** Enforce strict QA gates (schema, privacy, hallucination, PDF/DOCX, Playwright) and support atomic releases, previews, and rollback every **240 elapsed hours** (10 days) or via manual dispatch.

---

## Architecture Summary

CareerOS is designed as a **Python 3.12 modular monolith** executed on ephemeral **GitHub Actions Linux runners**, backed by three logical repositories:

1. **`career-os`** (Private): Application source code, schemas, tests, templates, and workflows.
2. **`career-vault`** (Private): Canonical JSON career knowledge base, certificates, preferences, and release history.
3. **Existing Portfolio** (Owner's repo): Existing website implementation + content adapter + downloadable public CV.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full system topology and module boundaries.

---

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [AGENTS.md](AGENTS.md) | Permanent rules for Antigravity and coding agents (storage, PowerShell, security, review gates) |
| [content.md](content.md) | Master product specification, requirements, user journeys, and production definition |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Persistent implementation ledger, decisions, risks, and next permitted task |
| [TASKS.md](TASKS.md) | Hierarchical development roadmap with dependencies and acceptance criteria |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 8-module architecture, boundaries, deployment topology, and Mermaid diagrams |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Canonical JSON schemas, privacy tiers, evidence tracking, and ephemeral SQLite |
| [docs/AI_ML_STRATEGY.md](docs/AI_ML_STRATEGY.md) | Gemini free-tier contracts, deterministic fallbacks, scoring, and CPU ML |
| [docs/GITHUB_INTEGRATION.md](docs/GITHUB_INTEGRATION.md) | GitHub API discovery, incremental hashing, rate limits, and repo lifecycle |
| [docs/CERTIFICATE_ENGINE.md](docs/CERTIFICATE_ENGINE.md) | Certificate OCR, field extraction, confidence scoring, and expiry handling |
| [docs/CV_ENGINE.md](docs/CV_ENGINE.md) | CV selection, Typst/LaTeX PDF & `python-docx` rendering, and ATS validation |
| [docs/PORTFOLIO_INTEGRATION.md](docs/PORTFOLIO_INTEGRATION.md) | Portfolio discovery, content-only adapter contract, and design preservation |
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
