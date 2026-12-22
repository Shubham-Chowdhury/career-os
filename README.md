# CareerOS

A personal, production-grade, cloud-native, AI-assisted career intelligence and professional profile management platform.

> **Current Status:** Phase 2–5, **`T-601` Parts 1 & 2** (`CI #59`), **`T-602`** (`CI #66`), **`T-701` Parts 1 & 2** (`CI #85`), **`T-702 Part 1`** (`CI #87`), and **`T-702 Part 2A` (`CI #97` at `a46865d`: `428 passed`, `96%` overall, `95.70%` aggregate, `sandbox.py` `94.92%`, `orchestrator.py` `100%`, `receipts.py` `100%`, `state_machine.py` `98.50%`, `verification.py` `100%`)** are **Hosted Synthetic CI-Verified (not production-qualified)**. **`Prompt 015-C1`** (`T-702 Part 2B`: `AuthenticatedReleasePersistence` trusted write boundary) is **implemented and awaiting hosted CI #98**. Live deployment adapter, rollback execution, `T-703`, `CP-6`, and `CP-7` are **PENDING**; `OQ-05` and `OQ-07` remain open (manual approval default). **Production publishing is DISABLED (`release_ready=False`).** Zero modifications have been made to `Portfolio-v2`.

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
