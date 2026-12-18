# CareerOS — Master Product & System Specification

**Document ID:** `SPEC-001`  
**Status:** Architecture Accepted in Principle — Awaiting Final External Approval (Phase 1)  
**Last Updated:** 2026-12-17  

---

## 1. Executive Summary & Vision

**CareerOS** is a personal, production-grade, cloud-native, AI-assisted career intelligence and professional profile management platform. It continuously discovers, analyses, verifies, ranks, and publishes a developer/student's projects, certifications, academic records, and achievements across a structured career knowledge base, tailored CVs (PDF/DOCX), and an existing portfolio website—operating completely in the cloud at **$0 additional recurring operating cost**.

### 1.1 Problem Statement
As a developer and student builds projects, earns certifications, and gains experience, manually keeping a CV and portfolio website accurate, evidence-backed, and consistent becomes repetitive and error-prone. Existing static templates lack automated GitHub discovery, incremental change detection, deterministic scoring, and rollback-safe publishing.

### 1.2 Primary Goal
Enable the owner to simply:
1. Build software projects and push them to GitHub.
2. Upload certificates to a private vault repository.
3. Record academic milestones, internships, and achievements.
4. Allow CareerOS to automatically evaluate, rank, generate, verify, and (when authorised) publish updates every **240 elapsed hours** (10 days) or on manual dispatch—with zero dependency on the owner's laptop.

---

## 2. Scope & Non-Negotiable Constraints

| ID | Constraint | Requirement |
| :--- | :--- | :--- |
| `REQ-CON-001` | Production-Grade | Complete, tested, production-grade engineering; no intentionally incomplete MVP shortcuts. |
| `REQ-CON-002` | Zero Recurring Cost | $0 additional recurring operating expenditure; no mandatory paid subscriptions or cloud billing. |
| `REQ-CON-003` | Cloud-Only Execution | 100% cloud-based production execution via GitHub Actions Linux runners (`ubuntu-latest`, Python 3.12). |
| `REQ-CON-004` | No Laptop Dependency | Must operate when Antigravity is closed and the owner's laptop is powered off. |
| `REQ-CON-005` | No Local AI/Docker/DB | No local AI inference, no local model training, no local Docker, no permanent database/API server. |
| `REQ-CON-006` | Portfolio Preservation | Integrate with the existing portfolio website without rebuilding it or altering its visual design. |
| `REQ-CON-007` | 240-Hour Cadence | Full reconciliation due after 240 elapsed hours since the last successful full reconciliation. |
| `REQ-CON-008` | Graceful Degradation | If free-tier AI or external quotas are exhausted, fall back to deterministic algorithms or pause safely without charges. |
| `REQ-CON-009` | Privacy by Design | Strict separation of public vs. private data; no PII leakage to free-tier AI training endpoints. |
| `REQ-CON-010` | Auditability & Rollback | Full version history, evidence-backed claims, quality gates, and automated/manual rollback. |

---

## 3. User Journeys

1. **Automated 10-Day Reconciliation (`UJ-01`):** A daily lightweight GitHub Actions check verifies elapsed hours since `last_successful_full_reconciliation`. Once $\ge 240$ hours have elapsed, CareerOS collects GitHub/vault deltas, scores projects, generates candidate CV/portfolio updates, runs QA gates, and either opens a preview for approval or auto-publishes if authorised.
2. **Manual On-Demand Execution & Preview (`UJ-02`):** Owner triggers `workflow_dispatch` in GitHub Actions with `mode=preview` or `mode=publish` to inspect a candidate release before deployment.
3. **New Certificate Ingestion (`UJ-03`):** Owner commits a PDF/image certificate to `career-vault`. On the next run, Module 1 & the Certificate Engine extract metadata via Tesseract/PDF parsers, validate confidence, and update `career-vault`.
4. **Manual Rollback (`UJ-04`):** If a published release has an issue, the owner (or automated post-deploy check) triggers rollback to `last_verified_working_release`, restoring both the portfolio content and downloadable CV atomically.

---

## 4. Functional Requirements & 8-Module Architecture

CareerOS is structured as a **modular monolith** in Python 3.12 with eight internal modules (detailed in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

| Module ID | Module Name | Core Responsibilities | Authoritative Doc |
| :--- | :--- | :--- | :--- |
| `MOD-01` | **Data Collection Engine** | GitHub public/private repo discovery, metadata, commits, READMEs, dependencies, certificates, academic/work/hackathon/research records, existing CV & portfolio inspection. | [docs/GITHUB_INTEGRATION.md](docs/GITHUB_INTEGRATION.md), [docs/CERTIFICATE_ENGINE.md](docs/CERTIFICATE_ENGINE.md) |
| `MOD-02` | **Change Detection Engine** | Incremental sync, stable repo IDs, commit/content hashing, rename/delete/visibility detection, certificate expiry, manual portfolio/CV edit detection, AI cache invalidation. | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| `MOD-03` | **Career Knowledge Base** | Canonical JSON profile in `career-vault`, strict schema validation, evidence refs, privacy tiers, approval/feedback/release history, ephemeral SQLite querying. | [docs/DATA_MODEL.md](docs/DATA_MODEL.md) |
| `MOD-04` | **AI & ML Intelligence Engine** | Provider-independent inference interface (Gemini free-tier + deterministic fallback), complexity/relevance analysis, skill inference, preference learning, hallucination guardrails. | [docs/AI_ML_STRATEGY.md](docs/AI_ML_STRATEGY.md) |
| `MOD-05` | **Decision Engine** | Configurable weighted scoring (100% total), 5-percentage-point replacement threshold, diversity, pinned/excluded rules, explainability, job-specific profiles. | [docs/AI_ML_STRATEGY.md](docs/AI_ML_STRATEGY.md) |
| `MOD-06` | **Content Generation Engine** | **A. CV Generator** (PDF via Typst/LaTeX, DOCX via `python-docx`, ATS structure, page budget). **B. Portfolio Generator** (content-only adapter preserving visual design). | [docs/CV_ENGINE.md](docs/CV_ENGINE.md), [docs/PORTFOLIO_INTEGRATION.md](docs/PORTFOLIO_INTEGRATION.md) |
| `MOD-07` | **Quality Assurance Engine** | Schema/completeness, evidence & hallucination checks, privacy leakage scan, PDF/DOCX validation, website build & Playwright responsive/a11y/link checks, quota checks. | [docs/TESTING.md](docs/TESTING.md) |
| `MOD-08` | **Release & Recovery Manager** | Candidate releases, manifests, previews, approvals, atomic CV + portfolio deployment, post-deploy verification, automatic & manual rollback, idempotent recovery. | [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/RECOVERY.md](docs/RECOVERY.md) |

### 4.1 Initial Project Scoring Weights (`REQ-DEC-001`)
Total must equal **100%**:
* Technical complexity: **18%**
* Career relevance: **18%**
* Engineering quality: **15%**
* Real-world usefulness: **12%**
* Originality: **10%**
* Project maturity: **10%**
* Individual contribution: **7%**
* Testing and deployment: **5%**
* Documentation: **5%**

Default replacement threshold: **5 percentage points** (`0.05` / `5.0` on a 100-point scale). Privacy and eligibility rules always override ranking.

---

## 5. Non-Functional Requirements

* **Reliability (`REQ-NFR-001`):** Idempotent execution; interrupted workflows resume or clean up safely via state timestamps (`last_attempted_execution`, `last_successful_full_reconciliation`, `last_successful_publication`, `pending_candidate_release`, `last_verified_working_release`).
* **Security (`REQ-NFR-002`):** Least-privilege GitHub App / fine-grained PATs, prompt-injection sanitisation for untrusted READMEs/OCR text, zero secrets in `career-os`. See [docs/SECURITY.md](docs/SECURITY.md).
* **Cost Control (`REQ-NFR-003`):** Hard $0 budget guardrails across GitHub Actions, Gemini API, and portfolio hosting. See [docs/COST_CONTROL.md](docs/COST_CONTROL.md).
* **Observability (`REQ-NFR-004`):** Structured JSON audit logs per run, release manifests, and decision explanations stored in `career-vault`.

---

## 6. Production Definition ("Done")

CareerOS is considered **Production-Ready** only when:
1. All 8 modules pass unit, integration, security, and failure-simulation tests on GitHub Actions Linux runners.
2. End-to-end `preview` and `publish` flows execute cleanly against `career-vault` and the existing portfolio without altering portfolio visual design.
3. Both PDF and DOCX CVs pass automated text-extraction, hyperlink, and page-budget validation.
4. Playwright visual/responsive/link checks pass in CI.
5. Rollback to `last_verified_working_release` is empirically verified.
6. Automated 240-hour scheduling and manual `workflow_dispatch` operate independently of the owner's laptop.
