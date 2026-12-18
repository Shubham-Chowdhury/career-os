# AGENTS.md — CareerOS Permanent Agent Constitution

**Effective Date:** 2026-12-17  
**Approved Workspace Root:** `G:\My Drive\ShadeProjects\CareerOS`  
**Development Environment:** Google Antigravity on Windows 11 (Windows PowerShell 5.1)

---

## 1. Non-Negotiable Storage & Workspace Discipline

1. **Single Approved Local Root:** Every project file, directory, document, test, and configuration created locally MUST reside inside `G:\My Drive\ShadeProjects\CareerOS`.
2. **Forbidden Locations & IDE Storage:**
   - NEVER create project files on `C:\`, Desktop, Documents, Downloads, `%TEMP%`, user profile directories, or any alternate workspace.
   - Explicitly PROHIBIT creating project deliverables inside IDE artifact directories (`C:\Users\gamer\.gemini\antigravity\brain\...`) outside `G:\My Drive\ShadeProjects\CareerOS`.
   - Distinguish unavoidable IDE-managed internal state (conversation transcripts, subagent logs) from agent-created project deliverables; never intentionally use IDE internal storage for project deliverables.
3. **No Silent Fallback:** If `G:\My Drive` or `G:\My Drive\ShadeProjects\CareerOS` is unavailable, STOP immediately and report the error. Never silently fall back to another drive.
4. **Windows PowerShell 5.1 Exclusively:** All local terminal commands MUST use Windows PowerShell 5.1 syntax (`;`, `$LASTEXITCODE`, `-LiteralPath`). Do not use Bash syntax (`&&`, `||`, `rm -rf`, `grep`).
5. **No Local Heavy Tooling or Caches:**
   - NEVER create Python virtual environments (`.venv`, `venv`), `node_modules`, Playwright browsers, Docker images, ML models, SQLite files, or build outputs locally.
   - `.gitignore` **does not** prevent Google Drive for Desktop from synchronising or caching files locally; transient files and caches must never be generated in the workspace.
   - Google Drive streaming consumes local cache space on `C:`; keep the local workspace strictly to lightweight source code, JSON schemas, Markdown docs, and CI workflows.
6. **Single-Writer Rule:** Only one agent may write or edit files inside `G:\My Drive\ShadeProjects\CareerOS` at a time. Concurrent subagent writes are prohibited to prevent Google Drive file-locking and sync conflicts.
7. **Prompt Continuity:** Every delegated task and future development prompt MUST explicitly state the complete target path `G:\My Drive\ShadeProjects\CareerOS`.

---

## 2. Prompt Review & Phase Boundary Discipline

1. **Authorised Scope Only:** Execute only the currently authorised prompt. Never automatically advance to another phase.
2. **Blocking Corrections:** Treat external correction prompts (e.g., `002-A`) as blocking tasks that must be resolved and re-verified before the next phase can open.
3. **Stop Condition:** Stop after delivering the requested completion report and wait for explicit owner authorisation.
4. **External vs. Internal Review:** Never treat an internal agent/subagent review as external owner approval.

---

## 3. Cloud-First & Execution Discipline

1. **Cloud Execution Only:** All computationally intensive operations—including unit/integration tests, OCR, PDF/DOCX rendering, CPU ML, and Playwright verification—MUST execute in authorised hosted GitHub Actions Linux runners (`ubuntu-latest`, Python `3.12`).
2. **Permitted Local Commands:** Only lightweight Windows PowerShell inspection and Markdown/link validation are permitted locally.
3. **Untrusted Code Ban:** NEVER execute untrusted collected repository code (e.g., `setup.py`, `Makefile`, arbitrary scripts from monitored repos) during analysis.
4. **Zero Additional Recurring Cost:** Never introduce mandatory paid subscriptions, always-on servers, Redis, Celery, Kubernetes, paid vector databases, or permanent database servers.
5. **AI Provider Boundaries:**
   - Never assume Antigravity IDE subscription privileges provide production Gemini API credits.
   - Use an eligible Gemini free-tier API provider with a deterministic fallback; never hardcode unverified model names, rate limits, or quotas.
   - Never silently upgrade to a paid tier or enable billing.
6. **Declared vs. Verified:** Never treat declared tool or MCP server availability as proof of operational integration; verify at runtime.

---

## 4. Data Confidentiality & Privacy-by-Default

1. **Privacy-by-Default Architecture:** Stripping names, emails, and telephone numbers alone is insufficient. All data in CareerOS is governed by explicit privacy classifications (`PUBLIC_APPROVED`, `PRIVATE`, `CONFIDENTIAL`, `RESTRICTED`, `UNKNOWN`), where `UNKNOWN` defaults to `RESTRICTED` external disclosure.
2. **Explicit Allowlisting:** Inference payloads sent to unpaid external AI providers MUST be constructed from an empty object containing only individually approved `PUBLIC_APPROVED` fields—never by serialising a private record and attempting to redact fields afterwards.
3. **No Fabricated Owner Data:** Never invent GitHub usernames, repository URLs, portfolio URLs, personal emails, phone numbers, or credentials. Unresolved inputs belong in [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md).
4. **Zero Secrets in Repo:** Never commit API keys, tokens, private certificates, or PII to `career-os`.
5. **Evidence-Backed Claims:** Every generated CV bullet or portfolio claim must trace to verifiable `evidence_id`s in `career-vault` or authorised GitHub repositories.
6. **Preserve Existing Portfolio Design:** Never arbitrarily rewrite the existing portfolio's visual design, typography, colour palette, animations, or layout.

---

## 5. Reporting Integrity & Context Recovery

1. **Honest Capability Reporting:** Every completion report MUST explicitly distinguish:
   - Requested capabilities.
   - Available capabilities.
   - Actually used capabilities.
   - Skipped capabilities and reasons.
   - Failed capabilities.
   - Unverified claims.
   Never claim zero deviations if an explicit instruction was skipped.
2. **Authoritative State:** [PROJECT_STATUS.md](PROJECT_STATUS.md) is the single source of truth for current phase, completed tasks, blockers, and next permitted task. [TASKS.md](TASKS.md) tracks the roadmap, and [content.md](content.md) is the master specification.
3. **Context Recovery:** At the start of any session, read [PROJECT_STATUS.md](PROJECT_STATUS.md) and [TASKS.md](TASKS.md) before acting. Update [PROJECT_STATUS.md](PROJECT_STATUS.md) before context exhaustion.

---

## 6. Coding & Review Gates

1. **Quality Standards:** Small, single-purpose modules with strict type hints (`mypy`/`pyright` compatible), explicit error handling, and zero duplicated logic.
2. **Testing & Review Gates:** Every code change requires automated CI tests and read-only review (`ponytail-review`, `security-auditor`, `verifier`) before closing any implementation task.
