# Agent Tooling & Capabilities — CareerOS (`docs/AGENT_TOOLING.md`)

**Authoritative For:** Antigravity tools, MCP servers, skills, and subagents available in this environment (`2026-12-17`).  
**Policy:** Distinguish **Verified** capabilities from **Configured (Untested)** capabilities.

---

## 1. Local Environment & Toolchain (Verified `2026-12-17`)

- **OS / Shell:** Windows 11 Home (`10.0.26300`, 64-bit), Windows PowerShell `5.1.26100.9818`
- **Workspace:** `G:\My Drive\ShadeProjects\CareerOS` (Google Drive for Desktop mount)
- **Tools:** `git 2.55.0.windows.2` (Verified), `python 3.14.6` (Verified), `node v24.19.0` (Verified), `py` (Verified), `npm` (`npm.ps1` blocked by PowerShell `ExecutionPolicy`; `npm.cmd` unverified). `gh`, `pnpm`, `uv`, `docker` are **Unavailable**.

---

## 2. MCP Servers

| Server | Status | Auth Status | Notes |
| :--- | :--- | :--- | :--- |
| `context7_context7` | **Verified** | No auth required | Tested `resolve-library-id` for official docs |
| `sequential-thinking` | **Verified** | No auth required | Tested `sequentialthinking` for architecture analysis |
| `playwright` | **Configured (Untested)** | No auth required | Not launched locally; reserved for Cloud CI |
| `figma_figma` | **Configured (Untested)** | Unverified / Likely requires OAuth | Not in `list_plugin_accounts` |
| `canva_canva` | **Configured (Untested)** | Unverified / Likely requires OAuth | Not in `list_plugin_accounts` |
| `apper` | **Configured (Untested)** | Unverified / Likely requires OAuth | Not in `list_plugin_accounts` |

---

## 3. Core Tools & Subagents

- **Core Tools Verified:** `run_command` (PowerShell), `read_file`, `write_file`, `search_web`.
- **Core Tools Declared (Available):** `edit_file`, `ask_question`, `schedule` (not used for production CareerOS scheduling).
- **Subagents Available:** `research` (read-only), `browser` (`/browser`), `image-generator`, `code-reviewer`, `autofix`, `self`, `define_subagent`, `run_workflow`.
  - *Rule:* Only one writer may modify files in `G:\My Drive\ShadeProjects\CareerOS` at a time.

---

## 4. Installed Skills (All Available)

- **GSD:** `codebase-mapper`, `context-fetch`, `context-health-monitor`, `context-compressor`, `planner`, `plan-checker`, `executor`, `verifier`, `empirical-validation`, `subagent-delegation`, `token-budget`
- **Ponytail:** `ponytail`, `ponytail-audit`, `ponytail-review`, `ponytail-debt`, `ponytail-gain`
- **Architecture & Security:** `backend-architect`, `database-design`, `api-design-principles`, `security-auditor`, `microservices-patterns`
- **Quality & Docs:** `clean-code`, `systematic-debugging`, `context7-mcp`
- **Google & Antigravity:** `gdrive`, `antigravity-guide`, `agy-customizations`, `automation`, `run-workflow`
