# TASKS.md — CareerOS Hierarchical Development Roadmap

**Workspace Root:** `G:\My Drive\ShadeProjects\CareerOS`  
**Status Legend:** `[x]` Done | `[ ]` Pending | `[-]` Blocked on Owner Input

---

## Phase 0 — Environment & Capability Audit
- [x] `T-001`: Audit Windows 11, PowerShell 5.1, Google Drive mount, toolchain, MCPs, skills, and cloud feasibility.

## Phase 1 — Project Constitution & Architecture
- [x] `T-101`: Create root constitution, product spec, status ledger, roadmap, and README.
- [x] `T-102`: Create 16 technical architecture, data, AI/ML, integration, security, cost, testing, and ops docs in `docs/`.
- [x] `T-103`: Validate cross-document consistency, links, scoring math (100%), and Phase 1 boundary compliance.
- [x] `T-104`: Execute `Prompt 002-A` architectural hardening (privacy allowlisting, 11 isolated CI jobs, 21 data contracts, ML pipeline, 3-way portfolio merge, 13-state release lifecycle, 30-scenario recovery matrix, traceable `TEST-*` suite, and `docs/REQUIREMENTS_TRACEABILITY.md`).

## Phase 2 — Repository Scaffolding, Schemas & CI Baseline
*Dependencies: Phase 1 approval.*
- [x] `T-201`: Initialise `pyproject.toml` (Python 3.12), package layout (`src/careeros/`), `.gitignore`, and `.editorconfig` *(Verified at `c1cae71f2c7b83a209ba61e3a6997f5791cbeec3`, CI run `50294176408`)*.
- [x] `T-202`: Implement foundation contracts (`models/common.py`, `models/checkpoint.py`, `models/run.py`, `config.py`, `errors.py`) *(Verified in Phase 2; full 21-entity contracts & schema export implemented in Phase 3 `T-301`)*.
- [x] `T-203`: Configure GitHub Actions CI baseline (`ruff`, `mypy`, `pytest`, hash-verified locks, standard package install on `ubuntu-latest`) *(Verified at `c1cae71f2c7b83a209ba61e3a6997f5791cbeec3`, 61 passed)*.
- **Checkpoint `CP-2`:** **PASSED** — CI run `50294176408` passed all gates.

## Phase 3 — Knowledge Base, Change Detection & GitHub Collection (`MOD-01`, `MOD-02`, `MOD-03`)
*Dependencies: `CP-2`, owner GitHub handle & repo scope (`OPEN_QUESTIONS.md` `OQ-01`, `OQ-02`).*
- [x] `T-301`: Implement `MOD-03` 21-entity contracts, JSON loader/writer, schema export, privacy projection, diff, durable vault, and ephemeral SQLite *(Verified at `989062b` in CI #29, `runs/50478116444`, `158 passed`, `94.56%` scoped coverage; live `career-vault` provisioning `T-801` pending)*.
- [x] `T-302`: Implement `MOD-02` incremental repository hashing, rename/delete detection, and cache invalidation *(Pure repository engine verified in CI #11, `0a47884`, 95 tests passed; collector/vault integration and non-repository source detection pending).*
- [x] `T-303`: Implement `MOD-01` GitHub REST collector with rate-limit backoff and private repo auth *(Verified at `7fadca2` in CI #22, `runs/50464697685`, `140 passed`, `91.51%` `github.py`, `92.81%` `transport.py`; `OQ-02` monitoring scope is owner-confirmed in private `career-vault/OWNER_INPUTS.md`, while least-privilege credentials & live collection remain pending `T-801`)*.
- **Checkpoint `CP-3`:** **PASSED** — CI #22 (`runs/50464697685`) passed `140` tests with `93.93%` scoped `MOD-01`–`MOD-03` coverage (`>= 90%`).

## Phase 4 — Certificate Engine (`MOD-01`)
*Dependencies: `CP-3`, career objectives (`OPEN_QUESTIONS.md` `OQ-06`).*
- [x] `T-401`: Implement PDF text extraction (`pypdf`/`pdfplumber`) and Tesseract OCR pipeline *(CLOUD VERIFIED at `cc02411` in CI #34, `runs/50529625155`)*.
- [x] `T-402`: Implement certificate field extraction, confidence scoring, duplicate detection, and expiry tracking *(CLOUD VERIFIED at `cc02411` in CI #34; floating Docker/apt tags tracked as pre-cutover reproducibility debt)*.
- **Checkpoint `CP-4`:** **PASSED** — `CI #34` (`runs/50529625155`) passed `212` tests (all `8` Group J Docker tests), `94.49%` aggregate coverage, and `>= 91.76%` on all 9 certificate modules.

## Phase 5 — AI/ML Intelligence & Decision Engine (`MOD-04`, `MOD-05`)
*Dependencies: `CP-3`, career objectives (`OPEN_QUESTIONS.md` `OQ-06`).*
- [x] `T-501`: Implement provider-independent inference interface + Gemini free-tier adapter + PII redaction *(CLOUD VERIFIED — `CI #39`, `runs/50600077287`; live Gemini integration unverified)*.
- [x] `T-502`: Implement deterministic fallback analyser and template-based bullet generator *(CLOUD VERIFIED — `CI #39`, `runs/50600077287`)*.
- [x] `T-503`: Implement `MOD-05` configurable weighted scorer (100% total), 5-pp replacement threshold, diversity, and explainability *(CLOUD VERIFIED — `CI #43`, `runs/50611638231`, `249 passed`, `94.89%` protected coverage)*.
- [x] `T-504`: Implement preference learning & evaluation harness (`scikit-learn` CPU baseline) *(COMPLETE AND HOSTED CLOUD-VERIFIED in `CI #48`, `20e817c`, `runs/50632123826`, `258 passed`, `94.90%` protected coverage; live Gemini, real-world predictive effectiveness, and durable live feedback persistence remain pending)*.
- **Checkpoint `CP-5`:** **PASSED FOR UNIT, SYNTHETIC EVALUATION AND HOSTED INTEGRATION CHECKPOINT** — `CI #48` (`runs/50632123826`) passed all gates (`intelligence/evaluation.py` `99.37%`).

## Phase 6 — Content Generation (`MOD-06`: CV & Portfolio)
*Dependencies: `CP-5`, owner portfolio & CV inputs (`OPEN_QUESTIONS.md` `OQ-03`, `OQ-04`, `OQ-05`).*
- [x] `T-601`: Implement CV Generator (`MOD-06A`):
  - **Part 1 (Content Generation, Privacy, Tailoring, Budget, Semantic Diff):** [x] `CLOUD VERIFIED` (`CI #54`, `d9a4ba1`, `runs/50650169874`, `276 passed`, `95.21%` protected coverage, CV modules `95.10%`–`100.00%`).
  - **Part 2 (Typst PDF & `python-docx` Rendering & Validation):** [x] `CLOUD VERIFIED` (`CI #59`, `c398abe`, `runs/50675135050`, `290 passed`, `95.40%` protected aggregate, rendering modules `95.25%`–`100.00%`; `OQ-05`: `PENDING OWNER CV TEMPLATE INPUT`).
- [x] `T-602`: Implement content-only Portfolio Adapter (`MOD-06B`): `IMPLEMENTED — HOSTED CI VERIFIED WITH SYNTHETIC FIXTURES` (`CI #66`, `71ecc86`, `runs/50789447294`, `345 passed`, `95.28%` aggregate, all module coverage gates `>= 91.98%`; real portfolio migration & visual QA pending).
- [ ] **Checkpoint `CP-6`:** **PENDING REAL PORTFOLIO INTEGRATION AND VISUAL QA** (`OQ-03`/`OQ-04`, `TEST-015`).

## Phase 7 — Quality Assurance, Automation & Release Recovery (`MOD-07`, `MOD-08`)
*Dependencies: `CP-4`, `CP-6`.*
- [x] `T-701`: Implement `MOD-07` QA gates (**synthetic implementation & hosted verification COMPLETE**; live production & manual review pending):
  - **Part 1 (Core Privacy, Grounding, Artifact & Portfolio QA):** [x] `HOSTED CI #82 & #85 VERIFIED (SYNTHETIC)` (`CI #85` at `5fa6015`, `runs/50884449795`: `393 passed`, `95.59%` aggregate, `browser.py` `99.26%`).
  - **Part 2 (Hosted Playwright Visual, Mobile, A11y & Link QA):** [x] `HOSTED SYNTHETIC VERIFIED` (`Browser QA #1` at original commit `15aa259`, `runs/50880945420`, Chromium `161.0.8219.4`, `6/6` negative controls; `TEST-015`/`TEST-016`/`TEST-017` **PASSED hosted synthetic automated**; live production & manual review pending; `release_ready=False`).
- [-] `T-702`: Implement `MOD-08` release manifests, candidate preview, atomic deploy, and rollback manager:
  - **Part 1 (Release Contracts, 13-State Machine, 12-Field Manifest & Approval Boundary):** [x] `HOSTED CI #87 VERIFIED (SYNTHETIC)` (`2de8981`, `runs/51063719636`: `399 passed`, `95.66%` aggregate; `approval.py` `97.30%`, `models.py` `96.92%`, `state_machine.py` `100.00%`).
  - **Part 2A (Trusted Release Authorization, HMAC Receipts, Append-Only Persistence, Authenticated Publication & Recovery):** [x] `HOSTED SYNTHETIC CI VERIFIED (NOT PRODUCTION-QUALIFIED)` (`CI #97` at `a46865d`, `runs/51130359169`, Job `157899174565`: `428 passed in 45.46s`, `96%` overall, `95.70%` aggregate protected, `sandbox.py` `94.92%`, `orchestrator.py` `100%`, `receipts.py` `100%`, `state_machine.py` `98.50%`, `verification.py` `100%`; production publishing disabled).
  - **Part 2B (Authenticated Persistence Boundary, External Deployment Adapter, Provider-Native Transport, Live Verification & Rollback Execution):** [x] `HOSTED SYNTHETIC IMPLEMENTATION & VERIFICATION COMPLETE (NOT PRODUCTION-QUALIFIED)` (`CI #108` at `e4ee6f5`, `runs/51383008810`: `467 passed`, `95.68%` aggregate, `rollback.py` `96.94%`, `http_verify.py` `98.22%`, `publication.py` `91.43%`, `persistence.py` `90.54%`; real GitHub/hosting integration & Phase 8 qualification remain `NOT STARTED`).
- [-] `T-703`: Implement daily lightweight GitHub Actions check + 240-hour reconciliation + `workflow_dispatch` controls (**hosted synthetic verification COMPLETE**: `CI #122` at `fb88e1f` `509 passed`, `96%` overall, `95.83%` agg, `release_stage.py` `92.33%`, `persistence.py` `90.99%`; `Browser QA #4` `runs/51949334171` `SUCCESS` in `candidate_release_integration` mode, artifact `17912816404`, ZIP SHA-256 `fcabaf230a7b8cb7280786e5fc272fad0fb40d756c31e88ae88566de398486f8`; real production scheduling/integration remains Phase 8).
- [ ] **Checkpoint `CP-7`:** **PENDING MANUAL A11Y REVIEW & REAL PRODUCTION INTEGRATION** (synthetic automated pipeline, publication, and rollback are hosted-verified; interactive manual accessibility review, real `career-vault` runtime state initialization, real portfolio adapter/CV template integration, and Phase 8 qualification remain pending).

## Phase 8 — Production Cutover & Verification
*Dependencies: `CP-7`, owner approval.*
- [-] `T-801`: Provision `career-vault` runtime state (**IN PROGRESS**: `Prompt 017-C5`–`017-C5a` `CI #142` (`13f599b`, `runs/52011315498`, `585 passed in 85.29s`, `95.73%` agg, `bootstrap.py` `93.77%`, `cas.py` `100.00%`, `github_store.py` `90.29%`, `initialization.py` `95.24%`, `live_init.py` `99.15%`, `store.py` `99.47%`) **HOSTED SYNTHETIC CI-VERIFIED (NOT PRODUCTION WRITE-QUALIFIED)**; **private read-only pre-activation qualification ACTUAL READ-ONLY QUALIFIED** (`qualified_uninitialized`, `mutated=false`); **`Prompt 017-C6` (frozen-plan `reconstruct_and_verify_frozen_plan()`, `run_live_init_prepare_from_env()`, `run_live_init_execute_from_env()`, hardened `fetch_platform_workflow_run_evidence()`, disabled `career-vault-live-initialize.yml`) IMPLEMENTED — AWAITING HOSTED CI #143**; actual private vault initialization `NOT STARTED`, live collector credentials `NOT PROVISIONED`, live GitHub collection `NOT QUALIFIED`, `OQ-08` GitHub `$0` billing `2026-12-27` historical only (fresh recheck required; Gemini pending), production publishing & scheduling `DISABLED`).
- [ ] `T-802`: Verify live portfolio + owner CV template + billing controls + manual approval publication + 240-hour reconciliation cadence (`NOT STARTED`).
