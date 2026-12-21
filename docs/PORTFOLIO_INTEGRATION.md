# Portfolio Integration — CareerOS (`docs/PORTFOLIO_INTEGRATION.md`)

**Authoritative For:** `MOD-06B` Portfolio Adapter, three-way conflict resolution, field ownership policies, and design preservation.  
**Related:** [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md) | [DEPLOYMENT.md](DEPLOYMENT.md) | [TESTING.md](TESTING.md)

---

## 1. Design Preservation & Framework Agnosticism (`REQ-CON-006`)

The existing portfolio is an **independently maintained creative product**. CareerOS makes **no assumption** about its framework or hosting provider and **must preserve** its typography, monochrome visual identity, animations, responsive layouts, custom transitions, and creative interactions. Human-authored changes are **never** silently overwritten.

---

## 2. Field Ownership Policies (`REQ-PRT-001`)

| Policy | Meaning | Automated CareerOS Write? |
| :--- | :--- | :--- |
| `OWNER_MANAGED` | Creative copy, layout, custom sections, hand-picked visuals | **Never** (read-only to CareerOS) |
| `CAREEROS_MANAGED` | Structured project list, skills, certs, downloadable public CV | **Yes** (only when `B == A` in 3-way merge) |
| `SHARED_REVIEW` | Hero bio, About Me, case study summaries | **PR / `AWAITING_APPROVAL` only** |
| `IMMUTABLE` | Presentation code, CSS, components, routing, animations | **Forbidden** (`MOD-07` aborts on diff) |
| `PRIVATE_ONLY` | Private CVs, emails/phones not marked `PUBLIC_APPROVED` | **Never** exported to portfolio repo |

---

## 3. Three-Way Content Comparison (`A`, `B`, `C`)

Before applying any update, `MOD-06B` compares:
* **A:** Last verified published baseline (`career-vault/state/portfolio_baseline.json`).
* **B:** Current manually maintained website (extracted from Portfolio Repo `HEAD`).
* **C:** Proposed CareerOS update (from `SelectionDecision`).

| Scenario | Comparison / Event | Resolution Behaviour |
| :--- | :--- | :--- |
| 1 | `B == A` (Website unchanged since baseline) | Safe fast-forward: apply `C` for `CAREEROS_MANAGED` fields (`SHARED_REVIEW` still respects approval policy). |
| 2 | `C == A` (Proposal unchanged) | No-op for that field; keep `B` untouched. |
| 3 | `B == C` (Manual site already matches proposal) | No-op; update baseline `A` to match `B`. |
| 4 | `A != B != C` (Three-way conflict) | **Halt auto-write**; preserve `B`, create `AWAITING_APPROVAL` diff showing `A`, `B`, `C`. |
| 5 | Field manually deleted (`B` missing, `A` had value) | Treat as intentional owner deletion; do not re-inject in `C` without owner approval. |
| 6 | Project manually reordered in `B` | Preserve owner's manual order (`OWNER_MANAGED` order lock) unless owner resets. |
| 7 | New portfolio section introduced in `B` | Ignore/preserve untouched (`OWNER_MANAGED` by default). |
| 8 | Website framework changed in `B` | Adapter `discover()` fails structural match $\rightarrow$ abort publish, notify owner to update adapter. |
| 9 | Managed content file moved | `discover()` cannot locate expected path $\rightarrow$ abort publish, `RECOVERY_REQUIRED` / owner review. |
| 10 | Website component redesigned | Presentation diff detected; if content contract holds, proceed with `AWAITING_APPROVAL` visual review; else halt. |
| 11 | Project image manually replaced in `B` | Hash mismatch on asset $\rightarrow$ preserve owner's image (`OWNER_MANAGED`), do not overwrite. |
| 12 | Public CV manually updated in `B` | SHA-256 mismatch vs. `A` $\rightarrow$ halt CV overwrite, open `AWAITING_APPROVAL` PR. |
| 13 | Unapproved field discovered (`UNKNOWN`/`PRIVATE`) | `MOD-07` blocks release immediately; strip/reject before `Job 9`. |

---

## 4. `PortfolioAdapter` Interface Contract

1. `discover(repo_path) -> AdapterManifest`: Detect content paths, CV asset path, and build command without assuming framework.
2. `capture_baseline(repo_path) -> BaselineSnapshot`: Record file paths, parsed fields, and SHA-256 digests (`A`).
3. `get_field_ownership() -> dict[str, OwnershipPolicy]`: Return ownership map per field/path.
4. `extract_content(repo_path) -> PortfolioContent`: Parse current website content (`B`).
5. `plan_changes(baseline_a, current_b, proposal_c) -> ChangePlan`: Compute 3-way diff and conflicts.
6. `detect_conflicts(change_plan) -> list[ConflictRecord]`: Flag `A != B != C`, deletions, moves, and layout diffs.
7. `render_candidate(repo_path, change_plan) -> CandidateBuild`: Apply content-only patch in isolated workspace and build.
8. `verify_visual(candidate_build) -> VisualQAReport`: Run Playwright desktop/mobile, link, and layout-integrity checks.
9. `deploy(candidate_build, manifest) -> DeployResult`: Commit/push content-only diff via `Job 9`.
10. `verify_live(live_url, manifest) -> LiveVerification`: Confirm HTTP `200`, content markers, and downloadable CV SHA-256.
11. `rollback(previous_manifest) -> RollbackResult`: Restore `last_verified_working_release` via clean revert commit.

---

## 5. Implementation Status (`MOD-06B`, `T-602`)

- **Implemented package (`src/careeros/portfolio/`):** `models.py` (versioned `1.0.0` public-safe contracts), `ownership.py` (5-policy registry defaulting unknown fields to `OWNER_MANAGED`), `discovery.py` (strict JSON extraction + fail-closed `UNSUPPORTED_HARDCODED_TSX` detection), `composition.py` (reuse of `PUBLIC_PORTFOLIO` approvals, `is_safe_https_url`, certificate lifecycle, and leak scanning), `merge.py` (authoritative A/B/C three-way merge using stable entity IDs and `_ABSENT` sentinel), `patching.py` (allowlisted content-only planning & isolated atomic `os.replace` writes), `service.py`, and `synthetic.py`.
- **Portfolio-v2 Reconnaissance:** Public search did not index `Shubham-Chowdhury/Portfolio-v2`; exact commit SHA, default branch, and live Vercel deployment linkage remain unverified. Per prior inspection (`React 19`, `TypeScript`, `Vite`, `Tailwind CSS`, `Framer Motion`, `src/components/Projects.tsx` hardcoded `realProjects`), a one-time owner-approved decoupling migration is required to introduce `src/data/portfolio-content.json` while preserving all components, styles, animations, icons, and assets. Zero modifications were made to `Portfolio-v2`.
- **CLI Usage:** `careeros portfolio validate --repo-root <dir> [--allowed-cv-download-path <relative.pdf>]` validates content structure and explicit operator-supplied CV path authorization only (not final release authorization or trusted artifact provenance verification).
- **Verification State:** `T-602` is **IMPLEMENTED — HOSTED CI VERIFIED WITH SYNTHETIC FIXTURES** (`CI #66`, `71ecc86`, `runs/50789447294`, `345 passed`, all individual coverage gates `>= 91.98%`). `CP-6` remains **PENDING REAL PORTFOLIO INTEGRATION AND VISUAL QA**; `T-701 Part 1` (`CI #76` passed at `72cdb49`; `Prompt 014-A2c1` enforces `PublicCVProvenance` `QA-F04` and mandatory non-preview release context `QA-F08` awaiting `CI #77`; `QA-F05`/`F10` OPEN) is **HARDENING IN PROGRESS**; `T-701 Part 2` / `TEST-015` (Playwright visual QA) and live deployment/rollback (`T-702`) remain **NOT STARTED** / **PENDING**.
