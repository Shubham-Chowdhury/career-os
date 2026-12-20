# AI & ML Strategy — CareerOS (`docs/AI_ML_STRATEGY.md`)

**Authoritative For:** Algorithm taxonomy, baseline project ranking, preference learning pipeline, and evaluation metrics (`MOD-04`, `MOD-05`).  
**Related:** [SECURITY.md](SECURITY.md) | [COST_CONTROL.md](COST_CONTROL.md) | [DATA_MODEL.md](DATA_MODEL.md)

---

## 1. Five-Tier Algorithm Taxonomy

CareerOS strictly separates intelligence techniques by determinism, cost, and runtime requirements:

| Class | Role in CareerOS | Runtime & Cost |
| :--- | :--- | :--- |
| **1. Deterministic Algorithms** | AST/manifest parsing, weighted scoring, 5-pp threshold, template CV bullets, fallback summarisation | Local/CI CPU; `$0`, 100% reproducible |
| **2. Statistical Machine Learning** | `scikit-learn` TF-IDF + Ridge/LogisticRegression preference scoring trained on `FeedbackEvent`s | GitHub Actions CPU (`<10s`); `$0` |
| **3. Semantic Embedding Models** | Optional lightweight CPU embeddings (e.g., `scikit-learn` SVD/LSA or small ONNX CPU model if justified) for project-to-role similarity | GitHub Actions CPU; `$0`, optional |
| **4. Generative AI** | `GeminiFreeTierProvider` (via `AISanitiser` allowlist only) for technical prose refinement & role-tailored phrasing | External Gemini Free-Tier API; `$0`, optional with fallback |
| **5. Optional Future Deep Learning** | Not used in v1; explicitly prohibited from requiring paid GPUs or exceeding CI memory/time budgets | Deferred; requires ADR & cost review |

---

## 2. Baseline Project Ranking Algorithm (`MOD-05`)

Each eligible project is scored on `[0, 100]` across nine weighted dimensions (weights configurable in `UserPreference`, asserted to sum to **100%**):

| Dimension | Max Weight | Input Features & Evidence Sources | Scoring Rubric & Normalisation (`0–100`) | Unknown / Incomplete Evidence & Bias Mitigation |
| :--- | :---: | :--- | :--- | :--- |
| **Technical complexity** | **18%** | AST depth, module count, async/concurrency, DB/API patterns (`Repository`, `ProjectFeature`) | Normalised rubric: `0–30` simple script, `31–65` multi-module app, `66–100` distributed/concurrent/algorithmic | Missing AST $\rightarrow$ `0` (neutral low); mitigate language bias via framework-agnostic structural metrics |
| **Career relevance** | **18%** | Overlap between `Project.skills` and `career_goals` (`PersonalProfile`) | Jaccard/TF-IDF similarity $\times 100$ against target roles | Empty `career_goals` $\rightarrow$ `50` neutral; avoid keyword-stuffing bias by requiring `Evidence` |
| **Engineering quality** | **15%** | Type hints, linter configs (`ruff`/`eslint`), error handling, modular layout | Checklist ratio $\times 100$ | Unreadable manifest $\rightarrow$ `25`; don't penalise languages without type annotations equally |
| **Usefulness** | **12%** | Live demo URL, CLI entrypoints, problem statement in `Evidence` | Rubric: `0` toy, `50` functional tool, `100` deployed/reusable utility | Missing demo URL $\rightarrow$ cap at `70`; avoid favouring web apps over libraries |
| **Originality** | **10%** | Fork flag, boilerplate ratio, commit history uniqueness | `100` original architecture; `0–30` tutorial/fork clone | Unknown provenance $\rightarrow$ `50`; inspect commit diff size vs. template |
| **Maturity** | **10%** | Commit span (days), release tags, issue/PR hygiene | Log-scaled commit span + release bonus, capped at `100` | Single-commit import $\rightarrow$ `20`; avoid favouring old trivial repos |
| **Individual contribution** | **7%** | Owner commit share (%) from `Repository` | `owner_commits / total_commits * 100` | Unmatched author email $\rightarrow$ use GitHub `node_id` login; cap team projects fairly |
| **Testing & deployment** | **5%** | `tests/` presence, CI workflows (`.github/workflows/`), coverage badges | `0` none, `50` tests present, `100` tests + CI/CD | Missing CI $\rightarrow$ `50` max; don't require cloud deploy for libraries |
| **Documentation** | **5%** | README structure, setup steps, architecture diagrams | Section-completeness rubric $\times 100$ | Missing README $\rightarrow$ `0` |

### 2.1 Decision Rules & Edge Cases
* **Five-Point Replacement Threshold:** A challenger replaces an incumbent featured project only if $\text{Score}_{\text{challenger}} - \text{Score}_{\text{incumbent}} \ge 5.0$.
* **Tie-Breaking Rules:** (1) `pinned == true` $\rightarrow$ (2) higher `career_relevance` $\rightarrow$ (3) more recent `updated_at` $\rightarrow$ (4) lexicographical `id` (deterministic).
* **Project Diversity & Duplicate Suppression:** Limit featured projects sharing the exact primary stack to max `2` unless `pinned`; projects sharing `group_id` or $>85\%$ README/code similarity are collapsed, keeping the highest-scoring representative.
* **Pinned, Excluded & Conflicting Preferences:** `excluded=true` or `privacy_tier != PUBLIC_APPROVED` always wins over `pinned=true` for public outputs; conflicting `UserPreference` rules fail validation with an explicit error rather than guessing.
* **Maturity, Tutorial/Fork & Multi-Repo Projects:** Forks without substantial original commits ($\le 20\%$ diff) are flagged `tutorial_or_fork` and capped at `30` originality; multi-repository projects aggregate `repo_ids` under a single `Project` `group_id` so they are scored once.
* **Historical Project Retention:** Projects removed from top featured slots remain in `career-vault` and the full archive list unless `excluded=true`.

---

## 3. Personalised Learning Pipeline (`MOD-04`)

1. **Feedback Collection & Dataset Construction:** `FeedbackEvent` records (`approved`, `rejected`, `edited`, `pinned`, `excluded`) are joined with project feature vectors from the snapshot *at the time of feedback* (preventing future data leakage).
2. **Preprocessing & Grouping:** Standardise numeric features; group multi-repo or duplicate projects by `group_id` during cross-validation so related repos never split across train/test folds.
3. **Time-Aware Validation:** Train on older `FeedbackEvent`s ($t \le T_{\text{split}}$), evaluate on newer events ($t > T_{\text{split}}$).
4. **Baseline Comparison, Promotion & Rollback:** Candidate `ModelVersion` is compared against the deterministic baseline; **never** auto-promote an unverified model. Promotion requires owner approval or passing offline eval gates; rollback flips `ModelVersion.status` to `rolled_back` and restores deterministic weights.
5. **Insufficient Data Behaviour & Sample Adequacy:** If `< 20` labelled `FeedbackEvent`s exist, skip ML training and use the deterministic baseline. Reaching `>= 20` samples only permits an **experimental** training attempt—it does **not** automatically qualify a model for production promotion. Promotion adequacy requires independent samples, held-out time-aware evaluation, related-project grouping (`group_id`), uncertainty assessment, and demonstrated improvement over the deterministic baseline.
6. **Reproducibility & Resource Limits:** Fixed random seeds (`random_state=42`), dataset SHA-256 recorded in `ModelVersion`, CPU-only execution (`<10s`, `<100 MB` RAM, zero paid GPU).

---

## 4. Evaluation Metrics (No Fabricated Targets)

| Metric | Applicable Scope | Purpose |
| :--- | :--- | :--- |
| `NDCG@4` | Project ranking (`MOD-05`) | Measures ranking quality of top-4 featured portfolio/CV projects |
| `Pairwise ranking accuracy` | Preference ML (`MOD-04`) | Fraction of `(preferred, non-preferred)` pairs ordered correctly |
| `Precision / Recall / F1` | Skill & technology extraction | Evaluates extracted tech tags against ground-truth manifests |
| `Field-level extraction accuracy` | Certificate Engine (`MOD-01`) | Exact-match rate on `title`, `issuer`, `issue_date`, `expiry_date` |
| `Unsupported claim rate` | `MOD-07` AI QA gate | % of generated bullets lacking valid `evidence_id` grounding (must be `0` to publish) |
| `Human acceptance rate` | `FeedbackEvent`s | % of `AIProposal`s approved without manual rewrite |
| `Project replacement churn` | Release history | % of featured projects replaced per 10-day cycle (guards stability) |
| `Structured response validity` | Gemini adapter | % of LLM responses passing JSON Schema validation |
| `API request & token consumption` | Cost Control | Requests and input/output tokens consumed per run |

---

## 5. `MOD-04` Provider, Gemini Free-Tier & Grounding Boundary (Verified 2026-12-20)

- **Package:** `src/careeros/intelligence/` (`models.py`, `disclosure.py`, `prompts.py`, `grounding.py`, `fallback.py`, `cache.py`, `gemini.py`, `service.py`).
- **Official Gemini Developer API Findings (`https://ai.google.dev/gemini-api/docs`):**
  - Endpoint: `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent`
  - Auth: `x-goog-api-key` HTTP header (never query-string credentials).
  - Structured JSON: `generationConfig.responseMimeType = "application/json"`.
  - Allowlisted Free-Tier Models: `gemini-2.5-flash`, `gemini-2.5-flash-lite` (no paid-model fallback; `enabled=False` by default until owner authorises credentials, disclosure, and billing safety).
  - Free-Tier Data Retention: Google may review/use free-tier prompts and outputs for model improvement; therefore, CareerOS enforces `PUBLIC_APPROVED` + `ai_disclosure_allowed=True` + fail-closed PII/secret detection before any outbound request.
- **Status (`MOD-04` `T-501`/`T-502`):** **CLOUD VERIFIED** in `CI #39` (`8afd4f48b97ef7043f05be7bbf252cfb3297560e`, `runs/50600077287`: `234 passed`, `94.74%` aggregate protected coverage, every module `>= 90%`; live Gemini integration remains **unverified**).
- **Status (`MOD-05` `T-503`):** **CLOUD VERIFIED** in `CI #43` (`213fcd553c15849f0144fa810f4a771e4650788d`, `runs/50611638231`: `249 passed`, `94.89%` protected coverage; see [RANKING_ENGINE.md](RANKING_ENGINE.md)).
- **Status (`T-504` & `CP-5`):** **IMPLEMENTED — AWAITING HOSTED CLOUD VERIFICATION** (`CP-5` **PENDING**) in `src/careeros/learning/` (`worker.py` isolated CPU subprocess) and `src/careeros/intelligence/evaluation.py` (`Prompt 010-D` repaired after CI #47 `77ce497` where every protected module passed `>= 90%` coverage; see [PREFERENCE_LEARNING.md](PREFERENCE_LEARNING.md) and [AI_EVALUATION.md](AI_EVALUATION.md)). Initial candidate model uses `10` structured numerical ranking features rather than raw-text TF-IDF to keep CPU/memory minimal and prevent private text leakage. Real-world predictive effectiveness and durable live recommendation persistence remain unverified.
- **Grounding & Lifecycle Boundary (`008-A2`/`008-A3`):** CareerOS enforces four distinct states:
  1. **Provider Proposal (`CandidateAssertion`):** Untrusted structured JSON proposed by `GeminiFreeTierProvider` or `DeterministicFallbackProvider`.
  2. **Validated Structured Fact (`AuthoritativeFact`):** Verified in `grounding.py` against the snapshot's eligible, current, non-disputed/non-revoked/non-archived `EvidenceRecord`s, `ProjectRecord`s, and `CertificationRecord`s (`subject_id`, `target_project_id`, `fact_type`, `factual_value`, `contribution_scope`, `evidence_ids`, `technologies`).
  3. **Controlled Rendering:** Verified claim text must match the exact deterministic rendering template derived from `AuthoritativeFact` (never trusting free-form provider prose or ungrounded metrics); `warnings`, `missing_information`, `rejected_claims`, and `metadata.sanitised_warnings` are scrubbed for PII/secrets.
  4. **Owner-Approved Claim:** Promotion to `VerifiedClaim` / `PUBLIC_APPROVED` requires explicit owner approval (`ApprovalRecord`); `DeterministicFallbackProvider` operates offline with `$0` cost and `0` network calls.
