# Project Ranking & Decision Engine — CareerOS (`docs/RANKING_ENGINE.md`)

**Authoritative For:** Deterministic nine-dimensional project scoring, privacy-first eligibility, duplicate suppression, diversity limits, 5-pp replacement policy, and evaluation metrics (`MOD-05`, `T-503`).  
**Related:** [AI_ML_STRATEGY.md](AI_ML_STRATEGY.md) | [DATA_MODEL.md](DATA_MODEL.md) | [SECURITY.md](SECURITY.md) | [TESTING.md](TESTING.md)

---

## 1. Architecture & Module Responsibilities (`src/careeros/ranking/`)

| Module | Responsibility |
| :--- | :--- |
| `models.py` | Validated contracts (`ScoringWeights`, `RankingPolicy`, `DimensionAssessment`, `ProjectFeatureVector`, `ProjectScore`, `EligibilityDecision`, `SimilarityAssessment`, `SelectionDecision`, `RankingResult`). |
| `eligibility.py` | Privacy-first destination-scoped eligibility via `project_public_knowledge()`, repo availability, archived/excluded checks, and sanitised `EligibilityDecision` output. |
| `features.py` | Bounded, non-PII feature extraction strictly from current, verified, project-associated `EvidenceRecord`s, `ProjectFeature`s, `SkillRecord`s, and `RepositoryRecord`s. |
| `scoring.py` | Deterministic nine-dimensional scoring in exact integer basis points (`0..10,000` bp = `0.00..100.00`). |
| `similarity.py` | Exact `group_id` duplicate detection and bounded Jaccard similarity over normalised README tokens (`> 0.85` threshold). |
| `selection.py` | Deterministic tie-breaking, conflict detection, duplicate suppression, stack diversity enforcement, and 5-pp incumbent replacement policy. |
| `metrics.py` | Deterministic `compute_ndcg_at_k` (`NDCG@4`) and `compute_replacement_churn`. |
| `service.py` | `rank_and_select_projects()` orchestrator (non-mutating, advisory-only) and `run_synthetic_ranking_demo()`. |

---

## 2. Scoring Formula & Validated Weights

- **Default Weights (`100` total):**
  - `technical_complexity`: `18`
  - `career_relevance`: `18`
  - `engineering_quality`: `15`
  - `usefulness`: `12`
  - `originality`: `10`
  - `maturity`: `10`
  - `individual_contribution`: `7`
  - `testing_and_deployment`: `5`
  - `documentation`: `5`
- **Exact Basis-Point Formula:** `total_score_bp = sum(normalised_score * weight)` (`0..10,000`), `total_score = total_score_bp / 100.0`.
- **Fail-Closed Validation:** Rejects boolean weights, missing/duplicate/unsupported dimensions, negative weights, sums `!= 100`, non-finite thresholds (`NaN`, `inf`), and invalid `UserPreference` weights (`RankingError`).

---

## 3. Feature Provenance & Unknown-Evidence Treatment

| Dimension | Verified Evidence Inputs | Unknown / Missing Evidence Treatment |
| :--- | :--- | :--- |
| `technical_complexity` (`18%`) | Verified `ProjectFeature.complexity_signal` & `manifest_facts["structural_signals"]` | Missing structural/feature evidence $\rightarrow$ `0` (never inferred from README buzzwords). |
| `career_relevance` (`18%`) | Verified `SkillRecord`s vs `PersonalProfile.career_goals` Jaccard token overlap | Empty `career_goals` $\rightarrow$ neutral `50`; missing skills $\rightarrow$ `0`. |
| `engineering_quality` (`15%`) | `manifest_facts["quality_configs"]` & `quality_checks_passed` | Missing manifest $\rightarrow$ `25`; config without verified pass capped at `75`. |
| `usefulness` (`12%`) | `manifest_facts["usefulness_signals"]` & `ProjectRecord.demo_url` | Missing evidence $\rightarrow$ `0`; missing `demo_url` capped at `70`. |
| `originality` (`10%`) | `RepositoryRecord.fork`, `manifest_facts["original_diff_pct"]` | Unknown provenance $\rightarrow$ neutral `50`; fork with `<= 20%` diff capped at `30`. |
| `maturity` (`10%`) | `manifest_facts["commit_span_days"]`, `release_tag`/`has_releases`, `maintained` | Missing history $\rightarrow$ `20`; single-commit import $\rightarrow$ `20`. |
| `individual_contribution` (`7%`) | `owner_commit_share_pct` / `owner_commits` ONLY when `INDIVIDUAL_CONTRIBUTION` | Missing or `PROJECT_IMPLEMENTATION`/`UNSPECIFIED` $\rightarrow$ `0` (proxy note retained). |
| `testing_and_deployment` (`5%`) | `manifest_facts["has_tests"]` / `test_status` & `has_ci` | No tests $\rightarrow$ `0`; tests without CI capped at `50`; tests + CI $\rightarrow$ `100`. |
| `documentation` (`5%`) | `has_readme` & `manifest_facts["readme_sections"]` | Missing README $\rightarrow$ `0`; unparsed sections $\rightarrow$ `25` (never inferred from byte size). |

---

## 4. Privacy, Eligibility & Precedence

- Ranking **never** grants publication permission and **never** mutates `KnowledgeSnapshot`.
- **Internal vs Public Boundary (`R-004`, `R-009`, `R-011`, `009-C`):** `RankingResult` (`internal_only=True`) is internal-only audit data (never serialized into public portfolio/CV outputs). `build_public_ranking_projection()` distinguishes `blocked_conflict` (incompatible owner preferences, unsupported private destination, explicit privacy-policy conflict) from `blocked_incomplete` (stale `snapshot_digest`, changed repo availability/blocked repo, revoked/missing authorization for a previously selected project, duplicate IDs, missing score/decision). `_effective_policy` raises a static sanitized `RankingError`.
- **Evidence Aliasing & Attribution (`FIX-003`, `R-005`, `R-008`, `R-012`, `R-013`):** `features.py` restricts evidence to project-owned, current, verified, commit-SHA-matched records, deduplicating only full semantic equivalents (`_SemanticKey`) while excluding conflicting digests BEFORE applying `max_evidence_per_project`. Shared skills never import another project's achievements; README tokens come solely from trusted `README.md` / `readme_text` evidence; multi-repo commit shares require comparable `(owner_commits, total_commits)` matching the exact linked `expected_repo_nodes` set; `test_status` recognizes only explicit `_KNOWN_TEST_STATUSES`.
- **Conflict Handling (`R-003`):** Pinned+excluded, ineligible/private pins, `len(pinned) > featured_limit`, or duplicate-group pins set `conflict_blocked=True` and `selected_featured_ids=[]` without silently dropping pins.
- `eligibility.py` delegates to `project_public_knowledge()` and additionally enforces `excluded`, `archived`, `PUBLIC_APPROVED`, observed public repository state, `blocked_repository_node_ids`, and destination-scoped `ApprovalRecord` digest freshness.
- Ineligible projects expose only `project_id`, `eligible=False`, and sanitised `RankingReasonCode`s—never private titles, URLs, or evidence bodies.
- Contradictory pinning (`pinned` + `excluded`, or pinned duplicates) records `CONFLICTING_PREFERENCE` in `conflict_errors`.

---

## 5. Ordering, Duplicate Suppression, Diversity & 5-pp Replacement

- **Tie-Breaking:** `(not pinned, pin_order, -total_score_bp, -career_relevance_score, -updated_at, project_id)`.
- **Duplicate Suppression (`R-007`, `R-014`):** Explicit `group_id` representatives are selected globally first (suppressing all other group members so a suppressed member can never be promoted if its representative is later suppressed by README similarity), followed by non-transitive pairwise README token Jaccard `> 0.85` against `active_representatives` only (`max_similarity_comparisons=2000`). Multi-repo `ProjectRecord`s are scored once.
- **Pins-First Diversity & Capacity (`R-001`, `R-002`, `R-010`, `009-C`):** Eligible owner pins resolve FIRST and count toward stack occupancy. Non-pinned incumbents then reconcile stack diversity (`DIVERSITY_LIMIT`) BEFORE capacity (`CAPACITY_LIMIT` when no pin displaced them, or `PINNED_BY_OWNER` when `added_pins` forced capacity displacement—never `REPLACED_HIGHER_SCORE`). Challengers evaluate all feasible non-pinned victims in reverse rank order (`challenger_bp - victim_bp >= replacement_threshold_bp`). `primary_stack=None` is never collapsed into one bucket.

---

## 6. Evaluation Metrics, Limits, Testing & Future `T-504`

- **Metrics (`metrics.py`):** `compute_ndcg_at_k` (`NDCG@4`) and `compute_replacement_churn`.
- **Resource Bounds:** `featured_limit <= 20`, `max_evidence_per_project <= 500`, `readme_tokens <= 200` per project; `$0` cost, stdlib + Pydantic only.
- **Testing Decision:** Uses `pytest` parametrisation and deterministic seeded loops (`random.Random(42)`) rather than adding Hypothesis or `scikit-learn` during `T-503`.
- **Known Limitations:** Live GitHub collectors do not yet populate all AST/commit-span/CI-execution `manifest_facts`, so those dimensions cleanly fall back to their documented unknown-evidence defaults.
- **Future `T-504` Integration:** Statistical preference learning (`scikit-learn` CPU baseline) will consume `FeedbackEvent`s and `ProjectFeatureVector`s offline with time-aware splits and `group_id` grouping.
