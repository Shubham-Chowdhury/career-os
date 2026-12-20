# Personalized Preference Learning — CareerOS (`docs/PREFERENCE_LEARNING.md`)

**Authoritative For:** Historical feedback capture, labeling policy, connected-group temporal splitting, bounded CPU `LogisticRegression`, JSON model artifacts, promotion/rollback lifecycle, and advisory inference (`T-504`).  
**Related:** [AI_ML_STRATEGY.md](AI_ML_STRATEGY.md) | [RANKING_ENGINE.md](RANKING_ENGINE.md) | [SECURITY.md](SECURITY.md) | [COST_CONTROL.md](COST_CONTROL.md)

---

## 1. Architecture & Algorithm Selection (`src/careeros/learning/`)

- **Model Choice:** Bounded CPU-only `scikit-learn` `StandardScaler` + `LogisticRegression` (`random_state=42`, `solver="lbfgs"`, `max_iter=200`, `C=1.0`), isolated in optional `[project.optional-dependencies] ml = ["scikit-learn>=1.5,<1.8"]` and imported lazily inside `trainer.py`.
- **Structured Numerical Features First:** Uses the `10`-dimensional `FIXED_FEATURE_ORDER` (9 normalized ranking dimensions + `evidence_completeness_pct`) rather than raw-text TF-IDF to preserve `$0` CPU/memory budgets, avoid private text in artifacts, and suit small owner datasets.
- **No GPU / No Neural Nets / No Pickle:** PyTorch, TensorFlow, CUDA, vector DBs, and `pickle`/`joblib` model serialization are prohibited.

---

## 2. Historical Feedback Capture & Labeling Policy

- **Capture at Recommendation Time:** `RecommendationRecord` + `build_recommendation_record()` + `join_feedback_to_recommendation()` bind `recommendation_id`, `target_project_id`, `snapshot_digest`, `policy_digest`, immutable `10`-element `FIXED_FEATURE_ORDER` features, and `baseline_score` at recommendation time. `HistoricalFeedbackObservation` binds `feedback_event_id`, `recommended_at <= feedback_occurred_at`, `snapshot_digest`, `policy_digest`, features, `baseline_score`, and `group_keys` without raw prompts, reasons, or private documents.
- **Label Semantics (`classify_feedback_label`):**
  - `approved` on known project -> `1` (`POSITIVE`)
  - `rejected` on known project -> `0` (`NEGATIVE`)
  - `edited` -> skipped (`NON_TRAINING_EDITED`)
  - `pinned` / `excluded` -> skipped (`CONSTRAINT_PINNED` / `CONSTRAINT_EXCLUDED`, enforced directly by `MOD-05`)
  - Non-project targets (certs, proposals, archived events) -> skipped (`UNRELATED`; `valid_proposal_project_ids` validates proposal targets)
- **Deduplication & Conflict Rejection:** Contradictory feedback on the same `(project_id, UTC date)` raises `LearningError`; identical repeated feedback on the same `(project_id, UTC date)` collapses to the latest observation; duplicate `observation_id` or conflicting duplicate `feedback_event_id`s raise `LearningError`.

---

## 3. Sample Adequacy & Leakage-Safe Splitting

- **Cold-Start Guard (`AdequacyPolicy`):** `< 20` valid labeled observations, `< 6` connected groups, or `< 5` positive/negative samples returns `insufficient_data` with deterministic fallback and **zero** `scikit-learn` imports.
- **Connected-Group Chronological Split (`splitting.py`):** Union-find builds transitive connected components over `group_keys` (`project_id`, `group_id`, linked `repo_ids`). Any component straddling the temporal cutoff is purged rather than leaking across train/eval; `StandardScaler` fits strictly on `train`.

---

## 4. JSON Model Artifact, Evaluation & Lifecycle

- **Non-Executable JSON Artifact (`CandidateModelArtifact`, schema `2.0.0`):** Stores `scaler_means`, `scaler_scales` (`> 0`), `coefficients`, `intercept`, `classes=[0, 1]`, `parameter_digest` (SHA-256 of trained parameters), `evaluation_metrics`, finalized `artifact_digest` (SHA-256 binding parameters + evaluation), and `<= 65,536` byte size bound. Pure-Python `predict_probability()` matches `sklearn.predict_proba()` within `1e-6`.
- **Resource & Stability Guards (`trainer.py`):** Sets single-thread BLAS env vars (`OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1`, `MKL_NUM_THREADS=1`), caps `max_samples`, rejects `ConvergenceWarning`, enforces `training_timeout_seconds`, and captures `LearningResourceMetrics` (`tracemalloc` peak memory, `resource.getrusage` RSS, and `measure_isolated_training_process()`).
- **Baseline Comparison (`evaluation.py`):** Resolves repeated projects in one shared cohort deterministically to the latest observation (`(feedback_occurred_at, feedback_event_id)`) independent of model scores, binds `eval_split_digest` and `evaluation_digest`, evaluates `NDCG@4`, `pairwise_accuracy`, `classification_accuracy`, and group-aware bootstrap `uncertainty_margin` + `bootstrap_pairwise_range`, distinguishing `"measured"`, `"unavailable"`, and `"insufficient_support"`. Promotion requires strict improvement over deterministic baseline.
- **Lifecycle (`registry.py`):** `candidate -> promoted -> rolled_back` reusing `ModelVersion` and digest-bound `PUBLIC_APPROVED` `ApprovalRecord`. Owner approval cannot override failed evaluation checks; rollback restores deterministic ranking.
- **Advisory Only:** `AdvisoryPreferencePrediction` never mutates `EvidenceRecord`s, privacy tiers, exclusions, pins, diversity, or the 5-pp replacement threshold.
