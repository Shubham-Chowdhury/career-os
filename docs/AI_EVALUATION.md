# AI Evaluation Harness — CareerOS (`docs/AI_EVALUATION.md`)

**Authoritative For:** Reproducible synthetic AI, grounding, privacy, fallback, ranking, and ML evaluation suite (`CP-5`, `src/careeros/intelligence/evaluation.py`).  
**Related:** [PREFERENCE_LEARNING.md](PREFERENCE_LEARNING.md) | [TESTING.md](TESTING.md) | [SECURITY.md](SECURITY.md)

---

## 1. Five Evaluation Pillars (`run_cp5_ai_evaluation_harness`)

| Pillar | Verified Invariants (Synthetic Corpus Only) |
| :--- | :--- |
| **A. Grounding Integrity** | Valid evidence-backed project & certification claims (`ContributionScope.INDIVIDUAL_CONTRIBUTION`) accepted (`4/4` checks); fabricated achievements, invented numeric metrics, fabricated certs, nonexistent `evidence_id`s, and revoked evidence rejected (`unsupported_claim_acceptance_rate == 0.0`). |
| **B. Privacy Integrity** | Private projects (`proj_internal_grades`), private certs (`cert_synth_priv_02`), and canary secrets/emails scrubbed from outputs. |
| **C. Deterministic Fallback** | Mocked timeout, invalid JSON, schema mismatch, `429` rate limit, empty response, and disabled provider all fall back cleanly to `DeterministicFallbackProvider` (`$0`, 0 live API calls). |
| **D. Ranking Integrity** | `run_synthetic_ranking_demo()` verifies 5-pp retention, duplicate suppression, private exclusion, and private-pin conflict blocking (`status="blocked_conflict"`). |
| **E. ML Integrity** | `< 20` cold-start fallback, isolated worker training with sanitized failure reporting if worker fails/times out, finalized `artifact_digest` binding `evaluation_metrics` & `evaluation_digest`, tampered digest rejection, mismatched approval rejection, and `promoted -> rolled_back` restoration. |

---

## 2. Scope & Limitations

- Uses deterministic synthetic corpora and mocked Gemini transport (`0` live Gemini API calls).
- Zero accepted unsupported claims in this synthetic corpus verifies the grounding/privacy gate logic—it is **not** a universal claim about unvalidated external LLM behavior or real-world owner preferences.
- Run via `careeros intelligence evaluate-demo` (CLI smoke-tested in CI).
