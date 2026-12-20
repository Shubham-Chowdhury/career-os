# CV Engine — CareerOS (`docs/CV_ENGINE.md`)

**Authoritative For:** `MOD-06A` CV content generation (`T-601` Part 1), privacy boundaries, role tailoring, locked content, content budgeting, semantic comparison, and future PDF/DOCX rendering (`T-601` Part 2).
**Related:** [docs/DATA_MODEL.md](DATA_MODEL.md) | [docs/AI_ML_STRATEGY.md](AI_ML_STRATEGY.md) | [docs/SECURITY.md](SECURITY.md) | [docs/TESTING.md](TESTING.md)

---

## 1. Dual-Variant Output Strategy (`src/careeros/cv/`)

CareerOS generates two synchronised, evidence-grounded variants without publishing automatically:
1. **Public CV (`CVAudience.PUBLIC` -> `PublicationDestination.PUBLIC_CV`):** Constructed strictly from `PUBLIC_APPROVED` records with valid destination-specific `PUBLIC_CV` `ApprovalRecord`s (`PUBLIC_PORTFOLIO` approvals are never substituted). Sensitive contact fields (emails, phone, links) require explicit `ContactDisclosurePolicy` authorization.
2. **Private / Tailored CVs (`CVAudience.PRIVATE`, `CVAudience.TAILORED_PRIVATE` -> `PublicationDestination.PRIVATE_CV`):** May include `PRIVATE`-tier records authorized for `PRIVATE_CV` (`CONFIDENTIAL`, `RESTRICTED`, and `UNKNOWN` remain excluded). Never enters the public export path.

### Package Architecture
- `models.py`: Versioned contracts (`CV_SCHEMA_VERSION="1.0.0"`), `CVTemplateConfig`, `ContactDisclosurePolicy`, `TargetRoleProfile`, `ContentBudgetPolicy`, `CVContentDocument` (timestamp-free `semantic_digest`), `RendererSafeCVDocument`, `CVComparisonReport`.
- `eligibility.py`: Destination approval verification, repository availability/visibility recheck (never trusting stale `RankingResult`), certificate lifecycle (`valid`, `expiring_soon`, `expired`, `revoked`, `quarantined`, duplicate suppression), and field-level `ContactHeader` disclosure.
- `composition.py`: Evidence-backed section composition (`Summary`, `Education`, `Skills`, `Projects`, `Experience`, `Certifications`, `Achievements`, `Competitions`, `Publications`), omitting empty sections, rejecting ungrounded skills/claims, consuming validated `GroundedInferenceResult`s, and verifying `locked_bullet_digests`.
- `tailoring.py`: Deterministic role-keyword reordering and `missing_skill_gaps` + internal `keyword_coverage_heuristic` (job description text treated strictly as untrusted data).
- `budget.py`: Deterministic content-budget trimming (`optional bullet -> optional entry -> optional section`) while preserving `mandatory=True` and `locked=True` items verbatim (blocking if mandatory content alone overflows).
- `comparison.py`: Semantic diff by stable entity IDs (excluding timestamps) with privacy-safe `public_summary`.
- `validation.py`: Schema, digest, stale-ranking, URL (`HTTPS` only), secret/path, budget, and `strip_to_renderer_safe()` validation (stripping internal IDs and audit metadata).
- `service.py` & `synthetic.py`: `generate_cv_candidate()`, `generate_dual_cv_candidates()`, and `careeros cv demo`.

---

## 2. Rendering Stack & Limitations (`T-601` Part 2 / `OQ-05`)

- **PDF / DOCX Rendering (`T-601` Part 2, PENDING):** Actual Typst PDF compilation and `python-docx` rendering + page-count render-and-trim iterations belong to Prompt 012. `budget.py` performs deterministic content-budget planning only and does **not** prove physical PDF page counts.
- **Owner Template (`OQ-05`):** Provisional ATS-oriented defaults (`1` page target, `2` pages max, `A4`, single-column) apply until the owner supplies their preferred CV template.
