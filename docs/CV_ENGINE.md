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
- `eligibility.py`: Destination approval verification for projects, claims, features, evidence, and profiles (`is_evidence_eligible_for_audience()`, `evaluate_claim_eligibility()`, explicit `PRIVATE_CV` denial blocking `PUBLIC_CV` fallback), repository availability/visibility recheck, canonical certificate lifecycle (`CertificateProcessingPolicy` `0.85` confidence / `30`-day window + `assess_certificate_lifecycle()`), hardened `is_safe_https_url()` (rejecting credentials, private/local hosts, encoded control chars), and trusted `owner_contact_policy` `ContactHeader` disclosure (request flags only narrow scope).
- `composition.py`: Evidence-backed section composition, omitting empty sections, rejecting ungrounded/unauthorized claims, features, and skills, validating `GroundedInferenceResult` against `build_authoritative_fact_registry()` from the current snapshot (`subject_id == target_project_id`, project-owned evidence, exact controlled rendering, `ContributionScope`, `ai_disclosure_allowed` for `GEMINI_FREE`), detecting hidden mandatory/locked section conflicts, and verifying `locked_bullet_digests`.
- `tailoring.py` & `budget.py`: Deterministic role-keyword reordering (`required * 3 + preferred * 1`) with effective priority reassignment so `apply_content_budget()` preserves role-relevant projects, never removes the last entry of a mandatory section, and blocks if mandatory/locked content overflows.
- `validation.py`: Schema, digest, stale-ranking, URL, expected-lock presence + `locked=True` + digest verification (independent of `bul.locked`), budget, and all-visible-field secret/path validation + `strip_to_renderer_safe()`.
- `service.py` & `synthetic.py`: `generate_cv_candidate()`, `generate_dual_cv_candidates()`, and `careeros cv demo`.

---

## 2. Rendering Stack & Limitations (`T-601` Part 2 / `OQ-05`)

- **PDF / DOCX Rendering (`T-601` Part 2, PENDING):** Actual Typst PDF compilation and `python-docx` rendering + page-count render-and-trim iterations belong to Prompt 012. `budget.py` performs deterministic content-budget planning only and does **not** prove physical PDF page counts.
- **Owner Template (`OQ-05`):** Provisional ATS-oriented defaults (`1` page target, `2` pages max, `A4`, single-column) apply until the owner supplies their preferred CV template.
- **Verification Status (`Prompt 011-C`):** `F-047`–`F-055` preserved; `composition.py` and `eligibility.py` coverage closure tests added after CI #51 (`50644742450`); hosted verification pending.
