# CV Engine — CareerOS (`docs/CV_ENGINE.md`)

**Authoritative For:** `MOD-06A` CV generation, ATS formatting, page-budget management, PDF/DOCX rendering, and validation.  
**Related:** [docs/AI_ML_STRATEGY.md](AI_ML_STRATEGY.md) | [docs/TESTING.md](TESTING.md)

---

## 1. Dual-Variant Output Strategy

CareerOS generates two synchronised variants from `SelectionDecision` (`MOD-05`):
1. **Public CV (`PUBLIC_APPROVED` tier only):** Strips sensitive personal contact details (e.g., personal phone/home address) unless explicitly marked `PUBLIC_APPROVED` by the owner. Published as the downloadable CV on the portfolio website.
2. **Private / Tailored CVs (`PRIVATE` allowed):** Includes full contact header and job-specific project/skill ordering based on target role profiles in `career-vault/profiles/`. Stored privately in `career-vault/releases/`.

---

## 2. Rendering Stack (`ADR-006`)

- **PDF Renderer:** **Typst** (primary evaluation) for fast, deterministic, single-binary compilation on Linux CI; LaTeX or WeasyPrint supported as evaluated fallback if required by the owner's existing template.
- **DOCX Renderer:** **`python-docx`** generating clean, single-column ATS-parseable Word documents with semantic heading styles (`Heading 1`, `Heading 2`), standard fonts, and clickable hyperlinks.

---

## 3. ATS, Page-Budget & Quality Gates (`MOD-07`)

- **User-Locked Content:** Any section or bullet marked `"locked": true` in `career-vault` is preserved verbatim and never rewritten by AI.
- **Page Budget:** Configurable target (default: `1` page for student/early-career, `2` pages max). If rendered PDF exceeds the target page count, `MOD-06A` trims the lowest-ranked optional bullets/projects deterministically and re-renders.
- **Automated Verification (`MOD-07`):**
  1. `pypdf` extracts text from the generated PDF to confirm zero garbled glyphs, correct page count, and presence of all expected section headers.
  2. `python-docx` re-opens the generated `.docx` to validate XML integrity and hyperlink targets.
  3. All external URLs (GitHub repos, live demos, credential links) are checked for valid syntax and HTTP reachability (with retry for transient `429`/`5xx`).
