# Open Questions — CareerOS (`docs/OPEN_QUESTIONS.md`)

**Authoritative For:** Unresolved owner-specific inputs required before integration phases.  
**Policy:** Unknown owner-specific information must never be fabricated.

| ID | Question | Impact if Unresolved | Needed By |
| :--- | :--- | :--- | :--- |
| `OQ-01` | **GitHub Username / Profile** | **Resolved (`Shubham-Chowdhury`)** — confirmed by owner (`2026-12-18`). | Phase 3 (`T-303`) |
| `OQ-02` | **Private Repository Permissions** (which repos to monitor vs. exclude) | Cannot scope least-privilege GitHub App / PAT tokens. | Phase 3 (`T-303`) |
| `OQ-03` | **Portfolio Repository URL & Live URL** | Cannot inspect existing site or configure `MOD-06B` / `MOD-08` deployment. | Phase 6 (`T-602`) |
| `OQ-04` | **Existing Portfolio Tech Stack & Hosting Provider** (e.g., Next.js/Astro/Vite, Vercel/GitHub Pages/Cloudflare) | Blocks implementing the `PortfolioAdapter` and CI build/deploy steps. | Phase 6 (`T-602`) |
| `OQ-05` | **Existing CV & Preferred Template** (current PDF/DOCX/LaTeX/Typst style) | Needed to match owner's preferred layout and locked sections in `MOD-06A`. | Phase 6 (`T-601`) |
| `OQ-06` | **Career Objectives & Target Roles** | Needed to seed `career_goals.json` for `MOD-05` Career Relevance (18%) scoring. | Phase 5 (`T-503`) |
| `OQ-07` | **Publication Approval Preference** (always `preview` PR approval vs. authorised auto-`publish` on low-risk updates) | Determines default `MOD-08` release gate behaviour. | Phase 7 (`T-702`) |
| `OQ-08` | **Cloud Billing Controls Confirmation** (confirm GitHub Actions spending limit is `$0` and Google AI Studio has no linked billing account) | Required to guarantee zero unexpected charges. | Phase 8 (`T-801`) |
