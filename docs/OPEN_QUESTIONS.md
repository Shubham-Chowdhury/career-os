# Open Questions — CareerOS (`docs/OPEN_QUESTIONS.md`)

**Authoritative For:** Unresolved owner-specific inputs required before integration phases.  
**Policy:** Unknown owner-specific information must never be fabricated.

| ID | Question | Impact if Unresolved | Needed By |
| :--- | :--- | :--- | :--- |
| `OQ-01` | **GitHub Username / Profile** | **Resolved (`Shubham-Chowdhury`)** — confirmed by owner (`2026-12-18`). | Phase 3 (`T-303`) |
| `OQ-02` | **Private Repository Permissions** (which repos to monitor vs. exclude) | **Owner-Confirmed** — monitoring scope approved in private `career-vault/OWNER_INPUTS.md` (planning record only; not copied to public `career-os`; least-privilege token provisioning deferred to `T-801`). | Phase 3 / Phase 8 (`T-801`) |
| `OQ-03` | **Portfolio Repository URL & Live URL** | **Owner-Confirmed** — repository and live URL supplied in private `career-vault/OWNER_INPUTS.md` (not copied to public `career-os`; live adapter wiring deferred to Phase 8). | Phase 6 / Phase 8 (`T-802`) |
| `OQ-04` | **Existing Portfolio Tech Stack & Hosting Provider** | **Stack Confirmed (`React`, `TypeScript`, `Vite`, `Tailwind`)**; live hosting integration & verification deferred to Phase 8 (`T-802`). | Phase 6 / Phase 8 (`T-802`) |
| `OQ-05` | **Existing CV & Preferred Template** | **Reference Supplied Externally** — preferred CV reference PDF supplied externally; versioned Typst/DOCX template integration & parity checks deferred to Phase 8 (`T-802`). | Phase 6 / Phase 8 (`T-802`) |
| `OQ-06` | **Career Objectives & Target Roles** | **Owner-Confirmed** — target career roles supplied in private `career-vault/OWNER_INPUTS.md` (not copied to public `career-os`; runtime vault seeding deferred to `T-801`). | Phase 5 / Phase 8 (`T-801`) |
| `OQ-07` | **Publication Approval Preference** | **Confirmed (`Manual Approval Mandatory`)** — owner requires explicit manual approval before every publication; no automatic low-risk publishing is authorized. | Phase 7 (`T-702`) |
| `OQ-08` | **Cloud Billing Controls Confirmation** (`$0` GitHub Actions limit & unlinked Gemini billing) | **GitHub Historical Only (`2026-12-26`); Fresh Recheck Required; Gemini Pending** — GitHub `$0` billing evidence from `2026-12-26` is historical only and requires fresh owner-side verification before dispatching any new private workflow or activating live initialization; Gemini and external service cost qualification remain pending. | Phase 8 (`T-801`) |

> **Privacy & Runtime Note:** Private `career-vault` has been created, its private visibility verified, and **hosted private vault read-only qualification is VERIFIED** (zero mutation, zero state initialized). `OWNER_INPUTS.md` in `career-vault` is a planning record only — not initialized runtime state or a trusted authorization receipt. Private vault runtime initialization (`T-801` `IN PROGRESS`) is **NOT STARTED**, live collector credentials are **NOT PROVISIONED**, and live GitHub collection is **NOT QUALIFIED**. `OQ-08` GitHub `$0` billing was verified `2026-12-26` (subject to pre-activation recheck; Gemini cost qualification remains **PENDING**). Private repository names, immutable IDs, CV contents, personal contact details, and credentials must never be copied into public `career-os`.
