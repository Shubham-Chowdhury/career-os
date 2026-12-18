# Certificate Engine — CareerOS (`docs/CERTIFICATE_ENGINE.md`)

**Authoritative For:** Certificate ingestion, OCR, structured extraction, confidence scoring, and expiry lifecycle (`MOD-01`, `MOD-02`).  
**Related:** [docs/DATA_MODEL.md](DATA_MODEL.md) | [docs/SECURITY.md](SECURITY.md)

---

## 1. Ingestion Pipeline

Certificates placed in `career-vault/certificates/raw/` (PDF, PNG, JPG) are processed exclusively on GitHub Actions Linux runners:

1. **Hash & Deduplicate:** Compute `sha256` of raw file bytes; skip if already indexed in `career-vault/certificates/index.json`.
2. **Text Extraction:**
   - **Digital PDFs:** Extract embedded text via `pypdf`/`pdfplumber` first.
   - **Scanned PDFs / Images:** Render/preprocess (grayscale, deskew) and run **Tesseract OCR** (`tesseract-ocr` + `pytesseract`).
3. **Field Extraction & Sanitisation:** Extract `title`, `issuer`, `recipient_name`, `issue_date`, `expiry_date`, `credential_id`, and `verification_url` via deterministic regex/heuristics (with optional anonymised LLM normalisation). Treat all OCR text as **untrusted input** (strip prompt-injection patterns).

---

## 2. Confidence, Verification States & Expiry

| Verification State | Meaning | Eligible for Public CV / Portfolio? |
| :--- | :--- | :--- |
| `verified` | High-confidence extraction ($\ge 0.85$) + owner-confirmed or valid URL/ID | **Yes** |
| `needs_review` | Confidence $< 0.85$ or ambiguous dates/issuer | **No** (flagged in `pending_candidate_release` for owner confirmation) |
| `expired` | `expiry_date < current_utc_date` | **No** (moved to `historical` unless renewal uploaded) |
| `revoked_or_excluded` | Explicitly excluded by owner | **No** |

- **Renewals:** Matching `(issuer, normalised_title)` with a newer `issue_date` supersedes the older record while retaining the prior certificate in `career-vault` history.
