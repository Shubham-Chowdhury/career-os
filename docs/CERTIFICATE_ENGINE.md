# CareerOS Certificate Intelligence Engine (`MOD-01` / Phase 4)

**Scope:** `src/careeros/certificates/` (`T-401`, `T-402`, `CP-4`, `TEST-010`, `TEST-011`)

---

## 1. Architecture Overview

The Certificate Intelligence Engine ingests untrusted certificate files (`.pdf`, `.png`, `.jpg`, `.jpeg`) in a fail-closed, bounded, offline pipeline and produces privacy-classified `CertificationRecord` (`PRIVATE`) and `EvidenceRecord` (`RESTRICTED`, `OCR_PIPELINE`) entities without persisting raw OCR text or raw document bytes in state JSON.

```
Raw Input File
  │
  ▼
[1. validation.py]  ──(fail-closed)──▶ CertificateQuarantineRecord (no batch crash)
  │ (containment, magic bytes, extension match, size, PDF page/encryption, Pillow bomb check)
  ▼
[2. extraction.py]  ──(digital PDF >= 40 non-ws chars)──▶ pypdf extract_text()
  │                 ──(sparse/scanned PDF or image)─────▶ Poppler pdftoppm -> TesseractSubprocessEngine
  ▼
[3. fields.py]      ──(deterministic label parser + injection isolation + >= 0.85 threshold)
  │
  ▼
[4. deduplication.py + lifecycle.py] ──(SHA-256 exact / conservative semantic + 30-day expiry)
  │
  ▼
[5. integration.py] ──(CertificationRecord + EvidenceRecord(excerpt=None) -> KnowledgeSnapshot)
```

---

## 2. Security & Resource Policy (`CertificateProcessingPolicy`)

| Control | Default Bound | Enforcement |
| :--- | :--- | :--- |
| Max document size | `10 MiB` (`10,485,760` bytes) | Checked before full validation |
| Max PDF pages | `10` pages | Checked via `pypdf.PdfReader` |
| Max image pixels | `20,000,000` pixels | `Image.MAX_IMAGE_PIXELS` + `DecompressionBombWarning` as error |
| Max rendered dimensions | `4096 x 4096` | Checked on input images and `pdftoppm` PNG outputs |
| OCR timeout per page | `30.0s` | `subprocess.Popen` + `communicate(timeout=...)` + process-group kill |
| OCR timeout per document | `120.0s` | Tracked across pages |
| Max extracted chars/doc | `50,000` chars | Bounded truncation with warning |
| Max batch size / time | `20` docs / `180.0s` | Enforced in `process_certificate_batch()` |
| Confidence threshold | `0.85` | Lower score sets `needs_review = True` (`TEST-011`) |
| Expiring-soon window | `30` days | Evaluated against explicit `evaluation_date` |

---

## 3. Privacy & Prompt-Injection Isolation (`TEST-010`)

- **No Raw Text in State JSON:** `EvidenceRecord.excerpt` is always `None` for certificate documents; `source_path` stores only a logical `certificates/raw/<relative_path>` reference and `source_digest` stores the SHA-256 hash.
- **No Unapproved Public Promotion:** Materialized `CertificationRecord` defaults to `PrivacyClassification.PRIVATE` and `EvidenceRecord` defaults to `PrivacyClassification.RESTRICTED`.
- **Injection Isolation:** Instruction-like patterns (e.g., `ignore previous instructions`, `reveal the system prompt`) are recorded in `detected_injection_markers`, trigger `needs_review = True`, and cannot alter privacy classifications or trigger external calls.
- **Ambiguous Dates:** Numeric dates such as `03/04/2026` where both month and day are `<= 12` and distinct are never guessed; `issue_date` remains `None` and `needs_review = True`.

---

## 4. Hosted Dependencies & Verification

- **Python dependencies (`pyproject.toml`):** `pypdf>=5.1,<7.0` and `Pillow>=11.0,<13.0` (hash-locked via `.github/workflows/lock-dependencies.yml`).
- **Hosted Linux system tools (`.github/workflows/ci.yml`):** `tesseract-ocr` and `poppler-utils` (`pdftoppm`).
- **CLI Smoke Check:** `careeros certificates demo` runs a deterministic synthetic demonstration and outputs sanitized JSON.
