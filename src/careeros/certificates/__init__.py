"""Certificate intelligence engine for CareerOS."""

from careeros.certificates.deduplication import check_certificate_duplicate
from careeros.certificates.extraction import (
    PdfRenderer,
    PopplerPdfRenderer,
    extract_document_pages,
)
from careeros.certificates.fields import (
    detect_prompt_injection_markers,
    extract_certificate_fields,
    normalize_verification_url,
    parse_certificate_date,
)
from careeros.certificates.integration import (
    materialize_certificate_outcomes_into_snapshot,
    process_certificate_batch,
    process_certificate_file,
)
from careeros.certificates.lifecycle import assess_certificate_lifecycle
from careeros.certificates.models import (
    CertificateBatchResult,
    CertificateDeduplicationResult,
    CertificateDocumentFormat,
    CertificateLifecycleAssessment,
    CertificateLifecycleStatus,
    CertificateProcessingPolicy,
    CertificateProcessingStatus,
    CertificateQuarantineRecord,
    ExtractedCertificateFields,
    ExtractedFieldConfidence,
    PageExtractionMethod,
    PageExtractionResult,
    ProcessedCertificateOutcome,
    ValidatedCertificateInput,
)
from careeros.certificates.ocr import (
    OcrEngine,
    OcrPageOutput,
    TesseractSubprocessEngine,
    parse_tesseract_tsv,
)
from careeros.certificates.validation import (
    compute_sha256_bytes,
    detect_magic_format,
    validate_certificate_file,
)

__all__ = [
    "CertificateBatchResult",
    "CertificateDeduplicationResult",
    "CertificateDocumentFormat",
    "CertificateLifecycleAssessment",
    "CertificateLifecycleStatus",
    "CertificateProcessingPolicy",
    "CertificateProcessingStatus",
    "CertificateQuarantineRecord",
    "ExtractedCertificateFields",
    "ExtractedFieldConfidence",
    "OcrEngine",
    "OcrPageOutput",
    "PageExtractionMethod",
    "PageExtractionResult",
    "PdfRenderer",
    "PopplerPdfRenderer",
    "ProcessedCertificateOutcome",
    "TesseractSubprocessEngine",
    "ValidatedCertificateInput",
    "assess_certificate_lifecycle",
    "check_certificate_duplicate",
    "compute_sha256_bytes",
    "detect_magic_format",
    "detect_prompt_injection_markers",
    "extract_certificate_fields",
    "extract_document_pages",
    "materialize_certificate_outcomes_into_snapshot",
    "normalize_verification_url",
    "parse_certificate_date",
    "parse_tesseract_tsv",
    "process_certificate_batch",
    "process_certificate_file",
    "validate_certificate_file",
]
