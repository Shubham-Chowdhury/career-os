"""Evidence-grounded CV content generation engine (`MOD-06A`)."""

from careeros.cv.budget import apply_content_budget, estimate_content_lines
from careeros.cv.comparison import compare_cv_documents
from careeros.cv.composition import compose_cv_sections
from careeros.cv.eligibility import (
    evaluate_certificate_status,
    evaluate_project_eligibility,
    extract_contact_header,
    is_evidence_valid,
    is_safe_https_url,
    resolve_destination,
)
from careeros.cv.models import (
    CV_SCHEMA_VERSION,
    ContactDisclosurePolicy,
    ContactHeader,
    ContentBudgetPolicy,
    CVAudience,
    CVBullet,
    CVBulletView,
    CVChangeItem,
    CVComparisonReport,
    CVContentDocument,
    CVEntry,
    CVEntryView,
    CVGenerationRequest,
    CVGenerationResult,
    CVSection,
    CVSectionKind,
    CVSectionView,
    CVTemplateConfig,
    CVValidationReport,
    RendererSafeCVDocument,
    TargetRoleProfile,
    TrimmedItemRecord,
)
from careeros.cv.service import generate_cv_candidate, generate_dual_cv_candidates
from careeros.cv.synthetic import build_synthetic_cv_snapshot, run_synthetic_cv_demo
from careeros.cv.tailoring import apply_role_tailoring
from careeros.cv.validation import strip_to_renderer_safe, validate_cv_document

__all__ = [
    "CV_SCHEMA_VERSION",
    "CVAudience",
    "CVBullet",
    "CVBulletView",
    "CVChangeItem",
    "CVComparisonReport",
    "CVContentDocument",
    "CVEntry",
    "CVEntryView",
    "CVGenerationRequest",
    "CVGenerationResult",
    "CVSection",
    "CVSectionKind",
    "CVSectionView",
    "CVTemplateConfig",
    "CVValidationReport",
    "ContactDisclosurePolicy",
    "ContactHeader",
    "ContentBudgetPolicy",
    "RendererSafeCVDocument",
    "TargetRoleProfile",
    "TrimmedItemRecord",
    "apply_content_budget",
    "apply_role_tailoring",
    "build_synthetic_cv_snapshot",
    "compare_cv_documents",
    "compose_cv_sections",
    "estimate_content_lines",
    "evaluate_certificate_status",
    "evaluate_project_eligibility",
    "extract_contact_header",
    "generate_cv_candidate",
    "generate_dual_cv_candidates",
    "is_evidence_valid",
    "is_safe_https_url",
    "resolve_destination",
    "run_synthetic_cv_demo",
    "strip_to_renderer_safe",
    "validate_cv_document",
]
