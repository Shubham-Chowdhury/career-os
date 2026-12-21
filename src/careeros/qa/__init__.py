"""Core Release Candidate Quality Assurance Engine (`MOD-07`, `T-701` Part 1)."""

from careeros.qa.artifacts import run_artifact_integrity_gate
from careeros.qa.grounding import run_claim_grounding_gate, run_final_cv_gate
from careeros.qa.models import (
    QA_SCHEMA_VERSION,
    REQUIRED_BROWSER_GATE_IDS,
    REQUIRED_CORE_GATE_IDS,
    QACandidateIntent,
    QAFinding,
    QAGateResult,
    QAGateStatus,
    QAReport,
    QAReportBindings,
    QASeverity,
    QAStatus,
    verify_report_binding,
)
from careeros.qa.portfolio import (
    InventoryCompletenessProof,
    run_inventory_completeness_gate,
    run_portfolio_qa_gate,
)
from careeros.qa.privacy import run_privacy_secret_gate, scan_text_for_leaks
from careeros.qa.service import QACandidateInput, run_core_qa
from careeros.qa.synthetic import run_synthetic_qa_demo

__all__ = [
    "QA_SCHEMA_VERSION",
    "REQUIRED_BROWSER_GATE_IDS",
    "REQUIRED_CORE_GATE_IDS",
    "InventoryCompletenessProof",
    "QACandidateInput",
    "QACandidateIntent",
    "QAFinding",
    "QAGateResult",
    "QAGateStatus",
    "QAReport",
    "QAReportBindings",
    "QASeverity",
    "QAStatus",
    "run_artifact_integrity_gate",
    "run_claim_grounding_gate",
    "run_core_qa",
    "run_final_cv_gate",
    "run_inventory_completeness_gate",
    "run_portfolio_qa_gate",
    "run_privacy_secret_gate",
    "run_synthetic_qa_demo",
    "scan_text_for_leaks",
    "verify_report_binding",
]
