# CareerOS Certificate Intelligence Engine (`MOD-01` / Phase 4)

**Scope:** `src/careeros/certificates/` (`T-401`, `T-402`, `CP-4`, `F-035`–`F-046`)

---

## 1. Hardened Offline Architecture

All untrusted certificate parsing, PDF rendering, image decoding, and Tesseract OCR execute inside a locked-down Docker container (`Dockerfile.cert-worker` / `DockerContainerSandboxWorker`), never in the controlling Python process:

- **Network & Credential Isolation (`F-035`):** `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--user=65534:65534`, allowlisted env (`PATH`, `LC_ALL`, `LANG`), `/input:ro`, `/output:rw`, no Docker socket. Fails closed (`ISOLATION_UNAVAILABLE`) when unavailable.
- **Hard Resource Limits (`F-036`):** `--memory=512m`, `--memory-swap=512m`, `--cpus=1.0`, `--pids-limit=64`, `--tmpfs=/tmp:rw,noexec,nosuid,size=64m`, POSIX `rlimit` inside `worker_entry.py`, bounded incremental stdout/stderr readers (`64 KiB` cap), and shared monotonic wall-clock deadlines.
- **Immutable Document Acquisition (`F-037`):** `acquire_immutable_certificate_input` validates original path components (rejecting parent/target symlinks, `.git`, traversal), reads bounded chunks (`<= 10 MiB`), computes `sha256:`, and passes those exact bytes to the worker. Missing `source_commit_sha` explicitly sets `provenance_incomplete=True`.
- **Inclusive Expiration Policy (`F-038`):**
  - `evaluation_date >= expiry_date` -> `EXPIRED` (inclusive).
  - `1 <= days_remaining <= 30` -> `EXPIRING_SOON`.
  - `days_remaining > 30` -> `VALID`.
  - Missing expiry without explicit no-expiry text -> `EXPIRY_UNKNOWN`.
  - Explicit `"Does not expire"` / `"Lifetime"` -> `EXPLICIT_NO_EXPIRY` (retaining evidence).
  - Ambiguous/unparseable or `expiry_date < issue_date` -> `CONFLICTING_DATES`.
  - `project_public_knowledge(..., evaluation_date=...)` suppresses expired `PUBLIC_APPROVED` certifications.
- **Recipient, Conflicts & Semantic Dedup (`F-039`, `F-041`, `F-043`, `F-044`):**
  - Pre-OCR exact `sha256:` duplicate check skips redundant OCR under matching `policy_version`.
  - Multi-candidate field conflict detection, strict HTTPS hostname URL validation, conservative exact-normalized recipient matching, and `ExtractionCompleteness` gating.
- **Validated Materialization (`F-042`):** `NEEDS_REVIEW` / incomplete candidates remain in `PendingReviewProposal` and are not promoted to `CertificationRecord`; `materialize_certificate_outcomes_into_snapshot` revalidates via `KnowledgeSnapshot.model_validate(..., warnings="error")`.
- **Container Cleanup Reliability (`F-056`, `Prompt 011-C`):** `DockerContainerSandboxWorker` separates `docker create` from `docker start -a` (rechecking deadline before start and cleaning up even on ambiguous `create` timeouts) and `_cleanup_container()` retries bounded `docker rm -f` + `docker inspect` (`3` attempts) until the owned container is confirmed **absent** (never treating an exited/stopped container as cleaned up). Hosted CI #51 observed residual container `careeros-cert-71b274f51727` under `docker run --rm` race; fix awaits hosted CI #52 verification.
