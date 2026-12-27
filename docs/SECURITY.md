# Security & Privacy Architecture — CareerOS (`docs/SECURITY.md`)

**Authoritative For:** Threat model, AI sanitisation & privacy boundary, trust-boundary controls, and least-privilege credentials.  
**Last Verified:** `2026-12-17` | **Related:** [ARCHITECTURE.md](ARCHITECTURE.md) | [DATA_MODEL.md](DATA_MODEL.md) | [AI_ML_STRATEGY.md](AI_ML_STRATEGY.md)

---

## 1. Privacy Classifications & Default-Deny Policy (`REQ-SEC-001`)

Every record and field in `career-vault` carries one of five mandatory classifications:

| Classification | Meaning | External Unpaid AI Allowed? | Public Portfolio / Public CV Allowed? |
| :--- | :--- | :---: | :---: |
| `PUBLIC_APPROVED` | Explicitly owner-approved for public-facing outputs (**does not** automatically authorise external AI transfer) | **Only if `ai_disclosure_allowed=true` & provider eligible** | **Yes** |
| `PRIVATE` | Personal contact details, private CV variants, private repo metadata | **No** | **No** |
| `CONFIDENTIAL` | Employment terms, salary/grades, academic IDs, private recommendations | **No** | **No** |
| `RESTRICTED` | Credentials, tokens, raw certificates, OCR dumps, feedback logs | **No** | **No** |
| `UNKNOWN` | Unclassified or newly ingested data | **No** (defaults to `RESTRICTED`) | **No** |

---

## 2. Dedicated AI Sanitisation Component (`AISanitiser` in `MOD-04`)

### 2.1 Official Provider Terms Verification
* **Verified Date:** `2026-12-17`
* **Source:** Gemini API Additional Terms of Service (`https://ai.google.dev/gemini-api/terms`)
* **Key Finding:** On Unpaid Services (Google AI Studio / Gemini API without linked Cloud Billing), Google uses submitted prompts, files, and responses to improve products and ML technologies, and human reviewers may read/annotate de-identified inputs. Google explicitly warns: *"Do not submit sensitive, confidential, or personal information to the Unpaid Services."*

### 2.2 Explicit Allowlisting & 9-Step Sanitisation Sequence
`AISanitiser` **never** serialises a complete private object and attempts to strip fields afterwards. Instead, it checks both `classification == PUBLIC_APPROVED` **and** a separate `ai_disclosure_allowed == true` + provider eligibility gate, constructs an empty payload `{}`, and populates only individually allowlisted fields. Personal, sensitive, and confidential information remain prohibited from unpaid Gemini inputs even when some of it is publicly visible (e.g., on a public website).

```text
Private source
  → Classification (UNKNOWN → RESTRICTED)
  → Evidence extraction (structured facts + evidence_ids)
  → Approved field selection (build from empty {} using PUBLIC_APPROVED allowlist)
  → Sanitisation (strip URLs/emails/IDs/paths/injection delimiters)
  → Disclosure validation (schema + regex/entropy PII gate)
  → Optional external inference (Gemini free-tier)
  → Response validation (JSON Schema + evidence_id grounding)
  → Private final assembly (re-inject PRIVATE fields deterministically)
```

### 2.3 Prohibited Raw Information (Never Submitted to Unpaid External AI)
1. Raw certificates (PDFs/images).
2. Raw CVs.
3. Credential identifiers / license numbers.
4. Private source code.
5. Personal identification information (full legal name, DOB, government IDs).
6. Private repository URLs or slugs.
7. Contact details (emails, phone numbers, handles).
8. Academic identifiers (student IDs, transcripts).
9. Private photographs.
10. Authentication material (tokens, keys, cookies).
11. Confidential employment information (NDAs, internal tools, compensation).
12. Personal addresses.
13. Raw GitHub repository text (unfiltered READMEs/commits).
14. Personal recommendations / reference letters.
15. Private career database records.

### 2.4 Synthetic Allowed Inference Payload & Rejection Conditions
```json
{
  "schema_version": "1.0.0",
  "project_ref": "anon_proj_042",
  "classification": "PUBLIC_APPROVED",
  "languages": ["Python", "SQL"],
  "frameworks": ["FastAPI", "SQLite"],
  "verified_metrics": ["92% unit test coverage", "CLI + REST interface"],
  "evidence_ids": ["ev_011", "ev_012"],
  "task": "summarise_technical_architecture"
}
```
**Rejection Conditions (Immediate Fallback to `DeterministicProvider`):**
* Any field has classification $\ne$ `PUBLIC_APPROVED`.
* Disclosure validator detects email, phone, path (`C:\`, `G:\`, `/Users/`), token pattern, or private repo slug.
* Any `evidence_id` is missing or invalid.
* Sanitisation cannot be mathematically/deterministically guaranteed.

---

## 3. Cloud Trust Boundaries & Threat Protections (`REQ-SEC-002`)

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted / External Zone"]
        EXT_REPO["Monitored GitHub Repos (READMEs, Code)"]
        EXT_PDF["Raw Certificate PDFs / Images"]
        EXT_AI["External Gemini Free-Tier API"]
    end

    subgraph SemiTrusted["Isolated Processing Runners (No Write Secrets)"]
        JOB_COL["Job 2: Read-Only Collector"]
        JOB_DOC["Job 3: Private Doc Processor (No Net)"]
        JOB_INF["Job 4: Sanitised Inference (Gemini Key Only)"]
    end

    subgraph Trusted["Trusted Core Runners (Scoped Write Secrets)"]
        JOB_DEC["Job 5-8: Decision, Render, Build, QA"]
        JOB_PUB["Job 9-11: Privileged Publisher, State Writer, Recovery"]
    end

    EXT_REPO -->|Read-only PAT| JOB_COL
    EXT_PDF -->|Local checkout, offline| JOB_DOC
    JOB_COL -->|Sanitised facts| JOB_INF
    JOB_INF <-->|PUBLIC_APPROVED only| EXT_AI
    JOB_DOC -->|Extracted records| JOB_DEC
    JOB_INF -->|Validated proposals| JOB_DEC
    JOB_DEC -->|QA Passed| JOB_PUB
```

| Threat | Concrete Protection |
| :--- | :--- |
| **Prompt Injection** | Untrusted README/OCR text wrapped in XML fences, stripped of role/instruction markers, and never concatenated into system prompts. |
| **Malicious README Content** | Never execute or eval README/code; extract AST/manifest metadata statically only. |
| **Malicious PDF Documents** | Process in ephemeral `ubuntu-latest` container with `Job 3` (no network, no write secrets), 20 MB file-size cap, and magic-byte MIME check. |
| **Untrusted Repository Code** | Strict ban on `exec`/`eval`/`pip install` of collected repos; static AST/TOML/JSON parsing only. |
| **Dependency Compromise** | Pin `career-os` dependencies with hashes (`pip` hash-checking / lockfile) and Dependabot/audit in CI. |
| **Credential Leakage** | Job-level secret scoping (e.g., `Job 2` never sees Gemini/Deploy keys); `MOD-07` entropy/regex secret scan before any commit. |
| **Untrusted Workflow Artifacts** | Verify SHA-256 digests against `release_manifest.json` before `Job 9` consumes artifacts from earlier jobs. |
| **Browser QA Origin & SSRF Isolation (`T-701 Part 2`)** | Loopback fixture server bound strictly to `127.0.0.1:0`, `page.route` blocks unexpected external origins, `validate_browser_url_policy()` enforces exact-origin HTTPS (allowing loopback HTTP only when explicitly matched), rejects credentials/private IPs/unsafe schemes, and `verify_browser_evidence()` rejects `synthetic` evidence for production. |
| **Insecure Pull Request Execution** | Never use `pull_request_target` with untrusted forks; workflows run on `pull_request` without secrets or via `workflow_dispatch` on `main`. |
| **Excessive Write Permissions** | `permissions: contents: read` default at workflow top-level; grant `contents: write` only to `Job 9`, `Job 10`, and `Job 11`. |
| **Unapproved Public Disclosure** | `MOD-07` privacy gate blocks any `PRIVATE`/`CONFIDENTIAL`/`RESTRICTED`/`UNKNOWN` field or portfolio layout diff from reaching `Job 9`. |

---

## `OQ-02` Role Permission Matrix & Vault Confidentiality (`Prompt 006`)

- **Approved Owner Account:** `Shubham-Chowdhury` (`OQ-02` private repository monitoring scope is owner-confirmed in private `career-vault/OWNER_INPUTS.md` — not copied to public `career-os`; least-privilege token provisioning remains pending `T-801`; `career-os` and `career-vault` are excluded from portfolio project ingestion).
- **Minimum Necessary Permissions per Role (Future `T-801` Provisioning):**
  - **Public project collector:** Read-only public repository metadata/contents (`metadata:read`, `contents:read` on approved public scope; zero write permissions).
  - **Private project collector:** Read-only access scoped strictly to owner-approved immutable `node_id`s (`metadata:read`, `contents:read`; zero write permissions).
  - **Vault reader:** `contents:read` on private `career-vault` only.
  - **Vault writer:** `contents:write` on private `career-vault` scoped to `ALLOWED_VAULT_WRITE_PATHS` (`state/*.json` only; `.github/workflows/`, `secrets`, and `certificates/raw/` rejected in application code).
  - **Certificate processor:** `contents:read` on `certificates/raw/` + `state/*.json` write via `VaultStorage`.
  - **Portfolio publisher:** `contents:write` on approved portfolio content paths only (never `career-vault` or `career-os`).
  - **Recovery worker:** `contents:write` on `career-vault` `state/*.json` and portfolio rollback ref only.
- **Confidential Source Documents:** Private repository storage alone is insufficient for highly confidential raw documents (e.g. government IDs or sensitive transcripts); such documents require future client-side/age/KMS envelope encryption before upload and must never be stored unencrypted in `career-os` or sent to unpaid AI providers.
- **Materializer Entry Validation (`Prompt 006-E`):** `materialize_collection_into_knowledge()` validates incoming `KnowledgeSnapshot` via `model_dump(mode="python", warnings="error")` + `model_validate()` before accessing nested records, raising a sanitized `KnowledgeValidationError` without leaking malformed values or emitting raw warnings.
- **Authenticated Release Persistence Boundary (`CI #99` verified `persistence.py` `94.20%`):** `src/careeros/release/persistence.py` (`AuthenticatedReleasePersistence` + `PersistenceAuthorizationContext`) reconstructs canonical `AuthorizationPayloadContext` and `RecoveryPayloadContext` digests directly from authoritative stored records, canonical events, and trusted orchestration inputs rather than trusting caller-supplied expected digests (optional caller digests act only as equality constraints). `for_production=True` unconditionally raises `PRODUCTION_PUBLISHING_DISABLED`.
- **Atomic Deployment Adapter (`Prompt 015-C2`, `IMPLEMENTED — AWAITING HOSTED CI #100`):** `src/careeros/release/deployment.py` enforces exact approved artifact inventory, safe content-only allowlisted paths, forbidden sensitive path tokens, non-forced Git reference updates, stale-revision rejection, pre-write `DEPLOYING` persistence through `AuthenticatedReleasePersistence`, bounded transient retries, ambiguous-write reconciliation before retry, and unconditional rejection of production transport writes (`PRODUCTION_PUBLISHING_DISABLED`). Atomic Git commit does not imply atomic hosting deployment.
- **Ambiguous Docker Create Reconciliation (`CI #97` verified `sandbox.py` `94.92%`):** `src/careeros/certificates/sandbox.py` distinguishes `docker create` timeouts (`ambiguous_create=True`) from ordinary cleanup, reconciling inside a bounded `3.0s` control-plane window and requiring `2` consecutive absence confirmations before returning. Residual limitation: a Docker daemon that remains unresponsive or completes creation after the bounded reconciliation window may still require infrastructure-level recovery.
- **Release Persistence, Recovery & Deployment Trust Boundary (`CI #97` verified synthetic):** `validate_snapshot_transition()` enforces append-only lifecycle audit history, canonical `ReleaseTransitionEvent` payload verification, immutable bindings/receipts/approvals/manifests, monotonic timestamps, and no fabricated `PUBLISHED`/`RESTORED` insertions across both storage adapters; `DeploymentRecord` persists full verified `DeploymentVerificationEvidence`, `deployment_target`, canonical digest, and `deployment_verification` receipt (`REL-P01`, `REL-P02`, `REL-P04`); recovery requires `RecoveryVerificationEvidence`, independent `RecoveryVerifierProtocol`, `PriorContentAuthorizationProtocol`, and signed `recovery_verification` receipts (`REL-P03`). **Residual production trust boundary (`T-702 Part 2B`):** generic release-store CAS checks structural integrity and receipt consistency without independently authenticating HMAC signatures; `AuthenticatedReleasePersistence` adds HMAC verification ahead of storage CAS, and the production deployment adapter must enforce a trusted write boundary. Production publishing remains disabled.
- **Ranking Privacy & Error Boundaries (`Prompt 009-A`/`009-B`, `R-004`, `R-009`, `R-011`):** `RankingResult` is classified `internal_only=True` and must never be serialized into public portfolio or CV outputs; `build_public_ranking_projection()` rejects stale `snapshot_digest`s, private destinations, duplicate IDs, and unapproved selections, returning `PublicRankingProjection` (`status="ready" | "blocked_conflict" | "blocked_incomplete"`) strictly from an empty allowlist. `_effective_policy()` raises a static sanitized `RankingError` without echoing raw `UserPreference` values.
- **ML Artifact & Dataset Security (`Prompt 010`, `T-504`):** `RecommendationRecord`, `PreferenceDataset`, and `HistoricalFeedbackObservation` are internal-only and exclude raw feedback text, prompts, and private docs; `revalidate_dataset_boundary()` revalidates nested observations and canonical digests at the training boundary; `train_logistic_regression()` executes exclusively in a fixed, non-shell isolated worker (`python -m careeros.learning.worker`) with process-group reaping on wall-clock timeout; `CandidateModelArtifact` (`2.0.0`) uses a strict SHA-256-verified, size-bounded (`<= 65,536` bytes) JSON parameter format (zero `pickle`/`joblib` or executable code), and `promote_candidate()` requires passing evaluation plus a `PUBLIC_APPROVED` `ApprovalRecord` matching `artifact_digest`.
- **CV Disclosure & Destination Security (`Prompt 011`–`011-C`, `MOD-06A`):** `generate_cv_candidate()` enforces destination-aware eligibility on projects, claims (`evaluate_claim_eligibility()`), features, and evidence (`is_evidence_eligible_for_audience()`), validates `GroundedInferenceResult` assertions against `build_authoritative_fact_registry()` for the current snapshot (`F-054`), separates `PUBLIC_CV` (`PUBLIC_APPROVED` + `PUBLIC_CV` `ApprovalRecord` + trusted `owner_contact_policy` where request flags can only narrow scope, never substituting `PUBLIC_PORTFOLIO`) from `PRIVATE_CV` (excluding `CONFIDENTIAL`, `RESTRICTED`, and `UNKNOWN`, and never overriding explicit `PRIVATE_CV` denials), rechecks repository availability/visibility against the live snapshot (blocking stale `RankingResult`s), validates hardened `HTTPS`-only URLs, scans all renderer-visible strings, verifies expected locked-bullet presence, `locked=True`, and digests independently of the `locked` flag (`F-055`) + hidden-section conflicts, treats `job_description_text` as untrusted data, and strips internal IDs/audit metadata into `RendererSafeCVDocument`. Certificate sandbox (`F-056`) separates `docker create` / `docker start -a` and verifies bounded container **absence** on cleanup (never treating exited containers as removed).
- **Portfolio Authorization & Patch Boundaries (`Prompt 013-C`/`013-D`/`013-E`, `MOD-06B`):** `_derive_entity_authorization_state()` / `_derive_revoked_entity_ids()` evaluate all five managed entity types (`projects`, `certifications`, `skills`, `achievements`, `educations`) using canonical `verify_destination_approval()`, `is_evidence_valid()`, and `assess_certificate_lifecycle()`; ranking `excluded` alone is not privacy revocation; temporary repository unavailability or incomplete inventory fails closed (`repo_availability_unverified:<id>`) without destructive deletion; `discover_portfolio_adapter()` preserves accumulated presentation integrity diagnostics across all early returns; `reconcile_portfolio_candidate()` revalidates post-merge content against revoked IDs (`revoked_retained:<id>`) and requires a concrete, non-empty allowlisted relative `.pdf` CV download path (`_is_safe_cv_download_path()`, rejecting `None`/empty allowlists, URL-encoded traversal, drive/UNC paths, and control characters); `careeros portfolio validate` accepts optional operator-supplied `--allowed-cv-download-path` (validation only, never inferred from JSON, never release authorization); `plan_content_patch()` requires an explicit `current_file_digest` (or `allow_create_new_file=True`) with no fallback to `baseline.file_digests`.
- **Production Integration Blocking Requirements (`T-701`/`T-702`):** Full claim/evidence revalidation for retained managed projects; consistent missing-evidence handling for certificates and skills; trusted public CV artifact provenance; actual artifact-byte verification prior to publication; release-bound authorization; verified complete inventory; real portfolio schema migration and visual QA.
- **Core Release Candidate QA Engine (`Prompt 014-A`–`014-A2e`, `MOD-07`):** Enforces strict `QACandidateIntent` boundaries, mandatory declared+observed PDF/DOCX page counts, LibreOffice short-circuit on unsafe DOCX preconditions, exact token-boundary ordered content equivalence, authoritative packaged Typst resource digest verification, authoritative CV bullet/entry & portfolio factual grounding including all 9 optional-field rows (`QA-F02`, `CI #82` verified), fail-closed `_resolve_authoritative_profile()` + separate `owner_contact_policy` + per-surface contact isolation + `None` vs `set()` narrowing (`QA-F06`, verified), pre-sort surface-count bounds & sanitized reserved scan-surface collision rejection (`QA-F07`, verified), independent `PublicCVProvenance` revalidation + `public_cv_provenance_verified` (`QA-F04`, `CI #81` verified), `TrustedPortfolioContext` + mandatory `ChangePlan`/`current_portfolio_content` + `current_digest`/`merged_digest`/`current_file_digest` (`QA-F08`, `CI #81` verified), mandatory release `authoritative_storage` (candidate `summary` excluded) + unconditional `InventoryFreshnessPolicy` (`QA-F05`, `CI #81` verified), mandatory `expected_candidate_id` + `receipt.candidate_id` + `ReceiptVerifierProtocol` (`QA-F10`, `CI #81` verified), `warnings="error"` sanitized revalidation, and mandatory `release_ready=False`. **Cloud-verified (`CI #72`):** `QA-F01`, `QA-F03`, `QA-F09`. **Pending live integration:** cryptographic receipt issuer and production `VaultStorage`/`Portfolio-v2` wiring (`T-702`).
- **Release Lifecycle & Approval Security (`Prompt 015-B`, `FIX-001`–`FIX-007`, `CI #89 VERIFIED — SYNTHETIC`):**
  1. `FIX-001` (Implemented): `AWAITING_APPROVAL -> APPROVED` requires `AuthenticatedTransitionToken`; `VALIDATING -> APPROVED` unconditionally blocked (`OQ-07`).
  2. `FIX-002` (Implemented): `APPROVED -> DEPLOYING` requires `AuthenticatedTransitionToken`; simulation isolated from production (`production_publishing_disabled`).
  3. `FIX-003` (Implemented): Authoritative QA receipt verification delegates to `verify_trusted_qa_report()` with `HmacReceiptAuthority` / `HmacReceiptVerifierAdapter` (domain-separated HMAC-SHA256, `hmac.compare_digest()`, injected keys, fail-closed errors).
  4. `FIX-004` (Implemented): Exact artifact inventory rejects missing, modified, and unexpected files; path hardening blocks encoded traversal, alternate streams, repeated separators, and case collisions.
  5. `FIX-005` (Implemented): Both `ROLLING_BACK`/`RECOVERY_REQUIRED -> RESTORED` require `RecoveryVerificationContext` with prior manifest integrity, prior CV digest match, freshness, and current public authorization.
  6. `FIX-006` (Implemented): Canonical `event_digest` distinguishes identical replay from conflicting reuse (`CONFLICTING_EVENT_REPLAY`); `_revalidate_record()` guards against shallow/`model_copy` tampering.
  7. `FIX-007` (Implemented — fixture scope): `ReleaseStorage` (`ReleaseStoreSnapshot` `1.0.0`, separate from `VaultStateBundle` `1.0.0`) enforces atomic CAS revision checks in `InMemoryReleaseStorage` and single-host `FileReleaseStorage` (not distributed cloud locking).
- **Release-Security Findings (`Prompt 015-B2a`, awaiting final hosted `CI #91`):**
  - **`REL-F01` (`CORRECTED — AWAITING CI #91`):** Zero fallback on `expected_payload_digest`, `auth_context`, or `expected_lifecycle_revision`.
  - **`REL-F02` (`CORRECTED — AWAITING CI #91`):** Mandatory `original_approval`, `approval_issuer_verifier`, required QA binding fields, and adapter `candidate_id` authentication.
  - **`REL-F03` (`CORRECTED — AWAITING CI #91`):** Mandatory UTC-aware `trusted_evaluation_time` (zero `event.occurred_at` fallback), future-event skew rejection, consistent clock-skew propagation.
  - **`REL-F04` (`CORRECTED — AWAITING CI #91`):** Actual `artifact_bytes[designated_content_path]` verified via `PortfolioContent.compute_digest()`; distinct safe paths; `expected_content_bytes` is additional-only.
  - **`REL-F07` (`CORRECTED — AWAITING CI #91`):** Mandatory `key_policies` (no empty-policy bypass), validated `key_id` & rotation window, `expires_at <= policy.not_after`, bounded lifetime & skew, redacted `__repr__()`.
  - **`REL-F05` (`OPEN` — `Prompt 015-B3`):** Recovery must independently resolve last verified working release from trusted storage and revalidate current privacy permissions.
  - **`REL-F06` (`OPEN` — `Prompt 015-B3`):** `validate_release_store_snapshot()` must cross-check approvals, receipts, manifests, lifecycles, and require `last_verified_release_id` to reference a verified `PUBLISHED` lifecycle.
  - **`REL-F08` (`OPEN` — `Prompt 015-B3`):** `VERIFYING -> PUBLISHED` must require authoritative, fresh, candidate-bound deployment verification evidence including managed portfolio content integrity.
- **Still Open for Orchestration Layer (`Prompt 015-B3`):** Operation payload digests and original approval digests must be reconstructed from authoritative persisted lifecycle/approval state (not scalar arguments), and `event_digest` must become mandatory in the authoritative orchestration path.
- **Candidate-Bound Browser QA Boundary (`Prompt 016-D1` / `016-D1a1`, `automation/browser_stage.py`):** Escapes all untrusted HTML/URL fields via `html.escape(..., quote=True)` and `is_safe_https_url()`, serves loopback-only allowlisted routes (`/` HTML, `/data/content.json`, approved PDF path, 6 negative controls), probes private endpoints and fails if not `404`, **independently reconstructs canonical HTML & content JSON digests** (treating caller-supplied expected digests as equality constraints only), verifies `fixture_id`, requires `screenshot_dir` with exact viewport-matrix names and symlink/path-traversal checks before reading screenshot bytes, requires `manual_review_required=True`, and rejects synthetic final `QAReport`s for production. Verified in `CI #120` (`938f118`) and `Browser QA #2` (`runs/51941929438`).
- **Candidate-to-Release Trust Boundary (`Prompt 016-D2` / `016-D2a`, `automation/release_stage.py`, `CI #122` & `Browser QA #4` VERIFIED — SYNTHETIC ONLY):** Reconstructs final QA through `finalize_candidate_browser_qa()` (never trusting caller-supplied `CandidateBrowserStageResult` or digests), explicitly maps `cand_<16hex> -> rel_<16hex>` without overwriting browser report `candidate_id`, enforces separate synthetic signing authorities for `qa_execution`, `release_approval`/`deployment_authorization`, `deployment_verification`, and `recovery_verification`, validates an immutable `MappingProxyType`-backed `expected_issuers_by_purpose` policy in `AuthenticatedReleasePersistence` (preserving single-issuer compatibility when omitted and failing closed with `ISSUER_POLICY_MISSING_FOR_PURPOSE` if incomplete), keeps DOCX privately verified and excluded from deployable artifacts, binds `native_preparation_digest` in `authorize_deployment_transition()`, verifies HTTP bytes and identity headers (`require_release_identity_header=True`) directly from landed mock commit objects, and unconditionally rejects `for_production=True`. Hosted `candidate_release_integration` (`Browser QA #4`, `runs/51949334171`) uploads only sanitized synthetic reports/screenshots (never keys, private vault state, or private CV artifacts; archive omitted raw PDFs and signed envelopes).
- **Public `career-os` / Private `career-vault` Isolation (Phase 8 Gate):** `career-os` is confirmed **Public** and `career-vault` is confirmed **Private** (externally verified). Public `career-os` must never contain personal records, private repository names/IDs, credentials, or private CV contents. Before enabling live private data processing in Phase 8 (`T-801`), GitHub Actions logs, uploaded artifacts, credentials, and token permissions must be audited so runtime private data is never exposed through public CI. `career-vault/OWNER_INPUTS.md` is a planning record only, not initialized runtime state or a trusted authorization receipt.
- **Private Vault Bootstrap, Exact-CAS & Live Init Boundary (`T-801` IN PROGRESS — `CI #145` Verified / `Prompt 017-C6c` Awaiting `CI #146`):** `GitHubVaultStorage.initialize_empty_vault()` and `commit_bundle()` unconditionally enforce `if self._for_production:` (`PRODUCTION_VAULT_MUTATION_DISABLED`) across both exact-CAS and legacy REST write paths. `vault/cas.py` (`GitHubExactCasMutationInput`, `execute_graphql_exact_cas_ref_update()`) enforces GitHub GraphQL `updateRefs` (`beforeOid`, `afterOid`, `force: false`) with zero REST `PATCH` fallback. `vault/live_init.py` implements the dedicated one-time live initialization boundary (`LiveVaultInitPolicy` with `allow_live_execution=False` default lockout `PRODUCTION_LIVE_VAULT_INIT_DISABLED`, mandatory `expected_repo_id`, mandatory `GitHubExecutionContext` enforcing `github-hosted` runner, `workflow_dispatch`, `run_attempt == 1`, exact `normalize_workflow_path_from_ref()`, `WorkflowDispatchEventInputs` bounded to `64 KiB` cross-checked against `TRUSTED_EXPECTED_WORKFLOW_SHA`, `PlatformWorkflowRunEvidence` verifying `private: true`, returned `run_id == id`, `status == "in_progress"`, explicit `actor_account_id == triggering_actor_account_id == owner_account_id`, `repository_id`, `repo_node_id`, and `OwnerLiveInitApproval` requiring `evidence_classification == "production"`, mandatory `approved_run_id`, `approved_run_attempt`, `approved_workflow_sha`, frozen `plan_digest`, and `cost_recheck_verified=True` recorded as `cost_verification_source="owner_attestation_only"`). `qualify_live_init_authorization_readonly()` exercises full read-only metadata/preflight qualification via `ReadOnlyGitHubTransport` without write authorization. Read-only paths enforce `for_production=True`; write storage is constructed only after `verify_live_vault_init_authorization()` succeeds, using `max_retries=0` and 5-step post-write readback. Note: GitHub Actions environment/event files and API metadata are platform-backed evidence (not independent cryptographic signatures) and rely on private workflow/runner integrity (not defending against a compromised GitHub account, malicious admin, or compromised hosted runner); a previously generated plan cannot authorize a changed workflow or application revision. Private Preparation #2 is **VERIFIED**; actual private vault initialization remains **NOT STARTED**.
- **Forward Rollback Intent Immutability & Identity Binding (`Prompt 015-C4a`):** `persistence.py` authenticates the persisted rollback intent (`RollbackAuthorizationBinding`) on transition to `ROLLING_BACK`, rejects introducing/altering rollback intent fields outside `ROLLING_BACK`, and forbids downgrading a native forward rollback to historical-only recovery evidence. `store.py` protects all persisted rollback intent fields against mutation.
- **HTTP SSRF, Publication & Forward Rollback Controls (`Prompt 015-C4`):** `http_verify.py` enforces HTTPS, exact origin/host allowlist, no embedded credentials, private/loopback/link-local/reserved IP blocking, cross-origin redirect rejection, response size/timeout caps, cache-busting headers, and zero credential headers. `publication.py` authenticates idempotent `PUBLISHED` replays through `AuthenticatedReleasePersistence`. `rollback.py` cryptographically binds `RollbackAuthorizationBinding` and re-verifies prior public content authorization before forward-only exact-CAS restoration.
- **Legacy vs Native Classification Boundary (`Prompt 015-C3b`):** Native classification uses only the six native-specific fields (`repository`, `branch`, `base_commit_sha`, `prepared_tree_sha`, `deployment_plan_digest`, `deployment_authorization_receipt_id`). Stripping native metadata from a native-signed receipt fails cryptographic verification (`DEPLOYMENT_RECEIPT_INVALID`) — no downgrade is possible; adding native metadata to a legacy-signed receipt likewise fails verification.
- **Native Preparation Binding & Immutability (`Prompt 015-C3a`):** All native preparation metadata (`repository`, `branch`, `qualified_ref`, `base_commit_sha`, `prepared_commit_sha`, `prepared_tree_sha`, `deployment_plan_digest`, `artifact_digests`, `release_id`, `deployment_identifier`) is canonically bound via `NativeDeploymentPreparationBinding` (`native_preparation_digest` in `AuthorizationPayloadContext`, omitted when `None` for legacy receipt compatibility), verified by `persistence.py`, protected against mutation in `store.py` (`validate_snapshot_transition()`), and rejected on non-`APPROVED -> DEPLOYING` transitions. Pre-mutation readback, file mode (`100644`/`100755`), base-tree preservation, and post-mutation HEAD confirmation are enforced.
- **Provider-Native Ref CAS & Unsigned-Metadata Guard (`Prompt 015-C3`):** Exact compare-and-swap (`supports_exact_ref_cas=True`, GraphQL `updateRefs` single `RefUpdate` with `force: false`, exact `beforeOid`/`afterOid`, lowercase 40-hex OIDs) is mandatory; unsupported providers fail closed (`CAS_UNSUPPORTED`). `persistence.py` verifies `DeploymentRecord.deployment_authorization_receipt_id` against the signed `deployment_authorization` receipt envelope.
- **Still Open Before Production Cutover:** Real KMS/GitHub secret key provisioning, distributed GitHub-backed release store adapter, live deployment/rollback execution (`T-702 Part 2B`), and `OQ-07` owner policy.
