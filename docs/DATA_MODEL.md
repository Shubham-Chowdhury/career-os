# Data Model — CareerOS (`docs/DATA_MODEL.md`)

**Authoritative For:** Canonical JSON entity contracts, privacy classifications, provenance, validation, ephemeral SQLite indexing, and schema migrations (`MOD-03`).  
**Related:** [ARCHITECTURE.md](ARCHITECTURE.md) | [SECURITY.md](SECURITY.md) | [DEPLOYMENT.md](DEPLOYMENT.md)

---

## 1. Storage & Ephemeral Query Strategy (`ADR-003`)

- **Canonical Source:** Version-controlled JSON files in `career-vault` (`Repo B`), validated against JSON Schema Draft `2020-12`.
- **Ephemeral SQLite:** At runtime in CI, `MOD-03` loads validated JSON into `/tmp/careeros.db` for relational joins and FTS queries; discarded on runner exit.
- **Privacy Classifications:** Every entity and field uses `PUBLIC_APPROVED`, `PRIVATE`, `CONFIDENTIAL`, `RESTRICTED`, or `UNKNOWN` (defaults to `RESTRICTED` external disclosure; see [SECURITY.md](SECURITY.md)).

---

## 2. Entity Relationship Diagram

```mermaid
erDiagram
    PERSONAL_PROFILE ||--o{ REPOSITORY : owns
    PERSONAL_PROFILE ||--o{ PROJECT : authors
    PERSONAL_PROFILE ||--o{ CERTIFICATION : holds
    PERSONAL_PROFILE ||--o{ EDUCATION : completed
    PERSONAL_PROFILE ||--o{ EXPERIENCE : worked
    PERSONAL_PROFILE ||--o{ ACHIEVEMENT : earned
    PERSONAL_PROFILE ||--o{ COMPETITION : entered
    PERSONAL_PROFILE ||--o{ RESEARCH_PUBLICATION : published
    REPOSITORY ||--o{ PROJECT : backs
    PROJECT ||--o{ PROJECT_FEATURE : has
    PROJECT }o--o{ SKILL : demonstrates
    PROJECT ||--o{ EVIDENCE : supported_by
    EVIDENCE ||--o{ VERIFIED_CLAIM : grounds
    AI_PROPOSAL }o--|| PROJECT : targets
    USER_PREFERENCE ||--o{ FEEDBACK_EVENT : shapes
    APPROVAL ||--|| RELEASE_MANIFEST : authorises
    SYNCHRONISATION_RUN ||--o{ RELEASE_MANIFEST : produces
    MODEL_VERSION ||--o{ AI_PROPOSAL : generates
    RELEASE_MANIFEST ||--o{ RECOVERY_RECORD : tracked_by
```

---

## 3. Canonical Entity Contracts (All 21 Entities)

All entities include `schema_version` (`semver`), `created_at` (ISO-8601 UTC), `updated_at` (ISO-8601 UTC), `privacy_tier` (`PUBLIC_APPROVED | PRIVATE | CONFIDENTIAL | RESTRICTED | UNKNOWN`), `provenance` (`owner_manual | github_api | ocr_pipeline | ai_proposal | system`), and `archived` (`bool`, default `false`—CareerOS uses soft-archival rather than hard-deletion to preserve audit history).

| # | Entity | Stable ID Format | Required Fields | Optional Fields & Types | Relationships & Validation | Update / Archival Behaviour |
| :- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Personal Profile** | `prof_owner` | `full_name` (`str`), `headline` (`str`), `career_goals` (`list[str]`) | `emails` (`list[str]`, `PRIVATE`), `phone` (`str`, `PRIVATE`), `links` (`dict`) | Root 1:N to all profile records; `PUBLIC_APPROVED` subset only on public CV | Owner-updated; never deleted |
| 2 | **Repository** | `repo_gh_<node_id>` | `github_node_id` (`str`), `name` (`str`), `visibility` (`public\|private`), `default_branch` (`str`), `last_commit_sha` (`str`) | `fork` (`bool`), `archived` (`bool`), `pushed_at` (`datetime`), `languages` (`dict[str,int]`) | 1:N to `Project`; `private` visibility forces `PRIVATE` tier | Updated on SHA change; missing/revoked $\rightarrow$ `archived=true` |
| 3 | **Project** | `proj_<slug_or_id>` | `title` (`str`), `repo_ids` (`list[str]`), `status` (`active\|mature\|archived`), `pinned` (`bool`), `excluded` (`bool`) | `summary` (`str`), `scores` (`dict`), `demo_url` (`str`), `group_id` (`str`) | N:M `Skill`, 1:N `Evidence`; `excluded=true` blocks selection | Updated per sync; `pinned` preserves manual order |
| 4 | **Project Feature** | `feat_<hash>` | `project_id` (`str`), `name` (`str`), `evidence_ids` (`list[str]`) | `complexity_signal` (`str`), `verified` (`bool`) | N:1 `Project`; must reference $\ge 1$ `Evidence` | Replaced when `content_hash` changes |
| 5 | **Skill** | `skill_<norm_name>` | `name` (`str`), `category` (`language\|framework\|tool\|cloud\|domain`) | `proficiency` (`1..5`), `first_seen` (`date`), `last_used` (`date`) | N:M `Project` & `Certification`; normalised lowercase slug | Merged on alias match; retained if evidence exists |
| 6 | **Certification** | `cert_<sha256_12>` | `title` (`str`), `issuer` (`str`), `issue_date` (`date`), `verification_state` (`verified\|needs_review\|expired\|revoked_or_excluded`) | `expiry_date` (`date`), `credential_id` (`RESTRICTED`), `verification_url` (`str`), `confidence` (`0..1`) | 1:N `Evidence`; `expiry_date < today` $\rightarrow$ `expired` | Renewal supersedes prior cert via `superseded_by` |
| 7 | **Education** | `edu_<id>` | `institution` (`str`), `degree` (`str`), `start_date` (`date\|YYYY-MM`) | `end_date` (`date\|YYYY-MM\|null`), `gpa` (`CONFIDENTIAL`), `coursework` (`list[str]`) | N:1 `Personal Profile`; `gpa` never `PUBLIC_APPROVED` | Owner-managed; soft-archived only |
| 8 | **Experience** | `exp_<id>` | `organization` (`str`), `role` (`str`), `start_date` (`date`), `employment_type` (`internship\|full_time\|part_time\|contract`) | `end_date` (`date\|null`), `bullets` (`list[str]`), `locked` (`bool`) | N:1 `Personal Profile`; `locked=true` immutable by AI | Owner-managed; soft-archived only |
| 9 | **Achievement** | `ach_<id>` | `title` (`str`), `date` (`date`), `issuer` (`str`) | `description` (`str`), `evidence_ids` (`list[str]`) | N:1 `Personal Profile`; requires `evidence_ids` for public use | Append-only or owner-edited |
| 10 | **Competition** | `comp_<id>` | `event_name` (`str`), `date` (`date`), `placement` (`str`) | `team_size` (`int`), `project_id` (`str`), `prize` (`str`) | Optional link to `Project`; `placement` validated | Append-only or owner-edited |
| 11 | **Research Publication** | `pub_<id>` | `title` (`str`), `venue` (`str`), `year` (`int`), `authors` (`list[str]`) | `doi_or_url` (`str`), `status` (`published\|preprint\|submitted`) | N:1 `Personal Profile`; DOI format regex validated | Updated on status change |
| 12 | **Evidence** | `ev_<sha256_12>` | `source_type` (`github_readme\|manifest\|commit\|certificate\|manual`), `uri_or_path` (`str`), `content_hash` (`str`), `verified_at` (`datetime`) | `excerpt` (`str`, max 500 chars) | Grounding target for `VerifiedClaim` & `ProjectFeature` | Immutable once hashed; new version gets new ID |
| 13 | **Verified Claim** | `claim_<sha256_12>` | `entity_id` (`str`), `text` (`str`), `evidence_ids` (`list[str]`, len $\ge 1$), `grounded` (`bool`) | `locked` (`bool`), `generated_by` (`deterministic\|gemini`) | Must pass `MOD-07` grounding check before publication | Invalidated if underlying `Evidence` changes |
| 14 | **User Preference** | `pref_owner` | `scoring_weights` (`dict`, sum $= 100\%$), `replacement_threshold_pp` (`float`, default `5.0`), `pinned_ids` (`list[str]`), `excluded_ids` (`list[str]`) | `cv_page_budget` (`int`), `auto_publish_enabled` (`bool`), `style_tone` (`str`) | Governs `MOD-05` & `MOD-06`; runtime assertion on weight sum | Versioned on change; never deleted |
| 15 | **Feedback Event** | `fb_<timestamp>_<seq>` | `target_id` (`str`), `action` (`approved\|rejected\|edited\|pinned\|excluded`), `timestamp` (`datetime`) | `reason` (`str`), `before_text` (`str`), `after_text` (`str`) | Training signal for `MOD-04`; `RESTRICTED` tier | Append-only immutable log |
| 16 | **AI Proposal** | `prop_<run_id>_<seq>` | `target_id` (`str`), `provider` (`gemini_free\|deterministic`), `payload_hash` (`str`), `proposed_fields` (`dict`), `evidence_ids` (`list[str]`) | `model_version_id` (`str`), `validation_status` (`valid\|rejected`) | Must pass JSON Schema + grounding before `MOD-05` | Ephemeral/archived per run; never auto-published |
| 17 | **Approval** | `appr_<release_id>` | `release_id` (`str`), `approver` (`str`), `decision` (`approved\|rejected`), `approved_at` (`datetime`), `manifest_digest` (`str`) | `notes` (`str`) | Bound to exact `manifest_digest` (prevents stale approvals) | Immutable audit record |
| 18 | **Synchronisation Run** | `run_<utc_ts>` | `run_id` (`str`), `trigger` (`schedule\|workflow_dispatch`), `started_at` (`datetime`), `status` (`running\|completed\|failed\|no_op`) | `finished_at` (`datetime`), `deltas_count` (`int`), `ai_requests_used` (`int`) | Links to `ReleaseManifest` if release created | Append-only run log |
| 19 | **Model Version** | `mlv_<semver>` | `model_id` (`str`), `algorithm` (`str`), `trained_at` (`datetime`), `eval_metrics` (`dict`), `status` (`candidate\|promoted\|rolled_back`) | `dataset_hash` (`str`), `feature_names` (`list[str]`) | Referenced by `AIProposal`; promotion requires offline eval pass | Never deleted; rollback flips `status` |
| 20 | **Release Manifest** | `rel_<utc_ts>` | `release_id` (`str`), `state` (`DRAFT\|...\|PUBLISHED`), `input_snapshot_digest` (`str`), `approved_content_digest` (`str`), `cv_pdf_digest` (`str`) | `previous_release_id` (`str`), `portfolio_revision` (`str`), `live_verification` (`dict`) | Full specification in [DEPLOYMENT.md](DEPLOYMENT.md) | Immutable once `PUBLISHED`; superseded by next |
| 21 | **Recovery Record** | `rec_<utc_ts>` | `release_id` (`str`), `failure_scenario` (`str`), `action_taken` (`str`), `restored_release_id` (`str`), `outcome` (`restored\|recovery_required`) | `error_detail` (`str`) | Linked to `ReleaseManifest`; `RESTRICTED` tier | Append-only incident log |

---

## 4. Synthetic JSON Examples

### 4.1 Project Record (`projects/proj_gh_987654321.json`)
```json
{
  "schema_version": "1.0.0",
  "id": "proj_gh_987654321",
  "title": "synth-telemetry-pipeline",
  "repo_ids": ["repo_gh_R_kgDOExample"],
  "status": "mature",
  "privacy_tier": "PUBLIC_APPROVED",
  "provenance": "github_api",
  "pinned": false,
  "excluded": false,
  "archived": false,
  "scores": {
    "total": 84.84,
    "breakdown": {
      "technical_complexity": 88,
      "career_relevance": 90,
      "engineering_quality": 85,
      "usefulness": 80,
      "originality": 75,
      "maturity": 82,
      "individual_contribution": 100,
      "testing_and_deployment": 80,
      "documentation": 75
    }
  },
  "created_at": "2026-12-01T10:00:00Z",
  "updated_at": "2026-12-17T00:00:00Z"
}
```

### 4.2 Certification Record (`certificates/cert_a1b2c3d4e5f6.json`)
```json
{
  "schema_version": "1.0.0",
  "id": "cert_a1b2c3d4e5f6",
  "title": "Cloud Architecture Associate",
  "issuer": "Example Cloud Academy",
  "issue_date": "2026-06-15",
  "expiry_date": "2029-06-15",
  "credential_id": "CRED-SYNTH-0001",
  "verification_state": "verified",
  "confidence": 0.94,
  "privacy_tier": "PRIVATE",
  "provenance": "ocr_pipeline",
  "archived": false,
  "created_at": "2026-12-01T10:05:00Z",
  "updated_at": "2026-12-01T10:05:00Z"
}
```

---

## 5. Schema Migration, Validation & Rollback Protocol

1. **Supported Schema Enforcement:** Every record's `schema_version` (`MAJOR.MINOR.PATCH`) is validated against an explicit `SUPPORTED_SCHEMA_VERSIONS` allowlist (`{"1.0.0"}`)—syntactically valid unsupported future (`"2.0.0"`) or historical versions without a registered migration are rejected.
2. **Pre-Migration Snapshot:** Before any `MAJOR` schema migration, `MOD-03` records the current `career-vault` Git commit SHA and copies affected JSON files to a tagged pre-migration ref.
3. **Deterministic Migration:** A pure Python migration function transforms `vN` $\rightarrow$ `vN+1`, validates 100% of migrated records against the new JSON Schema, and aborts without committing if any record fails.
4. **Rollback:** If post-migration validation or CI tests fail, `MOD-08` reverts `career-vault` to the pre-migration commit SHA (`git revert` / branch restore) without data loss.

---

## Vault State Bundle & Ephemeral SQLite (`Prompt 006`)

- **Canonical Vault Files (`VAULT_SCHEMA_VERSION = "1.0.0"`):**
  - `state/knowledge_snapshot.json` (`KnowledgeSnapshot`)
  - `state/repository_sync_state.json` (`SyncState`)
  - `state/collection_continuation.json` (`CollectionContinuationState | null`)
  - `state/synchronisation_checkpoint.json` (`SynchronisationCheckpoint`)
  - `state/execution_state.json` (`ExecutionStateRecord`)
  - `state/vault_manifest.json` (`VaultStateManifest` with SHA-256 `file_digests` for all 5 data files)
- **Preserved Read-Only Input Prefix:** `certificates/raw/` (excluded from `ALLOWED_VAULT_WRITE_PATHS`).
- **Ephemeral SQLite Index (`src/careeros/vault/sqlite_index.py`):** Disposable `:memory:` `sqlite3` database with `PRAGMA foreign_keys = ON`, relational tables/indexes for repositories, projects, evidence, skills, certifications, educations, claims, and approvals, plus `FTS5` search with parameterized `LIKE` fallback.

- **Evidence Lifecycle & Visibility (`Prompt 006-B`, `F-029`–`F-033`):** `RepositoryRecord` supports `public | private | internal`, optional `last_commit_sha` for empty repos, and `availability_status` (`observed | unconfirmed | inaccessible | missing | archived`) separate from `privacy_tier`. `EvidenceRecord` retains bounded sanitized `excerpt` (`<= 500` chars), `source_path`, `manifest_facts`, `release_tag`, `analysis_policy_digest`, `is_current`, and `superseded_by`.
- **Commit-Pinned Evidence & Compatibility (`Prompt 006-C`/`006-D`):** `EvidenceRecord` explicitly records `source_commit_sha` and `source_file_digest` (separate from aggregate `source_digest`); `excerpt` is retained only for `PUBLIC_APPROVED` repositories (`retrieval_required=True` for non-public/unknown repos). Pre-vault-initialization dev bundles whose serialized canonical JSON diverges from current `1.0.0` manifest digests are rejected fail-closed (`KnowledgeValidationError`, Option B).
- **Ranking Contracts (`MOD-05`, `T-503`):** `src/careeros/ranking/models.py` binds advisory `RankingResult`s to `snapshot.compute_digest()` and `policy.policy_digest()`, validating `UserPreference.scoring_weights` fail-closed via `ScoringWeights.from_user_preference()` without mutating canonical `KnowledgeSnapshot` records.
- **Preference Learning Contracts (`T-504`):** `src/careeros/learning/models.py` defines `RecommendationRecord`, `HistoricalFeedbackObservation`, digest-bound `PreferenceDataset`, non-executable JSON `CandidateModelArtifact` (schema `2.0.0`, `parameter_digest`, finalized `artifact_digest` binding `evaluation_metrics`), `EvaluationMetricsReport` (`evaluation_digest`, `eval_split_digest`, `bootstrap_pairwise_range`), `LearningResourceMetrics`, and `ModelLifecycleRecord` wrapping `ModelVersion` (`candidate` -> `promoted` -> `rolled_back`) with `ApprovalRecord` digest binding.
- **CV Content Contracts (`MOD-06A`, `T-601` Part 1):** `src/careeros/cv/models.py` defines `CVContentDocument` (with timestamp-free SHA-256 `semantic_digest` and entity/evidence provenance), `RendererSafeCVDocument` (stripped of internal IDs/audit fields), `CVTemplateConfig`, `ContactDisclosurePolicy` (bounded by trusted owner authorization), `TargetRoleProfile`, `ContentBudgetPolicy`, `CVGenerationRequest` (`allow_low_confidence_owner_confirmed_certs`), and `CVComparisonReport`.
- **QA Trust & Inventory Contracts (`MOD-07`, `Prompt 014-A2c2`):** `QAReportBindings` adds optional `public_cv_*` digests separating portfolio-linked public CV provenance from main CV bindings. `TrustedExecutionReceipt` + `verify_trusted_qa_report()` separate canonical digest integrity from execution authenticity (`QA-F10`). `AuthoritativeInventoryEvidence` binds inventory completeness to persisted `VaultStateBundle`, `VaultRevisionHandle`, and `CollectionCycleSummary` (`QA-F05`). Legacy bundles without a verified full reconciliation checkpoint fail closed.
- **Release Persistence & Receipt Contracts (`MOD-08`, `Prompt 015-B`):** Dedicated versioned `ReleaseStoreSnapshot` (`schema_version: "1.0.0"`, separate from `VaultStateBundle` `1.0.0` so vault write allowlists remain untouched) persists `manifests`, `lifecycles` (with `processed_event_digests`), `approvals`, `receipts` (`AuthenticatedReceiptEnvelope`), `pending_release_id`, `last_verified_release_id`, and `recovery_required` under canonical `snapshot_digest` and CAS revision checks via `ReleaseStorage` (`InMemoryReleaseStorage`, `FileReleaseStorage` fixture adapter).
- **Canonical Vault Bootstrap, Exact-CAS & Live Init (`T-801` IN PROGRESS — `CI #140` Verified / `Prompt 017-C5` Awaiting `CI #141`):** `build_canonical_initial_bundle()` constructs revision-0 `VaultStateBundle.empty()` containing the exact 6 `ALLOWED_VAULT_WRITE_PATHS` files (`schema_version: "1.0.0"`, zero fabricated entities, zero reconciliation checkpoint); `GitHubExactCasMutationInput` + `GitHubVaultStorage(..., exact_cas=True)` enforce GraphQL `updateRefs` (`beforeOid`/`afterOid`, `force: false`); `VaultInitializationPlan` binds `expected_qualified_ref`, `base_tree_sha`, `unrelated_entries_digest`, `initialization_now`, `initialization_run_id`, `canonical_file_digests`, and `plan_digest`; `vault/live_init.py` (`PlatformWorkflowRunEvidence`, `OwnerLiveInitApproval`, `LiveVaultInitPolicy`) enforces platform-backed owner authorization and post-write readback. Private read-only pre-activation qualification is **ACTUAL READ-ONLY QUALIFIED**; actual private vault initialization remains **NOT STARTED**.
