# GitHub Integration — CareerOS (`docs/GITHUB_INTEGRATION.md`)

**Authoritative For:** `MOD-01` GitHub discovery, `MOD-02` incremental sync, API rate limits, and repository lifecycle.  
**Related:** [docs/ARCHITECTURE.md](ARCHITECTURE.md) | [docs/SECURITY.md](SECURITY.md) | [docs/COST_CONTROL.md](COST_CONTROL.md)

---

## 1. Repository Discovery & Access Scope

- **Authentication:** Least-privilege GitHub App installation token (preferred) or fine-grained Personal Access Tokens stored as GitHub Actions secrets in `career-os`.
- **Permissions:**
  - Read-only `Contents` and `Metadata` across authorised public and private repositories.
  - Read/Write `Contents` and `Pull requests` scoped strictly to `career-vault` and the target portfolio repository.
- **Stable Identification:** Repositories are keyed by immutable GitHub `node_id` / numeric `id` (`proj_gh_<id>`), **not** by repository name, enabling accurate rename and transfer detection.

---

## 2. Incremental Change Detection (`MOD-02`)

1. Fetch repository list (`updated_at`, `pushed_at`, `default_branch`, `visibility`, `archived`, `fork`).
2. Compare against `career-vault/state/sync_state.json`:
   - **Unchanged `pushed_at` & `default_branch` SHA:** Skip tree/README download and skip AI analysis.
   - **Changed SHA:** Fetch commit metadata, README, manifest files (`pyproject.toml`, `package.json`, `Cargo.toml`, `requirements.txt`, `Dockerfile`), and compute `sha256` content hash.
   - **Renamed:** Same `github_node_id`, different `name` $\rightarrow$ update name/URL while preserving score history and pinned status.
   - **Deleted / Revoked Access:** Mark `status: "archived_or_missing"` without deleting historical evidence until confirmed.
   - **Visibility Change:** `public` $\rightarrow$ `private` immediately downgrades `privacy_tier` and removes the project from public portfolio candidates on next release.

---

### Implemented repository reconciliation contract

`careeros.change_detection` is a deterministic, private-state-only component. A collector provides authorised `RepositoryObservation` metadata with immutable `node_id`, full name, default branch, head SHA (or null for an empty repository), pushed time, visibility, archive and fork flags. `plan_content_fetch` returns only observed IDs needing fetches. Hashes bind sorted file paths and length-prefixed raw bytes; no collected code is executed. `reconcile` rejects incomplete or unexpected digest input, retains missing IDs and prior digests, and returns a versioned `SyncState` only after all required fetches succeeded.

For an incomplete inventory, missing IDs are unconfirmed rather than deleted; a complete scan may mark them archived-or-missing, never permanently removed. Metadata changes are independent of content changes. Identical content after a head-only change avoids cache invalidation, while visibility, archive, rename/transfer, fork and availability changes invalidate cached proposals. The collector must include all meaningful analysis inputs in the digest; the state writer must persist the result only after successful reconciliation. `blocked_node_ids` must be passed to the public projection and respected by downstream selection. Suppression is not approval; no private data is authorised for inference by this component.

Live network collection, vault writes, and integration of these decisions are not enabled by this implementation. Hosted CI #11 verified the synthetic test suite on `0a47884`.

## 3. Contribution Evidence & Rate Limiting

- **Individual Contribution (7% weight):** Inspect commit author `id` (immutable provider user ID) or verified `author.login` on bounded commit samples (`max_commits_sample`). Never infer ownership from unassociated commit emails, and never present a sampled commit ratio as an exact lifetime contribution percentage.
- **GitHub API Rate Limits:** Authenticated REST requests allow 5,000 req/hr (`X-RateLimit-Remaining`, `X-RateLimit-Reset`, `Retry-After`). `MOD-01` uses a **REST-first** collector (`ADR-007`) with bounded retries for `429`/rate-limit `403`/`5xx`, immediate fail-fast for `401`/permission `403`, and optional future GraphQL batching.

---

## 4. Implemented `MOD-01` Collector (`src/careeros/collectors/`)

- **`GitHubTokenCredential`:** Injected read-only GitHub App or fine-grained PAT credential; redacted in `repr()`/`str()` and excluded from logs, URLs, and exceptions.
- **`DiscoveryPolicy`:** Restrictive by default (`include_public=False`, `private_allowlist=frozenset()`, `include_forks=False`, `include_archived=False`).
- **`UrllibGitHubTransport` & `RateLimitedGitHubClient`:** HTTPS + TLS verification, same-origin redirect enforcement, `max_response_bytes` cap, `max_requests` budget, and deterministic injectable clocks/sleepers.
- **`GitHubCollector`:** Routes `TokenScheme.GITHUB_APP` to `/installation/repositories` and `TokenScheme.FINE_GRAINED_PAT` to `/user/repos` or `/users/{owner}/repos`; distinguishes `409` empty repos from `404` inaccessible branches; enforces immutable `node_id`/`numeric_id` private allowlists; separates `content_digest()` from `metadata_digest()`; supports bounded `CollectionContinuationState` resume.
- **Live Collector Qualification (`017-D` / `017-D1` — `qualify_live_github_collector_readonly()` / `run_collector_qualification_from_env()`, `AWAITING HOSTED CI #148`):** Enforces read-only access via `ReadOnlyGitHubTransport` (defined canonically in `careeros.collectors.transport`), validates credential owner identity (`/user` for PAT; owner/id checks for App), verifies both `Metadata: Read-only` (`/repos/...`) and `Contents: Read-only` (`/repos/.../contents?ref=...`), enforces immutable `private_allowlist` / `private_allowlist_numeric_ids` against **authorized** repository identities only, excludes or fails closed on unexpected private scope, enforces request/response/rate-limit/time budgets and incomplete pagination checks, and emits a sanitized `CollectorQualificationResult` with zero secrets or repo identifiers. Disabled workflow template: `docs/templates/career-vault-collector-qualify.yml`. Live collection remains **NOT QUALIFIED** until owner-authorized credential provisioning.
