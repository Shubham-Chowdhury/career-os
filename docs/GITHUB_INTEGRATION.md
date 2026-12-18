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

- **Individual Contribution (7% weight):** Inspect commit author email/login ratio on non-forked and forked repos to compute owner contribution percentage.
- **GitHub API Rate Limits:** Authenticated REST requests allow 5,000 req/hr; GraphQL allows 5,000 points/hr. `MOD-01` uses GraphQL batching where possible, honours `X-RateLimit-Remaining` and `Retry-After` headers, and aborts gracefully if exhausted.
