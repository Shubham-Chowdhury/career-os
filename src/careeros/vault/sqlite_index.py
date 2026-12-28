"""Ephemeral stdlib sqlite3 relational index reconstructed from canonical JSON (`MOD-03`)."""

import sqlite3
from typing import Any

from pydantic import ValidationError
from pydantic_core import PydanticSerializationError

from careeros.errors import KnowledgeValidationError
from careeros.knowledge.education_dates import education_date_iso
from careeros.knowledge.snapshot import KnowledgeSnapshot


class EphemeralSQLiteIndex:
    """Disposable in-memory SQLite index rebuilt deterministically from KnowledgeSnapshot."""

    def __init__(self, database: str = ":memory:") -> None:
        self._conn = sqlite3.connect(database)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._fts_enabled = False
        self._init_schema()

    @property
    def fts_enabled(self) -> bool:
        """Return whether SQLite FTS5 virtual table is active."""
        return self._fts_enabled

    def close(self) -> None:
        """Close the ephemeral SQLite connection."""
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS repositories (
                    id TEXT PRIMARY KEY,
                    github_node_id TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    visibility TEXT NOT NULL,
                    privacy_tier TEXT NOT NULL,
                    archived INTEGER NOT NULL,
                    availability_status TEXT NOT NULL DEFAULT 'observed'
                );
                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    pinned INTEGER NOT NULL,
                    excluded INTEGER NOT NULL,
                    display_order INTEGER,
                    summary TEXT,
                    privacy_tier TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS project_repositories (
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    repository_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
                    PRIMARY KEY (project_id, repository_id)
                );
                CREATE TABLE IF NOT EXISTS evidence_records (
                    id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    stable_source_id TEXT NOT NULL,
                    verification_state TEXT NOT NULL,
                    contribution_scope TEXT NOT NULL,
                    privacy_tier TEXT NOT NULL,
                    is_current INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS skills (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    proficiency INTEGER,
                    privacy_tier TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS skill_evidence (
                    skill_id TEXT NOT NULL REFERENCES skills(id) ON DELETE CASCADE,
                    evidence_id TEXT NOT NULL REFERENCES evidence_records(id) ON DELETE CASCADE,
                    PRIMARY KEY (skill_id, evidence_id)
                );
                CREATE TABLE IF NOT EXISTS certifications (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    issue_date TEXT NOT NULL,
                    expiry_date TEXT,
                    verification_state TEXT NOT NULL,
                    privacy_tier TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS educations (
                    id TEXT PRIMARY KEY,
                    institution TEXT NOT NULL,
                    degree TEXT NOT NULL,
                    start_date TEXT NOT NULL,
                    end_date TEXT,
                    privacy_tier TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS claims (
                    id TEXT PRIMARY KEY,
                    entity_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    verification_state TEXT NOT NULL,
                    owner_confirmed INTEGER NOT NULL,
                    privacy_tier TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS claim_evidence (
                    claim_id TEXT NOT NULL REFERENCES claims(id) ON DELETE CASCADE,
                    evidence_id TEXT NOT NULL REFERENCES evidence_records(id) ON DELETE CASCADE,
                    PRIMARY KEY (claim_id, evidence_id)
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    destination TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    target_digest TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    approved_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_projects_flags
                    ON projects(pinned, excluded, privacy_tier);
                CREATE INDEX IF NOT EXISTS idx_certs_expiry
                    ON certifications(expiry_date, privacy_tier);
                CREATE INDEX IF NOT EXISTS idx_approvals_dest
                    ON approvals(destination, target_id, decision);
                """
            )
            try:
                self._conn.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS projects_fts "
                    "USING fts5(project_id UNINDEXED, title, summary);"
                )
                self._fts_enabled = True
            except sqlite3.OperationalError:
                self._fts_enabled = False

    def rebuild_from_snapshot(self, snapshot: KnowledgeSnapshot) -> None:
        """Validate snapshot and deterministically rebuild all ephemeral SQLite tables."""
        try:
            validated = KnowledgeSnapshot.model_validate(
                snapshot.model_dump(mode="python", warnings="error")
            )
        except (ValidationError, PydanticSerializationError) as exc:
            raise KnowledgeValidationError("Invalid snapshot provided to SQLite index.") from exc

        with self._conn:
            tables = (
                "claim_evidence",
                "claims",
                "skill_evidence",
                "skills",
                "project_repositories",
                "projects",
                "repositories",
                "evidence_records",
                "certifications",
                "educations",
                "approvals",
            )
            for table in tables:
                self._conn.execute(f"DELETE FROM {table};")  # noqa: S608
            if self._fts_enabled:
                self._conn.execute("DELETE FROM projects_fts;")

            self._conn.executemany(
                "INSERT INTO repositories "
                "(id, github_node_id, name, visibility, privacy_tier, "
                "archived, availability_status) VALUES (?, ?, ?, ?, ?, ?, ?);",
                [
                    (
                        r.id,
                        r.github_node_id,
                        r.name,
                        r.visibility,
                        r.privacy_tier.value,
                        int(r.archived),
                        r.availability_status,
                    )
                    for r in sorted(validated.repositories, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO projects "
                "(id, title, status, pinned, excluded, display_order, summary, privacy_tier) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                [
                    (
                        p.id,
                        p.title,
                        p.status,
                        int(p.pinned),
                        int(p.excluded),
                        p.display_order,
                        p.summary,
                        p.privacy_tier.value,
                    )
                    for p in sorted(validated.projects, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO project_repositories (project_id, repository_id) VALUES (?, ?);",
                [
                    (p.id, rid)
                    for p in sorted(validated.projects, key=lambda x: x.id)
                    for rid in sorted(set(p.repo_ids))
                ],
            )
            if self._fts_enabled:
                self._conn.executemany(
                    "INSERT INTO projects_fts (project_id, title, summary) VALUES (?, ?, ?);",
                    [(p.id, p.title, p.summary or "") for p in validated.projects],
                )
            self._conn.executemany(
                "INSERT INTO evidence_records "
                "(id, source_type, stable_source_id, verification_state, "
                "contribution_scope, privacy_tier, is_current) VALUES (?, ?, ?, ?, ?, ?, ?);",
                [
                    (
                        ev.id,
                        ev.source_type.value,
                        ev.stable_source_id,
                        ev.verification_state.value,
                        ev.contribution_scope.value,
                        ev.privacy_tier.value,
                        int(ev.is_current),
                    )
                    for ev in sorted(validated.evidence, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO skills (id, name, category, proficiency, privacy_tier) "
                "VALUES (?, ?, ?, ?, ?);",
                [
                    (s.id, s.name, s.category, s.proficiency, s.privacy_tier.value)
                    for s in sorted(validated.skills, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO skill_evidence (skill_id, evidence_id) VALUES (?, ?);",
                [
                    (s.id, eid)
                    for s in sorted(validated.skills, key=lambda x: x.id)
                    for eid in sorted(set(s.evidence_ids))
                ],
            )
            self._conn.executemany(
                "INSERT INTO certifications "
                "(id, title, issuer, issue_date, expiry_date, verification_state, privacy_tier) "
                "VALUES (?, ?, ?, ?, ?, ?, ?);",
                [
                    (
                        c.id,
                        c.title,
                        c.issuer,
                        c.issue_date.isoformat(),
                        c.expiry_date.isoformat() if c.expiry_date else None,
                        c.verification_state.value,
                        c.privacy_tier.value,
                    )
                    for c in sorted(validated.certifications, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO educations "
                "(id, institution, degree, start_date, end_date, privacy_tier) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                [
                    (
                        e.id,
                        e.institution,
                        e.degree,
                        education_date_iso(e.start_date),
                        education_date_iso(e.end_date) if e.end_date else None,
                        e.privacy_tier.value,
                    )
                    for e in sorted(validated.educations, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO claims "
                "(id, entity_id, text, verification_state, owner_confirmed, privacy_tier) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                [
                    (
                        cl.id,
                        cl.entity_id,
                        cl.text,
                        cl.verification_state.value,
                        int(cl.owner_confirmed),
                        cl.privacy_tier.value,
                    )
                    for cl in sorted(validated.claims, key=lambda x: x.id)
                ],
            )
            self._conn.executemany(
                "INSERT INTO claim_evidence (claim_id, evidence_id) VALUES (?, ?);",
                [
                    (cl.id, eid)
                    for cl in sorted(validated.claims, key=lambda x: x.id)
                    for eid in sorted(set(cl.evidence_ids))
                ],
            )
            self._conn.executemany(
                "INSERT INTO approvals "
                "(id, destination, target_id, target_digest, decision, approved_at) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                [
                    (
                        a.id,
                        a.destination.value,
                        a.target_id,
                        a.target_digest,
                        a.decision,
                        a.approved_at.isoformat(),
                    )
                    for a in sorted(validated.approvals, key=lambda x: x.id)
                ],
            )

    def list_projects_with_repositories(self) -> list[dict[str, Any]]:
        """Internal-only: return projects joined with linked repository metadata."""
        rows = self._conn.execute(
            """
            SELECT p.id AS project_id, p.title, p.status, p.privacy_tier,
                   r.id AS repository_id, r.github_node_id, r.visibility,
                   r.availability_status
            FROM projects p
            LEFT JOIN project_repositories pr ON pr.project_id = p.id
            LEFT JOIN repositories r ON r.id = pr.repository_id
            ORDER BY p.id, r.id;
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def list_verified_skills(self) -> list[dict[str, Any]]:
        """Internal-only: return skills backed by current verified/confirmed/supported evidence."""
        rows = self._conn.execute(
            """
            SELECT s.id, s.name, s.category, s.proficiency, s.privacy_tier,
                   COUNT(se.evidence_id) AS evidence_count
            FROM skills s
            INNER JOIN skill_evidence se ON se.skill_id = s.id
            INNER JOIN evidence_records er ON er.id = se.evidence_id
            WHERE er.is_current = 1
              AND er.verification_state IN (
                  'owner_confirmed', 'source_supported', 'issuer_verified'
              )
            GROUP BY s.id
            ORDER BY s.id;
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def list_certifications(self, *, expiring_before: str | None = None) -> list[dict[str, Any]]:
        """Return certifications, optionally filtered to those expiring before an ISO date."""
        if expiring_before is not None:
            rows = self._conn.execute(
                """
                SELECT id, title, issuer, issue_date, expiry_date, verification_state, privacy_tier
                FROM certifications
                WHERE expiry_date IS NOT NULL AND expiry_date <= ?
                ORDER BY expiry_date, id;
                """,
                (expiring_before,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT id, title, issuer, issue_date, expiry_date, verification_state, privacy_tier
                FROM certifications
                ORDER BY id;
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def list_educations(self) -> list[dict[str, Any]]:
        """Return education records ordered by ID."""
        rows = self._conn.execute(
            "SELECT id, institution, degree, start_date, end_date, privacy_tier "
            "FROM educations ORDER BY id;"
        ).fetchall()
        return [dict(row) for row in rows]

    def list_evidence_backed_claims(self) -> list[dict[str, Any]]:
        """Internal-only: return claims backed by current verified evidence or owner_confirmed."""
        rows = self._conn.execute(
            """
            SELECT c.id, c.entity_id, c.text, c.verification_state, c.owner_confirmed,
                   c.privacy_tier, COUNT(er.id) AS evidence_count
            FROM claims c
            LEFT JOIN claim_evidence ce ON ce.claim_id = c.id
            LEFT JOIN evidence_records er
                ON er.id = ce.evidence_id
                AND er.is_current = 1
                AND er.verification_state IN (
                    'owner_confirmed', 'source_supported', 'issuer_verified'
                )
            GROUP BY c.id
            HAVING COUNT(er.id) > 0 OR c.owner_confirmed = 1
            ORDER BY c.id;
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def list_historical_evidence(self, *, stable_source_id: str) -> list[dict[str, Any]]:
        """Internal-only: return superseded/historical evidence records for a source."""
        rows = self._conn.execute(
            """
            SELECT id, source_type, stable_source_id, verification_state,
                   contribution_scope, privacy_tier, is_current
            FROM evidence_records
            WHERE stable_source_id = ? AND is_current = 0
            ORDER BY id;
            """,
            (stable_source_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def list_pinned_and_excluded_projects(self) -> list[dict[str, Any]]:
        """Return projects marked pinned or excluded."""
        rows = self._conn.execute(
            """
            SELECT id, title, pinned, excluded, privacy_tier
            FROM projects
            WHERE pinned = 1 OR excluded = 1
            ORDER BY id;
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def list_approvals(self, *, destination: str | None = None) -> list[dict[str, Any]]:
        """Return approval records, optionally filtered by destination."""
        if destination is not None:
            rows = self._conn.execute(
                """
                SELECT id, destination, target_id, target_digest, decision, approved_at
                FROM approvals
                WHERE destination = ?
                ORDER BY id;
                """,
                (destination,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT id, destination, target_id, target_digest, decision, approved_at
                FROM approvals
                ORDER BY id;
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def search_projects(self, query: str) -> list[dict[str, Any]]:
        """Search projects using FTS5 when available, falling back to parameterized LIKE."""
        cleaned = query.strip()
        if not cleaned:
            return []
        if self._fts_enabled:
            try:
                rows = self._conn.execute(
                    """
                    SELECT p.id, p.title, p.summary, p.privacy_tier
                    FROM projects_fts f
                    INNER JOIN projects p ON p.id = f.project_id
                    WHERE projects_fts MATCH ?
                    ORDER BY p.id;
                    """,
                    (f'"{cleaned.replace(chr(34), "")}"',),
                ).fetchall()
                return [dict(row) for row in rows]
            except sqlite3.OperationalError:
                pass
        pattern = f"%{cleaned}%"
        rows = self._conn.execute(
            """
            SELECT id, title, summary, privacy_tier
            FROM projects
            WHERE title LIKE ? OR COALESCE(summary, '') LIKE ?
            ORDER BY id;
            """,
            (pattern, pattern),
        ).fetchall()
        return [dict(row) for row in rows]
