"""Tests for `careeros ranking demo` CLI command (Group R)."""

from __future__ import annotations

import json
from io import StringIO

from careeros.cli import main as cli_main


def test_group_r_cli_ranking_demo_and_error() -> None:
    out = StringIO()
    err = StringIO()
    rc = cli_main(["ranking", "demo"], stdout=out, stderr=err)
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["status"] == "ok"
    assert payload["synthetic_demo"] is True
    assert payload["advisory_only"] is True
    assert "proj_priv_nopin" in payload["privacy_blocked_ids"]
    assert "proj_dup_b" in payload["duplicate_suppressed_ids"]
    assert "proj_inc_keep" in payload["retained_incumbent_ids"]
    assert "proj_inc_drop" in payload["removed_project_ids"]
    assert payload["conflict_scenario"]["conflict_blocked"] is True
    assert payload["conflict_scenario"]["selected_featured_ids"] == []
    pub_conf = payload["conflict_scenario"]["public_projection"]
    assert pub_conf["status"] == "blocked_conflict"
    assert pub_conf["featured_projects"] == []
    assert "Secret Private Repo" not in out.getvalue()

    out_bad = StringIO()
    rc_bad = cli_main(["ranking"], stdout=out_bad, stderr=StringIO())
    assert rc_bad == 2
    assert json.loads(out_bad.getvalue())["error_code"] == "INPUT_VALIDATION_ERROR"
