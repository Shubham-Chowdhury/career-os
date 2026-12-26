"""Dependency-free Git object ID validation helper (`017-A1`)."""

from __future__ import annotations

import re
from typing import Final

_GIT_OID_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")


def is_valid_git_oid(sha: str) -> bool:
    """Return True if `sha` is a lowercase 40-character hexadecimal Git object ID."""
    return bool(_GIT_OID_RE.fullmatch(sha))
