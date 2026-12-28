"""Date precision for education without inventing calendar days."""

from datetime import date
from typing import Annotated

from pydantic import Field, StrictStr

YearMonth = Annotated[StrictStr, Field(pattern=r"^[1-9][0-9]{3}-(0[1-9]|1[0-2])$")]
EducationDate = date | YearMonth


def education_date_iso(value: EducationDate) -> str:
    """Preserve the supplied ISO date or ISO year-month representation."""
    return value.isoformat() if isinstance(value, date) else value


def education_portfolio_range(start: EducationDate, end: EducationDate | None) -> str:
    """Retain legacy year-only display for exact dates; preserve partial months."""
    first = str(start.year) if isinstance(start, date) else start
    last = str(end.year) if isinstance(end, date) else end or "Present"
    return f"{first}–{last}"
