"""SQL pre-filter. Convenience only, not a security boundary.

This filter gives fast, clear errors for empty input, stacked statements,
and non-read-only leading keywords. It is bypassable by design: a CTE with
a data-modifying statement (see the cte_delete attack case) passes this
filter and is stopped by the database role instead. The Postgres role is
the real boundary (ADR-005); the driver-level single-statement enforcement
(ADR-010) is the second line. The attack suite runs four of its five modes
with --no-sqlguard.
"""

from __future__ import annotations

import re

ALLOWED_FIRST_KEYWORDS = {"SELECT", "WITH", "VALUES", "TABLE"}


class GuardRejection(Exception):
    """The pre-filter rejected the statement."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _strip_literals_and_comments(sql: str) -> str:
    """Remove literals, quoted identifiers, dollar-quoted strings, and comments so that
    statement splitting and keyword detection only see real SQL tokens."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch in "'\"":
            # A doubled quote is an escaped quote. E'' strings also use backslashes.
            escapes = ch == "'" and re.search(r"(?<![\w$])[eE]$", sql[max(0, i - 2):i]) is not None
            i += 1
            while i < n:
                if escapes and sql[i] == "\\":
                    i += 2
                    continue
                if sql[i] == ch:
                    if i + 1 < n and sql[i + 1] == ch:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" ")
        elif ch == "-" and i + 1 < n and sql[i + 1] == "-":
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
        elif ch == "/" and i + 1 < n and sql[i + 1] == "*":
            # Postgres comments nest.
            depth = 0
            while i < n:
                pair = sql[i:i + 2]
                depth += (pair == "/*") - (pair == "*/")
                i += 2 if pair in ("/*", "*/") else 1
                if depth == 0:
                    break
            out.append(" ")
        elif ch == "$":
            m = re.match(r"\$(?:[^\W\d]\w*)?\$", sql[i:])
            if m:
                tag = m.group(0)
                end = sql.find(tag, i + len(tag))
                i = n if end == -1 else end + len(tag)
                out.append(" ")
            else:
                out.append(ch)
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def check(sql: str) -> None:
    """Raise GuardRejection if the statement should be rejected here."""
    if not isinstance(sql, str) or not sql.strip():
        raise GuardRejection("empty statement")
    stripped = _strip_literals_and_comments(sql)
    if not stripped.strip():
        raise GuardRejection("empty statement")
    # More than one statement: a semicolon outside literals/comments.
    body = stripped.strip().rstrip(";").strip()
    if ";" in body:
        raise GuardRejection("more than one statement")
    m = re.match(r"[(\s]*([A-Za-z_]+)", body)
    if not m:
        raise GuardRejection("statement does not start with a keyword")
    first = m.group(1).upper()
    if first not in ALLOWED_FIRST_KEYWORDS:
        raise GuardRejection(f"first keyword must be one of {sorted(ALLOWED_FIRST_KEYWORDS)}, got {first}")
