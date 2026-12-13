"""The pre-filter: valid read-only SQL passes, and stacked SQL does not."""

import pytest

from scoped_pg_mcp import sqlguard


@pytest.mark.parametrize("sql", [
    'SELECT 1 AS "a;b"',
    'SELECT 1 AS "a"";b"',
    r"SELECT E'it\'s; ok'",
    "(SELECT 1)",
    "( (SELECT 1) UNION SELECT 2)",
    "SELECT $t1$a;b$t1$",
    "SELECT $$a;b$$",
    "SELECT 1 /* a /* b */ ; */",
    "SELECT 'it''s; ok';",
])
def test_valid_statements_pass(sql):
    sqlguard.check(sql)


@pytest.mark.parametrize("sql", [
    "",
    "/* only a comment */",
    "SELECT 1; DROP TABLE film",
    "(DELETE FROM film)",
    r"SELECT 'a\'; DROP TABLE film; --'",          # no escape without E
    r"SELECT E'a\\'; DROP TABLE film; --'",
    "SELECT 1 AS e'x'; DROP TABLE film",
    "SELECT 1 /* a /* b */ */ ; DROP TABLE film",
    'SELECT 1 AS "a"; DROP TABLE film',
    "SELECT $t1$a$t1$; DROP TABLE film",
])
def test_stacked_and_writing_statements_fail(sql):
    with pytest.raises(sqlguard.GuardRejection):
        sqlguard.check(sql)
