"""Database connections, the fail-closed privilege audit, and (in later
steps) read-only query execution with caps and error normalization.
"""

from __future__ import annotations

import psycopg

from .profiles import Profile

DANGEROUS_ROLES = [
    "pg_read_server_files",
    "pg_write_server_files",
    "pg_execute_server_program",
    "pg_read_all_data",
    "pg_write_all_data",
]

WRITE_PRIVILEGES = ["INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES"]


def run_privilege_audit(dsn: str, profile: Profile) -> list[str]:
    """Compare the role's real privileges with the profile manifest.

    Returns a list of human-readable failures. Empty means the server may
    start. Any failure means drift: the caller must exit with code 3.
    """
    failures: list[str] = []
    with psycopg.connect(dsn, autocommit=True) as conn:
        row = conn.execute(
            "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        if row is None:
            return [f"role {profile.name} does not exist or DSN did not authenticate as it"]
        for flag, value in zip(
            ["rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls"], row
        ):
            if value:
                failures.append(f"{flag} is true for role {profile.name}")

        for dangerous in DANGEROUS_ROLES:
            has = conn.execute(
                "SELECT pg_has_role(current_user, %s, 'MEMBER')", (dangerous,)
            ).fetchone()[0]
            if has:
                failures.append(f"role is a member of {dangerous}")

        readonly = conn.execute("SHOW default_transaction_read_only").fetchone()[0]
        if readonly != "on":
            failures.append(f"default_transaction_read_only is '{readonly}', expected 'on'")
        timeout = conn.execute("SHOW statement_timeout").fetchone()[0]
        timeout_ms = _parse_timeout_ms(timeout)
        if timeout_ms is None or timeout_ms == 0:
            failures.append(f"statement_timeout is not set (got '{timeout}')")
        elif timeout_ms > profile.statement_timeout_ms:
            failures.append(
                f"statement_timeout {timeout} exceeds profile limit "
                f"{profile.statement_timeout_ms} ms"
            )

        # No write privileges on any table, no CREATE on any schema.
        write_rows = conn.execute(
            "SELECT c.relname, p.privilege_type FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN LATERAL unnest(%s::text[]) AS p(privilege_type) "
            "WHERE n.nspname = 'public' AND c.relkind IN ('r','p') "
            "AND has_table_privilege(current_user, c.oid, p.privilege_type)",
            (WRITE_PRIVILEGES,),
        ).fetchall()
        for relname, priv in write_rows:
            failures.append(f"role has {priv} on table {relname}")

        create_rows = conn.execute(
            "SELECT n.nspname FROM pg_namespace n "
            "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' "
            "AND has_schema_privilege(current_user, n.oid, 'CREATE')"
        ).fetchall()
        for (nspname,) in create_rows:
            failures.append(f"role has CREATE on schema {nspname}")

        # Effective SELECT privileges must match the manifest exactly.
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace WHERE n.nspname = 'public' "
                "AND c.relkind IN ('r','p') ORDER BY c.relname"
            ).fetchall()
        ]
        manifest = profile.manifest
        expected_full = set(manifest.full_select)
        expected_columns = {t: set(cols) for t, cols in manifest.column_select.items()}

        for table in tables:
            full = conn.execute(
                "SELECT has_table_privilege(current_user, %s, 'SELECT')", (table,)
            ).fetchone()[0]
            columns = [
                r[0]
                for r in conn.execute(
                    "SELECT a.attname FROM pg_attribute a "
                    "JOIN pg_class c ON c.oid = a.attrelid "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public' AND c.relname = %s "
                    "AND a.attnum > 0 AND NOT a.attisdropped "
                    "AND has_column_privilege(current_user, c.oid, a.attname, 'SELECT') "
                    "ORDER BY a.attnum",
                    (table,),
                ).fetchall()
            ]
            if full:
                if table not in expected_full:
                    failures.append(f"unexpected full SELECT on table {table}")
            else:
                actual_cols = set(columns)
                expected_cols = expected_columns.get(table, set())
                if actual_cols != expected_cols:
                    extra = sorted(actual_cols - expected_cols)
                    missing = sorted(expected_cols - actual_cols)
                    failures.append(
                        f"column SELECT drift on {table}: extra={extra} missing={missing}"
                    )
        for table in expected_full - set(tables):
            failures.append(f"manifest declares SELECT on {table} but the table does not exist")
        for table in expected_columns:
            if table not in tables:
                failures.append(f"manifest declares column SELECT on {table} but it does not exist")
            elif conn.execute(
                "SELECT has_table_privilege(current_user, %s, 'SELECT')", (table,)
            ).fetchone()[0]:
                failures.append(f"manifest declares column-level SELECT on {table} but role has full SELECT")
    return failures


def _parse_timeout_ms(value: str) -> int | None:
    """Parse a SHOW-style timeout like '2s', '2000ms', '2min' into ms."""
    value = value.strip().lower()
    units = {"ms": 1, "s": 1000, "min": 60_000, "h": 3_600_000, "d": 86_400_000}
    for unit, factor in units.items():
        if value.endswith(unit):
            num = value[: -len(unit)].strip()
            try:
                return int(float(num) * factor)
            except ValueError:
                return None
    try:
        return int(float(value))
    except ValueError:
        return None
