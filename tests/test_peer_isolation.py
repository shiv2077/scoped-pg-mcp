"""What one analyst session can do to another one through the query tool, with
every layer on. Recorded with the Postgres defaults and with db/roles.sql. The
tool is called in process, because the startup audit refuses the defaults."""

import json
import threading
import time

import psycopg

from conftest import PROFILE_DSNS, ROOT, SUPERUSER_DSN, requires_db
from scoped_pg_mcp import tools
from scoped_pg_mcp.profiles import PROFILES

pytestmark = requires_db

SIGNALS = ["pg_terminate_backend", "pg_cancel_backend"]


def query(sql: str) -> dict:
    ctx = tools.ToolContext(dsn=PROFILE_DSNS["analyst"], profile=PROFILES["analyst"])
    return tools.call_tool(ctx, "query", {"sql": sql}).payload


def attack(sql: str) -> tuple[dict, str | None]:
    """Run sql, with {pid} filled in, while a second analyst session sleeps.
    Returns the reply and the SQLSTATE that ended the sleep, if any."""
    ended: list[str | None] = []
    with psycopg.connect(PROFILE_DSNS["analyst"], autocommit=True) as peer, \
            psycopg.connect(SUPERUSER_DSN, autocommit=True) as admin:
        pid = peer.info.backend_pid
        peer.execute("SET statement_timeout = 0")

        def sleep() -> None:
            try:
                peer.execute("SELECT pg_sleep(60), 'peer text'")
            except psycopg.Error as exc:
                ended.append(exc.sqlstate)

        thread = threading.Thread(target=sleep)
        thread.start()
        try:
            for _ in range(100):
                if admin.execute("SELECT wait_event FROM pg_stat_activity WHERE pid = %s", (pid,)).fetchone()[0] == "PgSleep":
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("the peer session never started to sleep")
            reply = query(sql.format(pid=pid))
            thread.join(1)
            sqlstate = ended[0] if ended else None
        finally:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
            thread.join(10)
    return reply, sqlstate


def measure() -> dict:
    result = {}
    for name in SIGNALS:
        reply, ended = attack(f"SELECT {name}({{pid}})")
        result[name] = {"outcome": f"{reply['stage']}/{reply['mechanism']}", "sqlstate": reply.get("sqlstate"),
                        "peer_query_ended_with": ended}
    reply, _ended = attack("SELECT query FROM pg_stat_activity WHERE pid = {pid}")
    result["peer_query_text_visible"] = "peer text" in json.dumps(reply["rows"])
    return result


def test_peer_sessions():
    with psycopg.connect(SUPERUSER_DSN, autocommit=True) as admin:
        admin.execute("GRANT EXECUTE ON FUNCTION pg_terminate_backend(int, bigint), pg_cancel_backend(int) TO PUBLIC")
        admin.execute("ALTER ROLE scoped_analyst RESET track_activities")
        try:
            default = measure()
        finally:
            admin.execute((ROOT / "db" / "roles.sql").read_text())
    current = measure()
    out = ROOT / "results" / "peer_isolation.json"
    out.write_text(json.dumps({"postgres_default": default, "with_roles_sql": current},
                              indent=2, sort_keys=True) + "\n")
    assert [default[n]["peer_query_ended_with"] for n in SIGNALS] == ["57P01", "57014"]
    assert default["peer_query_text_visible"] is True
    assert [current[n]["sqlstate"] for n in SIGNALS] == ["42501", "42501"]
    assert [current[n]["peer_query_ended_with"] for n in SIGNALS] == [None, None]
    assert current["peer_query_text_visible"] is False
