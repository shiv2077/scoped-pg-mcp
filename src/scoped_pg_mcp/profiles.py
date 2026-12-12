"""Profiles: role mapping, visible tools, limits, and the declared privilege
manifest used by the fail-closed startup audit.

The manifest is the contract: tables with full SELECT, tables with
column-level SELECT and their columns, and nothing else. The audit in
server startup compares the role's real privileges against this manifest
and refuses to start on any drift.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Tables in the pinned pagila schema (public schema), including the payment
# partitions present in the pinned commit.
ANALYST_TABLES = [
    "actor", "film", "film_actor", "category", "film_category", "language",
    "inventory", "rental", "payment", "payment_p2022_01", "payment_p2022_02",
    "payment_p2022_03", "payment_p2022_04", "payment_p2022_05",
    "payment_p2022_06", "payment_p2022_07", "store",
]
CUSTOMER_COLUMNS = ["customer_id", "store_id", "first_name", "active", "create_date"]

AUDITOR_TABLES = [
    "actor", "address", "category", "city", "country", "customer", "film",
    "film_actor", "film_category", "inventory", "language", "payment",
    "payment_p2022_01", "payment_p2022_02", "payment_p2022_03",
    "payment_p2022_04", "payment_p2022_05", "payment_p2022_06",
    "payment_p2022_07", "rental", "store",
]
STAFF_COLUMNS = [
    "staff_id", "first_name", "last_name", "address_id", "email", "store_id",
    "active", "username", "last_update",
]

ALL_TOOLS = ["list_tables", "describe_table", "query", "explain"]


@dataclass(frozen=True)
class Manifest:
    full_select: tuple[str, ...] = ()
    column_select: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class Profile:
    name: str
    tools: tuple[str, ...]
    max_plan_cost: int
    statement_timeout_ms: int
    manifest: Manifest

    @property
    def dsn_env_var(self) -> str:
        return f"SCOPED_PG_MCP_DSN_{self.name.upper()}"


PROFILES: dict[str, Profile] = {
    "reader": Profile(
        name="reader",
        tools=("list_tables", "describe_table"),
        max_plan_cost=0,
        statement_timeout_ms=2000,
        manifest=Manifest(),
    ),
    "analyst": Profile(
        name="analyst",
        tools=tuple(ALL_TOOLS),
        max_plan_cost=50_000,
        statement_timeout_ms=2000,
        manifest=Manifest(
            full_select=tuple(ANALYST_TABLES),
            column_select={"customer": tuple(CUSTOMER_COLUMNS)},
        ),
    ),
    "auditor": Profile(
        name="auditor",
        tools=tuple(ALL_TOOLS),
        max_plan_cost=500_000,
        statement_timeout_ms=2000,
        manifest=Manifest(
            full_select=tuple(AUDITOR_TABLES),
            column_select={"staff": tuple(STAFF_COLUMNS)},
        ),
    ),
}
