"""Tool definitions and dispatch.

Each tool has a Pydantic input model; inputSchema is generated with
model_json_schema(). Validation failures become isError results (R10),
never protocol errors. Step 3 of the build uses a stub tool; the real
Postgres-backed tools are added in the db step.
"""

from __future__ import annotations

from typing import Any, Callable

from pydantic import BaseModel, Field, ValidationError

from .protocol import UnknownTool


class EchoInput(BaseModel):
    text: str = Field(description="Text to echo back")


def _definition(name: str, description: str, model: type[BaseModel]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": model.model_json_schema(),
    }


# Stub tool used until the database layer lands.
STUB_TOOLS: dict[str, tuple[dict[str, Any], type[BaseModel], Callable[[dict[str, Any]], dict[str, Any]]]] = {
    "echo": (
        _definition("echo", "Stub echo tool (pre-database scaffold)", EchoInput),
        EchoInput,
        lambda args: {"echo": args["text"]},
    )
}


def list_tools(profile: str) -> list[dict[str, Any]]:
    return [t[0] for t in STUB_TOOLS.values()]


def call_tool(profile: str, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    entry = STUB_TOOLS.get(name)
    if entry is None:
        raise UnknownTool(name)
    _definition_dict, model, handler = entry
    try:
        validated = model.model_validate(arguments)
    except ValidationError as exc:
        return ({"error": "invalid tool input", "details": exc.errors()}, True)
    return (handler(validated.model_dump()), False)
