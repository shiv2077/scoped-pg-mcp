#!/usr/bin/env python3
"""Write docs/system_design.svg and docs/system_design.excalidraw from one box and arrow list."""

from __future__ import annotations

from pathlib import Path

from diagram import Arrow, Box, Diagram, Region, Text, write

STEM = Path(__file__).resolve().parent.parent / "docs" / "system_design"
BLUE, GREEN, ORANGE = "#e7f5ff", "#ebfbee", "#fff4e6"


def build() -> Diagram:
    return Diagram(
        w=1000, h=700,
        boxes=[
            Box("startup", 220, 15, 400, 50, ["Startup privilege audit, exit 3"], ORANGE),
            Box("client", 20, 130, 160, 60, ["MCP client"], external=True),
            Box("stdio", 220, 130, 160, 60, ["stdio"], BLUE),
            Box("era", 420, 130, 160, 60, ["Era", "detection"], BLUE),
            Box("dispatch", 620, 130, 160, 60, ["Dispatch"], BLUE),
            Box("profile", 820, 130, 160, 60, ["Profile gate"], BLUE),
            Box("pydantic", 820, 270, 160, 60, ["Pydantic", "validation"], BLUE),
            Box("guard", 620, 270, 160, 60, ["sqlguard", "pre-filter"], dashed=True),
            Box("cost", 420, 270, 160, 60, ["Cost gate"], dashed=True),
            Box("driver", 220, 270, 160, 60, ["Driver", "single stmt"], BLUE),
            Box("readonly", 450, 440, 190, 80, ["Read-only", "transaction", "= guardrail"], dashed=True),
            Box("grants", 220, 440, 190, 80, ["Role grants", "and ownership", "= boundary"], GREEN, stroke=6),
            Box("caps", 20, 440, 160, 80, ["Row and byte", "caps, error", "normalizing"], BLUE),
            Box("log", 820, 440, 160, 80, ["Audit log", "(optional)"], dashed=True),
            Box("k1", 20, 630, 110, 40, ["built"], BLUE),
            Box("k2", 160, 630, 290, 40, ["guardrail or optional"], dashed=True),
            Box("k3", 480, 630, 240, 40, ["security boundary"], GREEN, stroke=6),
        ],
        regions=[Region(200, 420, 460, 120, "Postgres 17, 2 s timeout, one new connection per call")],
        arrows=[
            Arrow("startup", "stdio", via=[(300, 100)], label="before any request", at=(420, 97)),
            Arrow("client", "stdio", label="JSON-RPC line", at=(120, 112)),
            Arrow("stdio", "era"),
            Arrow("era", "dispatch", label="_meta or initialize", at=(660, 112)),
            Arrow("dispatch", "profile"),
            Arrow("profile", "pydantic", label="visible tools", at=(800, 230)),
            Arrow("pydantic", "guard"),
            Arrow("guard", "cost", label="read-only keyword", at=(600, 252)),
            Arrow("cost", "driver", label="under cost cap", at=(340, 252)),
            Arrow("cost", "readonly", via=[(500, 370), (545, 370)], label="EXPLAIN", at=(610, 372)),
            Arrow("driver", "readonly", via=[(300, 400), (545, 400)], label="one statement", at=(400, 385)),
            Arrow("readonly", "grants"),
            Arrow("grants", "caps"),
            Arrow("caps", "client", label="rows or SQLSTATE", at=(112, 345)),
            Arrow("pydantic", "log", label="every call", at=(900, 385)),
        ],
        texts=[Text(20, 612, "Legend", bold=True)],
    )


if __name__ == "__main__":
    STEM.parent.mkdir(exist_ok=True)
    write(build(), STEM, "scoped-pg-mcp")
