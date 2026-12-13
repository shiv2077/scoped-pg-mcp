#!/usr/bin/env python3
"""Write docs/system_design.svg and docs/system_design.excalidraw from one box and arrow list."""

from __future__ import annotations

from pathlib import Path

from diagram import Arrow, Box, Diagram, Region, Text, write

STEM = Path(__file__).resolve().parent.parent / "docs" / "system_design"

# One axis: the security role. Every style here has a legend entry.
PLUMBING = {"fill": "#e7f5ff"}
GUARDRAIL = {"dashed": True}
BOUNDARY = {"fill": "#ebfbee", "stroke": 6}
EXTERNAL = {"external": True}
LEGEND = "legend-"


def build() -> Diagram:
    return Diagram(
        w=1000, h=745,
        boxes=[
            Box("startup", 40, 8, 215, 54, ["Startup privilege", "audit, exit 3"], **GUARDRAIL),
            Box("log", 455, 8, 135, 54, ["Audit log", "(optional)"], **PLUMBING),
            Box("client", 40, 110, 145, 70, ["MCP client"], **EXTERNAL),
            Box("stdio", 305, 110, 145, 70, ["stdio"], **PLUMBING),
            Box("era", 570, 110, 145, 70, ["Era", "detection"], **PLUMBING),
            Box("dispatch", 835, 110, 145, 70, ["Dispatch"], **PLUMBING),
            Box("profile", 835, 270, 145, 70, ["Profile", "gate"], **GUARDRAIL),
            Box("pydantic", 570, 270, 145, 70, ["Pydantic", "validation"], **PLUMBING),
            Box("guard", 305, 270, 145, 70, ["sqlguard", "pre-filter"], **GUARDRAIL),
            Box("cost", 40, 270, 145, 70, ["Cost gate"], **GUARDRAIL),
            Box("driver", 40, 437, 145, 76, ["Driver", "single", "statement"], **GUARDRAIL),
            Box("readonly", 355, 435, 180, 80, ["Read-only", "transaction"], **GUARDRAIL),
            Box("grants", 585, 435, 180, 80, ["Role grants", "and ownership"], **BOUNDARY),
            Box("caps", 815, 435, 170, 80, ["Row and byte", "caps, error", "normalization"], **PLUMBING),
            Box(LEGEND + "boundary", 40, 645, 350, 36, ["security boundary"], **BOUNDARY),
            Box(LEGEND + "guardrail", 410, 645, 450, 36, ["guardrail: extra check only"], **GUARDRAIL),
            Box(LEGEND + "plumbing", 40, 695, 350, 36, ["plumbing: no security role"], **PLUMBING),
            Box(LEGEND + "external", 410, 695, 450, 36, ["outside the system"], **EXTERNAL),
        ],
        regions=[Region(335, 415, 450, 120, "Postgres 17, 2 s timeout, one new connection per call")],
        arrows=[
            Arrow("startup", "stdio", via=[(377.5, 35)], label="before any request", at=(377.5, 82)),
            Arrow("client", "stdio", label="request", start=(185, 130), end=(305, 130), at=(245, 117)),
            Arrow("stdio", "client", label="response", start=(305, 160), end=(185, 160), at=(245, 174)),
            Arrow("stdio", "era"),
            Arrow("era", "dispatch", label="revision", at=(775, 131)),
            Arrow("dispatch", "log", via=[(907.5, 35)], label="every call, including refused", at=(768, 20)),
            Arrow("dispatch", "profile", label="tools/call"),
            Arrow("profile", "pydantic", label="visible", at=(775, 291)),
            Arrow("pydantic", "guard", label="valid args", at=(510, 291)),
            Arrow("guard", "cost", label="read-only", at=(245, 291)),
            Arrow("cost", "driver", label="under cap", start=(80, 340), end=(80, 437)),
            Arrow("cost", "readonly", via=[(150, 385), (445, 385)], label="EXPLAIN", start=(150, 340), at=(300, 371)),
            Arrow("driver", "readonly", label="one statement", at=(263, 461)),
            Arrow("readonly", "grants"),
            Arrow("grants", "caps"),
            Arrow("caps", "stdio", via=[(900, 590), (15, 590), (15, 225), (377.5, 225)],
                  label="rows or SQLSTATE", at=(560, 590)),
        ],
        texts=[Text(40, 630, "Legend: security role", bold=True)],
    )


if __name__ == "__main__":
    STEM.parent.mkdir(exist_ok=True)
    write(build(), STEM, "scoped-pg-mcp")
