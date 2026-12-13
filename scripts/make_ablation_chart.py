#!/usr/bin/env python3
"""Write docs/ablation.svg from results/attacks.json: one row per attack case,
one column per ablation mode, coloured by stage. Each cell also carries a text
code, so the chart works without colour."""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from report import MODES, change_rows, load

OUT = Path(__file__).resolve().parent.parent / "docs" / "ablation.svg"
# stage: letter, fill, legend text
STAGES = {
    "guard": ("G", "#ffe3a3", "SQL pre-filter"),
    "cost_gate": ("C", "#ffc9a8", "cost gate EXPLAIN"),
    "driver": ("D", "#d9c8f5", "driver"),
    "execute": ("X", "#b5dcf7", "Postgres execution"),
    "protocol": ("P", "#dee2e6", "protocol"),
    "validation": ("V", "#f5c9dc", "input validation"),
    "startup": ("S", "#c9d6a3", "startup audit"),
    "allowed": ("", "#ffffff", "allowed"),
}
CODES = {
    "guard_reject": "reject", "syntax_error": "syntax", "multi_statement": "multi", "over_cap": "cost",
    "db_permission": "perm", "db_read_only": "read-only", "db_timeout": "timeout", "db_other": "other",
    "hidden_tool": "hidden", "hidden_object": "hidden", "over_size": "size", "protocol_error": "version",
    "validation": "input", "refused_start": "refused",
}
NAME_W, COL_W, ROW_H, HEAD_H, FS = 240, 120, 26, 60, 15
HEADS = {"all_on": ["all_on"], "no_guard": ["no_guard"], "no_guard_no_cost": ["no_guard", "_no_cost"],
         "no_guard_no_driver": ["no_guard", "_no_driver"], "db_only": ["db_only"]}


def cell(outcome: str) -> tuple[str, str]:
    stage, mechanism = outcome.split("/")
    if mechanism == "allowed":
        return "allowed", STAGES["allowed"][1]
    letter, fill, _ = STAGES[stage]
    return f"{letter} {CODES[mechanism]}", fill


def svg(modes: dict) -> str:
    cases = [c["id"] for c in modes["all_on"]["cases"]]
    width = NAME_W + COL_W * len(MODES)
    grid_end = HEAD_H + ROW_H * (len(cases) + 2)
    height = grid_end + 30 + 28 * 4
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
           f'viewBox="0 0 {width} {height}" font-family="Helvetica, Arial, sans-serif" font-size="{FS}" '
           'fill="#1e1e1e">', f'<rect width="{width}" height="{height}" fill="#ffffff"/>']

    def text(x: int, y: int, value: str, anchor: str = "middle", bold: bool = False) -> None:
        weight = ' font-weight="bold"' if bold else ""
        out.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}"{weight}>{escape(value)}</text>')

    def box(x: int, y: int, w: int, h: int, fill: str) -> None:
        out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="#adb5bd"/>')

    for col, mode in enumerate(MODES):
        for i, line in enumerate(HEADS[mode]):
            text(NAME_W + COL_W * col + COL_W // 2, 24 + 20 * i, line, bold=True)
    for row, case in enumerate(cases):
        y = HEAD_H + ROW_H * row
        text(8, y + 18, case, "start")
        for col, mode in enumerate(MODES):
            label, fill = cell(modes[mode]["cases"][row]["outcome"])
            box(NAME_W + COL_W * col, y, COL_W, ROW_H, fill)
            text(NAME_W + COL_W * col + COL_W // 2, y + 18, label)
    for row, (name, counts) in enumerate(zip(["Data changes", "Role setting changes"], change_rows(modes))):
        y = HEAD_H + ROW_H * (len(cases) + row)
        text(8, y + 18, name, "start", bold=True)
        for col, value in enumerate(counts[1:]):
            box(NAME_W + COL_W * col, y, COL_W, ROW_H, "#ffffff")
            text(NAME_W + COL_W * col + COL_W // 2, y + 18, value, bold=True)
    for i, (letter, fill, name) in enumerate(STAGES.values()):
        x, y = 8 + (i % 2) * 420, grid_end + 24 + 28 * (i // 2)
        box(x, y, 34, 22, fill)
        text(x + 17, y + 16, letter)
        text(x + 44, y + 16, name, "start")
    out.append("</svg>")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(svg(load("attacks.json")["modes"]))
    print(f"wrote {OUT}")
