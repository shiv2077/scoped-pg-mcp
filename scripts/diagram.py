"""One box-and-arrow list, written as both Excalidraw JSON and SVG.

Used by scripts/make_diagram.py. Arrows are computed from box edges, so they always touch the boxes
they name. Output is byte-stable: fixed ids, no timestamps, no random seeds.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

FONT = "Helvetica, Arial, sans-serif"
CHAR_W = 0.6       # average glyph width as a share of font size, for the fit check
WIDTH_MARGIN = 1.15  # renderers differ in glyph width, so the fit check adds 15%
LINE_H = 1.25
DISPLAY_PX = 840   # README display width the readability check scales to
MIN_PX = 14        # smallest readable font after that scaling
INK = "#1e1e1e"
EXTERNAL_FILL = "#dee2e6"


@dataclass
class Box:
    id: str
    x: float
    y: float
    w: float
    h: float
    lines: list[str]
    fill: str = "#ffffff"
    dashed: bool = False
    fs: float = 17
    external: bool = False     # outside the system: grey fill, drawn like a built box
    stroke: int = 2


@dataclass
class Arrow:
    a: str
    b: str
    via: list[tuple[float, float]] = field(default_factory=list)
    dashed: bool = False
    label: str = ""
    at: tuple[float, float] | None = None   # label centre. Default: middle of the longest segment
    fs: float = 17
    start: tuple[float, float] | None = None  # leave box a here instead of at the middle of a side
    end: tuple[float, float] | None = None    # enter box b here


@dataclass
class Region:
    x: float
    y: float
    w: float
    h: float
    label: str
    fs: float = 17


@dataclass
class Text:
    x: float
    y: float
    text: str
    fs: float = 17
    bold: bool = False


@dataclass
class Diagram:
    w: float
    h: float
    boxes: list[Box] = field(default_factory=list)
    arrows: list[Arrow] = field(default_factory=list)
    regions: list[Region] = field(default_factory=list)
    texts: list[Text] = field(default_factory=list)

    def box(self, bid: str) -> Box:
        return next(b for b in self.boxes if b.id == bid)


def _edge(b: Box, toward: tuple[float, float]) -> tuple[float, float]:
    """Midpoint of the side of b that faces the point toward."""
    cx, cy = b.x + b.w / 2, b.y + b.h / 2
    dx, dy = toward[0] - cx, toward[1] - cy
    if abs(dx) * b.h >= abs(dy) * b.w:
        return (b.x + b.w, cy) if dx > 0 else (b.x, cy)
    return (cx, b.y + b.h) if dy > 0 else (cx, b.y)


def label_point(d: "Diagram", a: Arrow) -> tuple[float, float]:
    """Where an arrow's label sits: its own `at`, or the middle of the arrow's longest segment."""
    if a.at is not None:
        return a.at
    pts = path(d, a)
    seg = max(zip(pts, pts[1:]), key=lambda s: abs(s[1][0] - s[0][0]) + abs(s[1][1] - s[0][1]))
    return ((seg[0][0] + seg[1][0]) / 2, (seg[0][1] + seg[1][1]) / 2)


def path(d: Diagram, a: Arrow) -> list[tuple[float, float]]:
    """Points of an arrow: an edge of box a, the waypoints, an edge of box b."""
    A, B = d.box(a.a), d.box(a.b)
    first = a.via[0] if a.via else (B.x + B.w / 2, B.y + B.h / 2)
    last = a.via[-1] if a.via else (A.x + A.w / 2, A.y + A.h / 2)
    return [a.start or _edge(A, first), *a.via, a.end or _edge(B, last)]


def label_distance(d: Diagram, a: Arrow) -> float:
    """Distance from an arrow's label centre to the nearest point of the arrow."""
    px, py = label_point(d, a)
    pts = path(d, a)

    def to_segment(p: tuple[float, float], q: tuple[float, float]) -> float:
        dx, dy = q[0] - p[0], q[1] - p[1]
        t = max(0.0, min(1.0, ((px - p[0]) * dx + (py - p[1]) * dy) / (dx * dx + dy * dy)))
        return math.hypot(px - p[0] - t * dx, py - p[1] - t * dy)

    return min(to_segment(p, q) for p, q in zip(pts, pts[1:]))


# ------------------------------------------------------------------ SVG
def _svg_text(x: float, y: float, lines: list[str], fs: float, anchor: str = "middle", bold: bool = False) -> str:
    weight = ' font-weight="bold"' if bold else ""
    spans = "".join(f'<tspan x="{x:g}" dy="{0 if i == 0 else fs * LINE_H:g}">{escape(t)}</tspan>' for i, t in enumerate(lines))
    return f'<text x="{x:g}" y="{y:g}" font-size="{fs:g}" text-anchor="{anchor}"{weight}>{spans}</text>'


def svg(d: Diagram) -> str:
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{d.w:g}" height="{d.h:g}" viewBox="0 0 {d.w:g} {d.h:g}" '
           f'font-family="{FONT}" fill="{INK}">',
           '<defs><marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
           f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{INK}"/></marker></defs>',
           f'<rect x="0" y="0" width="{d.w:g}" height="{d.h:g}" fill="#ffffff"/>']
    for g in d.regions:
        out.append(f'<rect x="{g.x:g}" y="{g.y:g}" width="{g.w:g}" height="{g.h:g}" rx="12" fill="none" stroke="{INK}" '
                   'stroke-width="2"/>')
        out.append(_svg_text(g.x + g.w / 2, g.y + g.h + g.fs * 1.1, [g.label], g.fs))
    for b in d.boxes:
        dash = ' stroke-dasharray="7 5"' if b.dashed else ""
        fill = EXTERNAL_FILL if b.external else b.fill
        out.append(f'<rect x="{b.x:g}" y="{b.y:g}" width="{b.w:g}" height="{b.h:g}" rx="8" fill="{fill}" stroke="{INK}" '
                   f'stroke-width="{b.stroke}"{dash}/>')
        top = b.y + b.h / 2 - (len(b.lines) - 1) * b.fs * LINE_H / 2 + b.fs * 0.35
        out.append(_svg_text(b.x + b.w / 2, top, b.lines, b.fs))
    for a in d.arrows:
        pts = " ".join(f"{x:g},{y:g}" for x, y in path(d, a))
        dash = ' stroke-dasharray="7 5"' if a.dashed else ""
        out.append(f'<polyline points="{pts}" fill="none" stroke="{INK}" stroke-width="2"{dash} marker-end="url(#head)"/>')
    for a in d.arrows:
        if a.label:
            x, y = label_point(d, a)
            out.append(f'<text x="{x:g}" y="{y + a.fs * 0.35:g}" font-size="{a.fs:g}" text-anchor="middle" '
                       f'stroke="#ffffff" stroke-width="5" paint-order="stroke" fill="{INK}">{escape(a.label)}</text>')
    for t in d.texts:
        out.append(_svg_text(t.x, t.y, t.text.split("\n"), t.fs, anchor="start", bold=t.bold))
    out.append("</svg>")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ Excalidraw
def excalidraw(d: Diagram, source: str) -> str:
    els: list[dict] = []
    n = [0]

    def base(kind: str, x, y, w, h, **kw) -> dict:
        n[0] += 1
        return {"id": f"{kind[0]}{n[0]}", "type": kind, "x": x, "y": y, "width": w, "height": h, "angle": 0,
                "strokeColor": INK, "backgroundColor": "transparent", "fillStyle": "solid", "strokeWidth": 2,
                "strokeStyle": "solid", "roughness": 1, "opacity": 100, "seed": n[0], "version": 1, "versionNonce": n[0],
                "isDeleted": False, "groupIds": [], "boundElements": [], "updated": 1, "link": None, "locked": False,
                "frameId": None, **kw}

    def text(x, y, w, h, s, fs, container=None, align="center"):
        return base("text", x, y, w, h, strokeWidth=1, text=s, fontSize=fs, fontFamily=2, textAlign=align,
                    verticalAlign="middle", containerId=container, originalText=s, lineHeight=LINE_H, baseline=fs)

    ids = {}
    for g in d.regions:
        els.append(base("rectangle", g.x, g.y, g.w, g.h, roundness={"type": 3}))
        els.append(text(g.x, g.y + g.h + 4, g.w, g.fs * LINE_H, g.label, g.fs))
    for b in d.boxes:
        r = base("rectangle", b.x, b.y, b.w, b.h, backgroundColor=EXTERNAL_FILL if b.external else b.fill, roundness={"type": 3},
                 strokeStyle="dashed" if b.dashed else "solid", strokeWidth=b.stroke)
        t = text(b.x + 6, b.y + 4, b.w - 12, b.h - 8, "\n".join(b.lines), b.fs, container=r["id"])
        r["boundElements"] = [{"id": t["id"], "type": "text"}]
        ids[b.id] = r
        els.extend([r, t])
    for a in d.arrows:
        pts = path(d, a)
        x0, y0 = pts[0]
        el = base("arrow", x0, y0, pts[-1][0] - x0, pts[-1][1] - y0, points=[[x - x0, y - y0] for x, y in pts],
                  lastCommittedPoint=None, startArrowhead=None, endArrowhead="arrow", roundness=None,
                  strokeStyle="dashed" if a.dashed else "solid",
                  startBinding={"elementId": ids[a.a]["id"], "focus": 0, "gap": 2},
                  endBinding={"elementId": ids[a.b]["id"], "focus": 0, "gap": 2})
        ids[a.a]["boundElements"].append({"id": el["id"], "type": "arrow"})
        ids[a.b]["boundElements"].append({"id": el["id"], "type": "arrow"})
        els.append(el)
        if a.label:
            x, y = label_point(d, a)
            w = len(a.label) * a.fs * CHAR_W
            els.append(text(x - w / 2, y - a.fs * LINE_H / 2, w, a.fs * LINE_H, a.label, a.fs))
    for t in d.texts:
        lines = t.text.split("\n")
        width = max(len(s) for s in lines) * t.fs * CHAR_W
        els.append(text(t.x, t.y - t.fs, width, len(lines) * t.fs * LINE_H, t.text, t.fs, align="left"))
    return json.dumps({"type": "excalidraw", "version": 2, "source": source, "elements": els,
                       "appState": {"viewBackgroundColor": "#ffffff", "gridSize": None}, "files": {}}, indent=1) + "\n"


# ------------------------------------------------------------------ checks and output
def problems(d: Diagram) -> list[str]:
    """Layout faults: text that overflows its box, overlapping boxes, unreadable fonts at README width."""
    out = []
    scale = DISPLAY_PX / d.w
    for b in d.boxes:
        need_w = max(len(s) for s in b.lines) * b.fs * CHAR_W * WIDTH_MARGIN
        need_h = len(b.lines) * b.fs * LINE_H
        if need_w > b.w - 12:
            out.append(f"{b.id}: text needs {need_w:.0f} wide, box gives {b.w - 12:g}")
        if need_h > b.h - 8:
            out.append(f"{b.id}: text needs {need_h:.0f} high, box gives {b.h - 8:g}")
        if b.fs * scale < MIN_PX:
            out.append(f"{b.id}: font {b.fs * scale:.1f} px at {DISPLAY_PX} px width")
        if b.x < 0 or b.y < 0 or b.x + b.w > d.w or b.y + b.h > d.h:
            out.append(f"{b.id}: outside the canvas")
    for i, p in enumerate(d.boxes):
        for q in d.boxes[i + 1:]:
            if p.x < q.x + q.w and q.x < p.x + p.w and p.y < q.y + q.h and q.y < p.y + p.h:
                out.append(f"{p.id} overlaps {q.id}")
    names = {b.id for b in d.boxes}
    for a in d.arrows:
        if a.a not in names or a.b not in names or a.a == a.b:
            out.append(f"arrow {a.a}->{a.b} is not bound to two boxes")
    for a in d.arrows:
        if a.label and a.fs * scale < MIN_PX:
            out.append(f"arrow label '{a.label}': font {a.fs * scale:.1f} px")
        if a.label:
            x, y = label_point(d, a)
            half = len(a.label) * a.fs * CHAR_W * WIDTH_MARGIN / 2
            for b in d.boxes:
                if x + half > b.x and x - half < b.x + b.w and y + a.fs / 2 > b.y and y - a.fs / 2 < b.y + b.h:
                    out.append(f"arrow label '{a.label}' overlaps box {b.id}")
    for t in [*d.texts, *d.regions]:
        if t.fs * scale < MIN_PX:
            out.append(f"text '{getattr(t, 'text', getattr(t, 'label', ''))[:20]}': font {t.fs * scale:.1f} px")
    return out


def write(d: Diagram, stem: Path, source: str) -> None:
    bad = problems(d)
    if bad:
        raise SystemExit("diagram layout problems:\n" + "\n".join(bad))
    stem.with_suffix(".svg").write_text(svg(d))
    stem.with_suffix(".excalidraw").write_text(excalidraw(d, source))
    print(f"wrote {stem.with_suffix('.svg')} and {stem.with_suffix('.excalidraw')}")
