"""The diagram and the chart are byte-stable and match the repository."""

import json
import sys

from conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))

import diagram  # noqa: E402
import make_ablation_chart  # noqa: E402
import make_diagram  # noqa: E402
import report  # noqa: E402


def test_committed_diagram_is_current():
    d = make_diagram.build()
    assert diagram.problems(d) == []
    assert (ROOT / "docs" / "system_design.svg").read_text() == diagram.svg(d)
    assert (ROOT / "docs" / "system_design.excalidraw").read_text() == diagram.excalidraw(d, "scoped-pg-mcp")


def test_svg_and_excalidraw_share_the_box_list():
    d = make_diagram.build()
    elements = json.loads(diagram.excalidraw(d, "x"))["elements"]
    texts = {e["containerId"]: e["text"] for e in elements if e["type"] == "text" and e["containerId"]}
    assert sorted(texts.values()) == sorted("\n".join(b.lines) for b in d.boxes)
    drawn = diagram.svg(d)
    assert all(f">{line}</tspan>" in drawn for b in d.boxes for line in b.lines)


def test_box_labels_exist_in_code_or_docs():
    files = [*ROOT.glob("src/**/*.py"), ROOT / "README.md", ROOT / "DECISIONS.md", ROOT / "spec" / "NOTES.md"]
    corpus = " ".join(f.read_text().lower() for f in files)
    for box in make_diagram.build().boxes:
        if box.id in ("k1", "k2", "k3"):  # the legend
            continue
        for word in " ".join(box.lines).lower().replace("(", " ").replace(")", " ").replace(",", " ").split():
            assert word in corpus or word in ("=", "stmt", "normalizing", "optional"), f"{box.id}: {word}"


def test_committed_chart_is_current():
    modes = report.load("attacks.json")["modes"]
    assert (ROOT / "docs" / "ablation.svg").read_text() == make_ablation_chart.svg(modes)
