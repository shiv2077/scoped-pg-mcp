"""README length, section order, links and style."""

import json
import re

from conftest import ROOT

README = (ROOT / "README.md").read_text()
CODE = re.compile(r"```.*?```", re.S)
PROSE = CODE.sub("", README)
SECTIONS = ["How it works", "Threat model", "Profiles and tools", "Measured results",
            "How the numbers were made", "Design decisions", "Using it", "Operations",
            "Known limitations", "Roadmap", "Repository layout", "Licences and related work"]


def slugs(text: str) -> set[str]:
    heads = re.findall(r"^#+ (.+)$", CODE.sub("", text), re.M)
    return {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in heads}


def test_length():
    assert 1500 <= len(README.split()) <= 3200


def test_section_order():
    assert re.findall(r"^## (.+)$", PROSE, re.M) == SECTIONS


def test_relative_links_resolve():
    for name in ("README.md", "spec/SOURCES.md", "examples/clients/README.md", "docs/WHITEBOARD.md",
                 "docs/REVIEW.md"):
        source = ROOT / name
        for target in re.findall(r"\]\(([^)\s]+)\)", CODE.sub("", source.read_text())):
            if target.startswith("http"):
                continue
            path, _, anchor = target.partition("#")
            file = (source.parent / path).resolve() if path else source
            assert file.exists(), f"{name}: {target}"
            assert not anchor or anchor in slugs(file.read_text()), f"{name}: {target}"


def test_code_lines_fit():
    assert [ln for block in CODE.findall(README) for ln in block.splitlines() if len(ln) > 100] == []


def test_design_decisions_are_in_adr_order():
    table = README.split("## Design decisions")[1].split("\n## ")[0]
    adrs = re.findall(r"\[(\d{3})\]", table)
    assert len(adrs) >= 8 and adrs == sorted(adrs)


def test_ci_python_matches_the_documents():
    ci = set(re.findall(r'python-version: "([\d.]+)"', (ROOT / ".github/workflows/ci.yml").read_text()))
    recorded = json.loads((ROOT / "results" / "environment.json").read_text())["python_version"]
    assert ci == {recorded}
    assert f"CI tests {recorded}" in README
    assert f'requires-python = "=={recorded.rsplit(".", 1)[0]}.*"' in (ROOT / "pyproject.toml").read_text()


def test_style():
    assert "—" not in README
    text = re.sub(r"`[^`]*`|\]\([^)]*\)", "", PROSE)
    assert [ln for ln in text.splitlines() if ";" in ln] == []
