"""Every number in the documents comes from a committed result or a constant
in the code. Generated text is compared with a fresh render. Every other
number must appear in a source file or be listed below with its reason."""

import re
import sys

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))

import report  # noqa: E402

NUMBER = re.compile(r"(?<![\w.,#-])\d[\d,]*(?:\.\d+)?(?![\w])")
BLOCK = re.compile(r"<!-- (\w+):start -->.*?<!-- \1:end -->", re.S)

# Numbers that are not measurements.
NOT_RESULTS = {
    "2.0": "JSON-RPC version",
    "17": "Postgres major version, in results/environment.json as 17.12",
    "26000": "SQLSTATE, invalid statement name",
    "3.14": "Python version, in pyproject.toml",
    "0600": "file mode, in server.py as 0o600",
}


def numbers(text: str) -> set[str]:
    text = BLOCK.sub("", text)
    text = re.sub(r"```.*?```|`[^`]*`", "", text, flags=re.S)        # code
    text = re.sub(r"\]\([^)]*\)|https?://\S+", "]", text)            # link targets
    text = re.sub(r"\[\d{3}\]|ADR-\d{3}|\bR\d+\b", "", text)         # ADR and rule references
    text = re.sub(r"\b20\d\d-\d\d-\d\d\b|\b20\d\d\b", "", text)      # dates and protocol revisions
    text = re.sub(r"^\d+\. |\(\d\)", "", text, flags=re.M)           # list numbering
    return {n.rstrip(",") for n in NUMBER.findall(text)}


def sources() -> str:
    files = [*ROOT.glob("results/*.json"), *ROOT.glob("src/**/*.py"), ROOT / "db" / "roles.sql",
             ROOT / "attacks" / "attacks.json"]
    return "\n".join(f.read_text() for f in files).replace("_000", "000")


def test_generated_documents_are_current():
    assert (ROOT / "RESULTS.md").read_text() == report.build()
    readme = (ROOT / "README.md").read_text()
    assert readme == report.render_readme(readme)


@pytest.mark.parametrize("name", ["README.md", "DECISIONS.md", "docs/WHITEBOARD.md", "docs/REVIEW.md"])
def test_every_other_number_has_a_source(name):
    known = sources()
    missing = [n for n in sorted(numbers((ROOT / name).read_text()))
               if n not in NOT_RESULTS
               and not re.search(rf"(?<![\d.]){re.escape(n.replace(',', ''))}(?![\d]|\.\d)", known)]
    assert missing == []
