"""The mcp SDK must never be imported from src/."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_no_sdk_import_in_src():
    offenders = []
    for path in (ROOT / "src").rglob("*.py"):
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("import mcp") or stripped.startswith("from mcp"):
                offenders.append(f"{path}:{lineno}: {stripped}")
    assert not offenders, "SDK imports in src/:\n" + "\n".join(offenders)
