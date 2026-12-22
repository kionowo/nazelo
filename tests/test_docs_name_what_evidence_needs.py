"""The documentation says what sealing evidence needs.

docs/index.md said nothing in it depended on anything unpublished, while
sealing a run's evidence needs Litatoli, a separate product not installed
with naZelo.
"""

from __future__ import annotations

from pathlib import Path

_DOCS = Path(__file__).resolve().parents[1] / "docs"


def test_the_index_says_evidence_needs_litatoli():
    index = (_DOCS / "index.md").read_text(encoding="utf-8")
    assert "depends on anything unpublished" not in index
    assert "Litatoli, a separate product" in index
