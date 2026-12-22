"""Nothing naZelo ships, and nothing its documentation tells a user, names a
product that is not published.

The AppArmor profile, a TL3 refusal and docs/REFERENCE.md once named
products that are not published.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_UNPUBLISHED = re.compile(r"jagora|mokili|talasala|nazelo-saas", re.IGNORECASE)


def _shipped_and_documented() -> list[Path]:
    files = [p for p in (_ROOT / "src" / "nazelo").rglob("*")
             if p.is_file() and "__pycache__" not in p.parts]
    files += list((_ROOT / "docs").rglob("*.md")) + [_ROOT / "README.md"]
    return files


@pytest.mark.parametrize("path", _shipped_and_documented(),
                         ids=lambda p: str(p.relative_to(_ROOT)))
def test_no_unpublished_product_is_named(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    found = [(text.count("\n", 0, m.start()) + 1, m.group())
             for m in _UNPUBLISHED.finditer(text)]
    assert found == [], f"{path.relative_to(_ROOT)}: {found}"


def test_the_apparmor_profile_names_no_other_product():
    """What `nazelo apparmor-profile` prints, read from the installed package."""
    from importlib.resources import files

    assert not _UNPUBLISHED.search(
        files("nazelo").joinpath("apparmor/runsc").read_text(encoding="utf-8"))
