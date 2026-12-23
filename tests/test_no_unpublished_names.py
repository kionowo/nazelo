"""Nothing naZelo ships, and nothing its documentation tells a user, names a
product that is not published.

The AppArmor profile, a TL3 refusal and docs/REFERENCE.md once named
products that are not published.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
# The SHA-256 of each unpublished name, lowercased. The names themselves are
# not written here: a guard that spells them publishes them.
_UNPUBLISHED_SHA256 = frozenset({
    "172bcf3b4fee1ba84f42846a7b2d81e2a22ba13fafb9d649c3970a7ee75ea8c4",
    "7e5d6c602f5bff314e981d17d1cecdb1c9cc7612ea6ee7cf9436eb447636e83f",
    "ad6b45aeb44ad0584c181b94b07f0700de7fb9aa9edea65777a0913c0f9ee9f1",
    "588c488da9dd39d03855ef5e723b36e17f819f6093fe55a907d987f944be1e72",
})
_WORD = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


def _listed_words(text: str, digests: frozenset = _UNPUBLISHED_SHA256) -> list[tuple[int, str]]:
    """(line, word) for each word of *text*, lowercased, whose SHA-256 is in
    *digests*.

    A word is a run of letters and digits, so a name is found inside an
    identifier (`NAME_SUFFIX`, `name.x`). A hyphenated run is tried whole and
    by every contiguous slice of its parts, so a hyphenated name is found
    inside a longer one."""
    found = []
    for n, line in enumerate(text.lower().splitlines(), start=1):
        for match in _WORD.finditer(line):
            parts = match.group().split("-")
            for i in range(len(parts)):
                for j in range(i + 1, len(parts) + 1):
                    word = "-".join(parts[i:j])
                    if hashlib.sha256(word.encode()).hexdigest() in digests:
                        found.append((n, word))
    return found


def test_the_matcher_finds_a_listed_word_wherever_it_sits():
    digests = frozenset(hashlib.sha256(w.encode()).hexdigest() for w in ("alpha", "beta-gamma"))
    assert _listed_words("ALPHA_TOLERANCE=1\nx.Alpha", digests) == [(1, "alpha"), (2, "alpha")]
    assert _listed_words("see the beta-gamma-client repo", digests) == [(1, "beta-gamma")]
    assert _listed_words("alphabet beta gamma", digests) == []


def _shipped_and_documented() -> list[Path]:
    files = [p for p in (_ROOT / "src" / "nazelo").rglob("*")
             if p.is_file() and "__pycache__" not in p.parts]
    files += list((_ROOT / "docs").rglob("*.md")) + [_ROOT / "README.md"]
    return files


@pytest.mark.parametrize("path", _shipped_and_documented(),
                         ids=lambda p: str(p.relative_to(_ROOT)))
def test_no_unpublished_product_is_named(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    found = _listed_words(text)
    assert found == [], f"{path.relative_to(_ROOT)}: {found}"


def test_the_apparmor_profile_names_no_other_product():
    """What `nazelo apparmor-profile` prints, read from the installed package."""
    from importlib.resources import files

    assert not _listed_words(
        files("nazelo").joinpath("apparmor/runsc").read_text(encoding="utf-8"))
