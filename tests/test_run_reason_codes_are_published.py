"""A refusal code the source can raise must be written down, and the other way.

`CLAUDE.md`'s refusal rules end with "the published list is a test": a code is
a promise to a caller that branches on it, so a code the source raises and the
reference does not list is a promise nobody can find, and a code the reference
lists and the source cannot raise is a branch a caller writes for nothing.

Both directions fail here, which is what makes the table in
`docs/REFERENCE.md` the published list rather than a copy of one.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from nazelo.protocols import RunRefusal

REFERENCE = Path(__file__).resolve().parents[1] / "docs" / "REFERENCE.md"
SECTION = "#### Why a run has no exit status of its own"
# A row of the published table: | `code` | prose |
ROW = re.compile(r"^\|\s*`([a-z][a-z0-9_]*)`\s*\|")


def _published() -> set[str]:
    """The codes the reference table lists, read from the table itself."""
    text = REFERENCE.read_text(encoding="utf-8")
    assert SECTION in text, (
        f"{REFERENCE} has no section {SECTION!r}. The published list of refusal "
        "codes is what a caller reads; it cannot be renamed away."
    )
    after = text.split(SECTION, 1)[1]
    # Up to the next heading of the same level or higher.
    body = re.split(r"^#{1,4} ", after, maxsplit=1, flags=re.M)[0]
    # Only rows BELOW the separator are data: the header's own first cell is
    # the field name in backticks, which reads as a code to this pattern.
    lines = body.splitlines()
    sep = next((i for i, line in enumerate(lines)
                if re.match(r"^\|[\s:-]+\|", line)), None)
    assert sep is not None, (
        f"{REFERENCE} has the section but no table under it; the published "
        "list is the table."
    )
    return {m.group(1) for line in lines[sep + 1:] if (m := ROW.match(line))}


def test_every_code_the_source_can_raise_is_published() -> None:
    missing = sorted({r.value for r in RunRefusal} - _published())
    assert not missing, (
        f"RunRefusal raises {missing} and {REFERENCE.name} does not list them. "
        "Add a row to the table saying what happened, in a sentence the reader "
        "can act on."
    )


def test_no_published_code_is_one_the_source_cannot_raise() -> None:
    extra = sorted(_published() - {r.value for r in RunRefusal})
    assert not extra, (
        f"{REFERENCE.name} lists {extra} and no RunRefusal member has that "
        "value. Either the member was removed — and the row goes with it — or "
        "the value was reworded, which a published code is never allowed."
    )


@pytest.mark.parametrize("member", list(RunRefusal))
def test_a_code_is_usable_as_a_json_key_and_a_shell_comparison(member) -> None:
    assert re.fullmatch(r"[a-z][a-z0-9_]*", member.value), (
        f"{member.name} = {member.value!r} is not lowercase with underscores, "
        "so it cannot be a JSON key, a metric label or a shell comparison."
    )
