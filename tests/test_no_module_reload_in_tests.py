"""A test may not reload a module the rest of the suite holds references into.

``importlib.reload`` reads like a local act and is not one. It rebinds every
class and function in the shared module object, while every other test module
still holds the objects it imported by name. Their ``isinstance`` checks and
their ``monkeypatch.setattr`` targets then point at a class the code under test
no longer instantiates — and the failure surfaces somewhere else entirely, in a
file that did nothing wrong, only when the two run in the same pytest
invocation. Two launch-gate tests failed exactly that way, each reporting that
the gate was never released when in truth their spy sat on a dead class.

Reloading a second time afterwards does not undo it. It restores the VALUES and
makes a third set of objects.

What to do instead, when a module reads something at import and the test needs
it read again: import a private copy under a name nobody owns.
``_import_under_a_private_name`` in ``test_failclosed_regressions.py`` is the
one to copy — it leaves the shared module untouched.
"""

import ast
from pathlib import Path

_TESTS = Path(__file__).resolve().parent


def _reload_calls(tree: ast.AST) -> list[int]:
    """Line numbers of calls that reload a module, however the name was bound."""
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        # importlib.reload(m) — any dotted spelling ending in .reload
        if isinstance(func, ast.Attribute) and func.attr == "reload":
            lines.append(node.lineno)
        # reload(m), after `from importlib import reload`
        elif isinstance(func, ast.Name) and func.id == "reload":
            lines.append(node.lineno)
    return lines


def test_no_test_reloads_a_shared_module():
    offenders = []
    for path in sorted(_TESTS.rglob("test_*.py")):
        if path.resolve() == Path(__file__).resolve():
            continue  # this file names the function it refuses
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for line in _reload_calls(tree):
            offenders.append(f"{path.relative_to(_TESTS)}:{line}")

    assert not offenders, (
        "These tests reload a module the rest of the suite holds references "
        "into, which breaks other files' isinstance checks and monkeypatch "
        "targets in whatever order pytest happens to run them:\n  "
        + "\n  ".join(offenders)
        + "\nImport a private copy instead — see this file's docstring."
    )
