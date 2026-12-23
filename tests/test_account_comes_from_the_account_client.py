"""`nazelo account` comes from the optional account client, and nothing names
the client's old module paths.

The account client moved out of two modules of an older package (`cli_auth`
and `engine_refusal`) into a distribution of its own, and the old modules were
deleted with no alias. The import in `nazelo.cli` is optional and swallows
ImportError, so a stale path would not fail: `account` would just disappear.
Hence: the old paths are named nowhere in the package — as text, and as
imports, since `from <old package> import cli_auth` never writes the dotted
name — and with the client installed the group is really there.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import nazelo

_PACKAGE = Path(nazelo.__file__).resolve().parent
# The module `cli.py` imports for `account`. The client's old package is named
# after the same root, so the deleted paths are derived from it.
_CLIENT = "lisaba_saas_client"
_OLD_ROOT = _CLIENT.split("_")[0]
_OLD_PACKAGE = f"{_OLD_ROOT}.saas"
_DELETED = (f"{_OLD_PACKAGE}.cli_auth", f"{_OLD_PACKAGE}.engine_refusal")
_OLD_NAME = re.compile(rb"\b" + _OLD_ROOT.encode() + rb"[./]saas[./](?:cli_auth|engine_refusal)\b")


def _imports_of_a_deleted_module(source: str) -> list[int]:
    """Lines of *source* that import a deleted module, however it is spelled:
    `import <old>.cli_auth`, `from <old>.cli_auth import x`,
    `from <old> import cli_auth` (aliased, parenthesised, among other
    names)."""
    lines = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module] + [f"{node.module}.{alias.name}" for alias in node.names]
        else:
            continue
        if any(name == old or name.startswith(old + ".") for name in names for old in _DELETED):
            lines.append(node.lineno)
    return lines


def test_the_import_check_sees_every_spelling():
    planted = (
        f"import {_OLD_PACKAGE}.cli_auth\n"
        f"from {_OLD_PACKAGE}.cli_auth import build_account_commands as b\n"
        f"from {_OLD_PACKAGE} import cli_auth\n"
        f"from {_OLD_PACKAGE} import (\n    tenancy,\n    engine_refusal as er,\n)\n"
    )
    assert _imports_of_a_deleted_module(planted) == [1, 2, 3, 4]
    clean = (
        f"from {_CLIENT} import build_account_commands\n"
        f"from {_CLIENT}.engine_refusal import engine_refusal_text\n"
        f"from {_OLD_PACKAGE} import tenancy, cli_auth_tools\n"
    )
    assert _imports_of_a_deleted_module(clean) == []
    assert _OLD_NAME.search(f"{_OLD_PACKAGE}.cli_auth".encode())
    assert _OLD_NAME.search(f"{_OLD_ROOT}/saas/engine_refusal".encode())
    assert not _OLD_NAME.search(f"{_CLIENT}.engine_refusal".encode())


def test_no_file_of_the_package_names_a_deleted_module():
    found = []
    for path in sorted(_PACKAGE.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        data = path.read_bytes()
        found += [f"{path.relative_to(_PACKAGE)}:{n}"
                  for n, line in enumerate(data.splitlines(), start=1) if _OLD_NAME.search(line)]
        if path.suffix == ".py":
            try:
                lines = _imports_of_a_deleted_module(data.decode("utf-8"))
            except (SyntaxError, UnicodeDecodeError, ValueError):
                continue
            found += [f"{path.relative_to(_PACKAGE)}:{n} (import)" for n in lines]
    assert not found, f"these modules no longer exist; import {_CLIENT}:\n" + "\n".join(found)


def test_with_the_client_installed_account_is_attached():
    pytest.importorskip(_CLIENT)
    from nazelo.cli import main

    assert "account" in main.commands
