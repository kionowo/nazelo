"""`nazelo account` comes from `lisaba_saas_client`, and nothing names the old
path.

lisaba moved its sign-in client out of `lisaba.saas.cli_auth` (and
`lisaba.saas.engine_refusal`) into the distribution `lisaba-saas-client`,
imported as `lisaba_saas_client`, and deleted the old modules with no alias.
The import in `nazelo.cli` is optional and swallows ImportError, so a stale
path would not fail: `account` would just disappear. Hence: the old paths are
named nowhere in the package — as text, and as imports, since
`from lisaba.saas import cli_auth` never writes the dotted name — and with the
client installed the group is really there.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import nazelo

_PACKAGE = Path(nazelo.__file__).resolve().parent
_DELETED = ("lisaba.saas.cli_auth", "lisaba.saas.engine_refusal")
_OLD_NAME = re.compile(rb"\blisaba[./]saas[./](?:cli_auth|engine_refusal)\b")


def _imports_of_a_deleted_module(source: str) -> list[int]:
    """Lines of *source* that import a deleted module, however it is spelled:
    `import lisaba.saas.cli_auth`, `from lisaba.saas.cli_auth import x`,
    `from lisaba.saas import cli_auth` (aliased, parenthesised, among other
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
        "import lisaba.saas.cli_auth\n"
        "from lisaba.saas.cli_auth import build_account_commands as b\n"
        "from lisaba.saas import cli_auth\n"
        "from lisaba.saas import (\n    tenancy,\n    engine_refusal as er,\n)\n"
    )
    assert _imports_of_a_deleted_module(planted) == [1, 2, 3, 4]
    clean = (
        "from lisaba_saas_client import build_account_commands\n"
        "from lisaba_saas_client.engine_refusal import engine_refusal_text\n"
        "from lisaba.saas import tenancy, cli_auth_tools\n"
    )
    assert _imports_of_a_deleted_module(clean) == []
    assert _OLD_NAME.search(b"lisaba.saas.cli_auth")
    assert _OLD_NAME.search(b"lisaba/saas/engine_refusal")
    assert not _OLD_NAME.search(b"lisaba_saas_client.engine_refusal")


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
    assert not found, "these modules no longer exist; name lisaba_saas_client:\n" + "\n".join(found)


def test_with_the_client_installed_account_is_attached():
    pytest.importorskip("lisaba_saas_client")
    from nazelo.cli import main

    assert "account" in main.commands
