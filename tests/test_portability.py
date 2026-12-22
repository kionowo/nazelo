"""Cross-platform behaviour, pinned from wherever the suite happens to run.

Kionowo products run on every OS their users run on. This project's Python is
exercised on Linux, so the two guards below check the SHAPE of the code rather
than its behaviour: on Linux neither defect is observable, because Linux is
where the platform defaults happen to be the right ones.

A shape guard earns its place only if it cannot pass by accident. Both were
checked to FAIL when their defect is reintroduced.
"""

from __future__ import annotations

import ast
import os
import pathlib
import subprocess


def _repo_root() -> pathlib.Path:
    """The repository this guard is about.

    `PORTABILITY_REPO_ROOT` first, because a suite may not run where it lives:
    a project may copy its Python tests to a temporary directory on purpose, so
    that its import resolves to the INSTALLED wheel rather than the source tree
    beside them. From there nothing can be inferred, and a guard that silently
    scans the wrong tree finds nothing and passes.

    Otherwise walk up to the enclosing .git — not `parent.parent`, since test
    suites sit at different depths here (tests/, python/<pkg>/tests/).
    """
    override = os.environ.get("PORTABILITY_REPO_ROOT")
    if override:
        return pathlib.Path(override).resolve()
    here = pathlib.Path(__file__).resolve()
    for candidate in here.parents:
        if (candidate / ".git").exists():
            return candidate
    return here.parent.parent


_REPO = _repo_root()

# The WHOLE repository, minus generated and vendored noise. Naming the source
# directories instead would make the guard depend on each project's layout, and
# the layouts differ: python/, integrations/, examples/, benchmarks/ all hold
# real code somewhere here. A defect must not be able to hide in whichever
# directory a given project happens to use.
_SKIP_PARTS = {"__pycache__", ".venv", "venv", "build", "dist", "node_modules",
               ".tox", ".mypy_cache", ".pytest_cache", "site-packages", "target",
               ".git", ".ruff_cache", "htmlcov", ".eggs"}

# POSIX-only C-library modules. Imported at module scope, one of these makes the
# module — and everything importing it — unavailable on Windows, and the
# ImportError is usually caught far away and reported as something else: a
# missing package, a disabled feature. The real cause never surfaces.
_POSIX_ONLY = {"fcntl", "pwd", "grp", "termios", "resource", "posix", "crypt"}

_TEXT_METHODS = {"read_text", "write_text"}


def _python_files():
    """The Python this repository TRACKS.

    `git ls-files` rather than a directory walk: this workspace keeps sibling
    repositories inside one another's trees, so a walk from the root of one of
    them reaches code that belongs to the others — and a guard that reports a
    defect in a repository it does not own is a guard people learn to ignore.
    It also skips untracked scratch files, which are nobody's contract.

    Falls back to walking when git is unavailable, so the guard still runs from
    a source tarball.
    """
    try:
        out = subprocess.run(
            ["git", "-C", str(_REPO), "ls-files", "-z", "--", "*.py"],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout
        tracked = [_REPO / name for name in out.split("\0") if name]
    except (OSError, subprocess.SubprocessError):
        tracked = list(_REPO.rglob("*.py"))
    for path in tracked:
        if any(part in _SKIP_PARTS for part in path.parts):
            continue
        if path.is_file():
            yield path


def _parse(path):
    try:
        return ast.parse(path.read_text(encoding="utf-8-sig"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return None


def test_every_text_file_operation_declares_its_encoding():
    """Text I/O must name its encoding.

    Without `encoding=`, Python uses the platform's preferred encoding: UTF-8
    on Linux and macOS, the ANSI code page (cp1252 in Western Europe) on
    Windows. One accented character in a config file, a dataset or a generated
    document then reads back as mojibake, or raises UnicodeDecodeError — on the
    user's machine, not on ours.

    Setting PYTHONUTF8=1 in CI makes the symptom disappear without fixing
    anything, because users do not set it. This guard is what replaces that.
    """
    offenders = []
    for path in _python_files():
        tree = _parse(path)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if any(k.arg == "encoding" for k in node.keywords):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id == "open":
                mode = ""
                if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                    mode = node.args[1].value or ""
                for k in node.keywords:
                    if k.arg == "mode" and isinstance(k.value, ast.Constant):
                        mode = k.value.value or ""
                if "b" in mode:
                    continue  # binary: an encoding would be wrong here
                offenders.append(f"{path.relative_to(_REPO)}:{node.lineno}: open(...)")
            elif isinstance(func, ast.Attribute) and func.attr in _TEXT_METHODS:
                # Name-matching is not type-matching. Path.read_text takes no
                # positional filename, and Path.write_text takes encoding as its
                # second positional — so a call with more positionals than that
                # is either a different class's method or already explicit.
                limit = 0 if func.attr == "read_text" else 1
                if len(node.args) > limit:
                    continue
                offenders.append(
                    f"{path.relative_to(_REPO)}:{node.lineno}: .{func.attr}(...)"
                )

    assert not offenders, (
        'text I/O without an explicit encoding — add encoding="utf-8". The '
        "platform default is UTF-8 here and the ANSI code page on Windows, so "
        "this reads correctly on the machine that wrote it and nowhere else:\n"
        + "\n".join(offenders[:40])
        + (f"\n… and {len(offenders) - 40} more" if len(offenders) > 40 else "")
    )


def test_no_posix_only_import_at_module_scope():
    """A POSIX-only import at module scope is a Windows outage, not a warning.

    It makes the module and every importer unavailable there. nazelo reported
    itself "not installed" for exactly this reason, while installed and on disk,
    because the consumer caught the ImportError and blamed the package.

    Conditional forms are fine and not flagged: inside `try/except ImportError`
    with a fallback, or inside the function that needs it.
    """
    offenders = []
    for path in _python_files():
        tree = _parse(path)
        if tree is None:
            continue
        for node in tree.body:  # top level only, by construction
            names = set()
            if isinstance(node, ast.Import):
                names = {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = {node.module.split(".")[0]}
            hit = names & _POSIX_ONLY
            if hit:
                offenders.append(
                    f"{path.relative_to(_REPO)}:{node.lineno}: {sorted(hit)}"
                )

    assert not offenders, (
        "POSIX-only module imported unconditionally at module scope — this "
        "makes the module and every importer unavailable on Windows. Put it "
        "behind try/except ImportError with a fallback, or import it inside the "
        "function that needs it:\n" + "\n".join(offenders)
    )
