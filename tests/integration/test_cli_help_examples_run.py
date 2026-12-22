"""Every example of `nazelo run --help` runs as written and exits 0.

Root, as the examples behind ``sudo -E`` need, and the network: the last
example reaches pypi.org. CI's netns job. The examples are parsed, and checked
against the rules they must follow, in tests/test_cli_help_examples.py.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys

import pytest
from click.testing import CliRunner

from nazelo.backends import GVisorExecutionBackend, workload_identity
from nazelo.cli import main
from nazelo.tokens import SandboxProfile, new_execution_profile

_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip", "iptables", "bwrap", "setpriv")
_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
_WHY += [f"{t} missing" for t in _TOOLS if shutil.which(t) is None]
if _WHY and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError("help-example coverage demanded here but: " + "; ".join(_WHY))
pytestmark = pytest.mark.skipif(bool(_WHY), reason="; ".join(_WHY) or "ok")

_CLI = [sys.executable, "-c", "from nazelo.cli import main; main()"]


def _examples() -> list[list[str]]:
    """Each example of `nazelo run --help`, split as the shell would, without
    the ``sudo -E`` in front: this runs as root already."""
    text = CliRunner().invoke(main, ["run", "--help"], terminal_width=500).output
    examples, pending = [], ""
    for line in text.splitlines():
        words = line.strip()
        if pending:
            words = pending + " " + words
        elif not words.startswith(("nazelo run ", "sudo -E nazelo run ")):
            continue
        if words.endswith("\\"):           # continued on the next line
            pending = words[:-1].rstrip()
            continue
        pending = ""
        argv = shlex.split(words)
        examples.append(argv[2:] if argv[:2] == ["sudo", "-E"] else argv)
    return examples


def _tl3_ready() -> str:
    """Why TL3 cannot run here, or ``""``."""
    profile = new_execution_profile(SandboxProfile.for_untrusted_code(owner="help-example"))
    probe = GVisorExecutionBackend(profile=profile).probe()
    return "" if probe.ok else probe.reason


def test_the_help_has_examples():
    assert len(_examples()) >= 5


@pytest.mark.parametrize("argv", _examples(), ids=lambda a: " ".join(a)[:60])
def test_every_help_example_runs(argv, workspace):
    if "untrusted" in argv:
        why = _tl3_ready()
        if why:
            pytest.skip(f"TL3 cannot run here: {why}")
    # What the examples assume of the directory they run in: ./data/data.txt.
    data = workspace / "data"
    data.mkdir()
    (data / "data.txt").write_text("the data\n", encoding="utf-8")
    ident = workload_identity()
    for path in (data, data / "data.txt"):
        os.chown(path, ident.uid, ident.gid)
    # A key of its own when the job has none in its environment: the suite's
    # is set in-process, which a command line started here does not see.
    env = {**os.environ,
           "NAZELO_SIGNING_KEY": os.environ.get("NAZELO_SIGNING_KEY") or os.urandom(32).hex()}
    done = subprocess.run([*_CLI, *argv[1:]], cwd=workspace, capture_output=True,
                          text=True, env=env, timeout=300)
    assert done.returncode == 0, (argv, done.stdout, done.stderr)
