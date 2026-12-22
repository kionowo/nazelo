"""Every example `nazelo run --help` gives runs as written.

The examples granted ``exec`` alone, which every trust level refuses ("No
filesystem read capability granted"), named a ``/tmp`` grant naZelo refuses
(mode 1777), and a script the untrusted preset's empty workspace does not
hold. Each example is parsed here; tests/integration/test_cli_help_examples_run.py
runs each one as root.
"""

from __future__ import annotations

import shlex

import pytest
from click.testing import CliRunner

from nazelo.cli import main, run
from nazelo.tokens import SandboxProfile


def run_help() -> str:
    result = CliRunner().invoke(main, ["run", "--help"], terminal_width=500)
    assert result.exit_code == 0, result.output
    return result.output


def help_examples() -> list[list[str]]:
    """Each example of `nazelo run --help`, as the shell would split it:
    ``nazelo run`` and its arguments, behind ``sudo -E`` when it says so, its
    continuation lines (a trailing backslash) joined."""
    examples, pending = [], ""
    for line in run_help().splitlines():
        words = line.strip()
        if pending:
            words = pending + " " + words
        elif not words.startswith(("nazelo run ", "sudo -E nazelo run ")):
            continue
        if words.endswith("\\"):
            pending = words[:-1].rstrip()
            continue
        pending = ""
        examples.append(shlex.split(words))
    return examples


def test_there_are_examples_and_none_was_rewrapped():
    examples = help_examples()
    assert len(examples) >= 5
    for argv in examples:
        # Kept whole by click (\b): a wrapped line would end mid-quote.
        assert argv[-1] and not argv[-1].startswith("-"), argv


@pytest.mark.parametrize("argv", help_examples(), ids=lambda a: " ".join(a)[:60])
def test_every_example_parses(argv, tmp_path, monkeypatch):
    (tmp_path / "data").mkdir()             # what -w ./data names
    monkeypatch.chdir(tmp_path)
    args = argv[2:] if argv[:2] == ["sudo", "-E"] else argv
    assert args[:2] == ["nazelo", "run"]
    ctx = run.make_context("run", args[2:])
    params = ctx.params
    if params["preset"] is None:
        # Without a preset a run has only what -c names, and every level
        # refuses a run that cannot read its workspace.
        assert "exec" in params["capability"], argv
        assert "fs:read:workspace" in params["capability"], argv
    # Egress (a dev or ci preset, an --allow) needs root: the example says so.
    egress = params["preset"] in ("dev", "ci") or params["allow_rules"]
    assert bool(egress) == (argv[:2] == ["sudo", "-E"]), argv


def test_the_preset_help_says_what_each_preset_is():
    """``ci`` was "TL2, inspected", while no preset requests egress:inspect,
    which is refused at attach; and --allow, said to be overridden, adds."""
    text = " ".join(run_help().split())
    assert "inspected" not in text
    for preset in (SandboxProfile.for_dev, SandboxProfile.for_ci,
                   SandboxProfile.for_untrusted_code):
        assert "egress:inspect" not in preset(owner="t").capabilities
    assert "ci (TL2 with cgroup limits" in text
    assert "--allow adds to its allow-list" in text
