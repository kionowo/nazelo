"""Enforcer-observed no-spawn via seccomp USER_NOTIF.

Unprivileged (USER_NOTIF needs no root), but x86_64 + Linux only. Verifies the
supervisor: a non-spawning workload runs and exits promptly with no denials, a
spawning workload is refused AND the attempt is observed and recorded — which is
what makes a blocked spawn a sealed enforcer fact, not the workload's own claim.
"""

from __future__ import annotations

import json
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from nazelo.seccomp_notify import no_spawn_notify_program

_x86_64_linux = pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "x86_64",
    reason="seccomp USER_NOTIF program is x86_64 Linux only",
)


def _launch(denials: Path, argv):
    return subprocess.run(
        [sys.executable, "-m", "nazelo.seccomp_notify", str(denials), "--", *argv],
        capture_output=True, text=True, timeout=30)


@_x86_64_linux
def test_no_spawn_program_shape():
    prog = no_spawn_notify_program()
    # 12 with the x32 kill (tests/test_seccomp_x32.py)
    assert len(prog) % 8 == 0 and len(prog) // 8 == 12


@_x86_64_linux
def test_non_spawning_workload_runs_and_records_nothing(tmp_path):
    d = tmp_path / "denials.jsonl"
    p = _launch(d, ["/usr/bin/echo", "hello"])
    assert p.returncode == 0
    assert p.stdout.strip() == "hello"
    assert not d.exists() or d.read_text(encoding="utf-8").strip() == ""


@_x86_64_linux
def test_spawn_is_denied_and_observed(tmp_path):
    d = tmp_path / "denials.jsonl"
    code = ("import subprocess,sys\n"
            "try: subprocess.run(['/usr/bin/echo','x']); sys.exit(0)\n"
            "except PermissionError: sys.exit(7)\n")
    p = _launch(d, [sys.executable, "-c", code])
    assert p.returncode == 7           # the workload saw EPERM, not a spawned child
    lines = [json.loads(x) for x in d.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert lines, "the spawn attempt must be observed and recorded"
    assert all(x["action"] == "denied" and x["errno"] == "EPERM" for x in lines)
    assert {x["syscall"] for x in lines} & {"clone", "fork", "vfork", "clone3"}


@_x86_64_linux
def test_workload_exit_code_is_propagated(tmp_path):
    d = tmp_path / "denials.jsonl"
    p = _launch(d, [sys.executable, "-c", "import sys; sys.exit(42)"])
    assert p.returncode == 42
