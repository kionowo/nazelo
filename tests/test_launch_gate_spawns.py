"""naZelo's launch gate is not the workload: its spawns are neither refused nor
recorded as the workload's.

With egress the workload waits behind a gate (_NetworkLaunchGate), a shell that
polls with `sleep`. Under proc:observe-spawn the supervisor wrapped the gate, so
the `sleep` was refused and recorded among the workload's spawns, the shell said
"Cannot fork" and the workload never ran; under proc:no-spawn bwrap's program
held the shell the same way. The supervisor now runs inside the gate, and where
spawning is forbidden the gate waits on a FIFO, starting nothing. Built and run
here without root; tests/integration/test_workload_isolation_choices.py proves
both as root, with a real filter.
"""

from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, patch

from nazelo import backends
from nazelo.backends import TrustLevel1Backend, _NetworkLaunchGate
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel


def _started(gate):
    return subprocess.Popen(gate.command, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def test_a_spawn_free_gate_starts_nothing_until_released():
    gate = _NetworkLaunchGate(["echo", "ran"], spawn_free=True)
    try:
        assert "sleep" not in gate.command[2]
        proc = _started(gate)
        try:
            proc.wait(timeout=0.5)
            raise AssertionError("the gate let the workload through before release")
        except subprocess.TimeoutExpired:
            pass
        gate.release()
        out, err = proc.communicate(timeout=10)
        assert (proc.returncode, out, err) == (0, "ran\n", "")
    finally:
        gate.cleanup()


def test_a_spawn_free_gate_closed_without_release_runs_nothing():
    """naZelo closes it (attach failed, or naZelo is gone): end of file, exit 1."""
    gate = _NetworkLaunchGate(["echo", "ran"], spawn_free=True)
    proc = _started(gate)
    try:
        proc.wait(timeout=0.3)
    except subprocess.TimeoutExpired:
        pass
    gate.cleanup()
    out, _ = proc.communicate(timeout=10)
    assert proc.returncode == 1 and out == ""


def test_released_before_the_shell_reads_it_still_opens():
    """The word waits in the FIFO for a shell that is not reading yet."""
    gate = _NetworkLaunchGate(["echo", "ran"], spawn_free=True)
    try:
        gate.release()
        proc = _started(gate)
        out, _ = proc.communicate(timeout=10)
        assert (proc.returncode, out) == (0, "ran\n")
    finally:
        gate.cleanup()


def _proc():
    proc = MagicMock()
    proc.communicate.return_value = ("", "")
    proc.returncode = 0
    proc.pid = 7100
    return proc


def _tl1_egress_argv(tmp_path, monkeypatch, capabilities):
    """The bwrap command line of a TL1 run with egress, nothing started."""
    monkeypatch.setattr(backends, "workload_identity", lambda: None)
    monkeypatch.setattr(backends, "start_network_anchor", lambda *a, **k: ("anc", 4242))
    monkeypatch.setattr(backends, "stop_network_anchor", lambda *a, **k: None)
    monkeypatch.setattr(backends, "anchor_confined_argv", lambda pid, argv: argv)
    monkeypatch.setattr(backends, "with_anchor_resolver_files", lambda argv, *a, **k: argv)
    gates: list = []
    real = _NetworkLaunchGate

    def gate(*a, **k):
        g = real(*a, **k)
        gates.append((g, k))
        return g
    monkeypatch.setattr(backends, "_NetworkLaunchGate", gate)
    ws = tmp_path / "ws"
    ws.mkdir()
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "egress", "fs:write:workspace",
                                                     *capabilities}))
    with patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
            patch("nazelo.backends.subprocess.Popen", return_value=_proc()) as popen:
        TrustLevel1Backend(workspace_path=ws, profile=profile,
                           state_dir=str(tmp_path / "state"),
                           egress_controller=MagicMock()).execute(
            ExecutionRequest(command=["id"]))
    argv = next(c[0][0] for c in popen.call_args_list if "--chdir" in c[0][0])
    return argv, gates


def test_the_supervisor_runs_inside_the_gate(tmp_path, monkeypatch):
    argv, gates = _tl1_egress_argv(tmp_path, monkeypatch, ("proc:observe-spawn",))
    sep = argv.index("--chdir") + 2
    command = argv[sep + 1:]
    # The gate's shell first, then, once it opens, the supervisor, then the
    # workload: the gate's `sleep` is before any filter of the workload's.
    assert command[:2] == ["sh", "-c"], command
    at = command.index("python3")
    assert command[at:at + 4] == ["python3", "/nazelo_seccomp_notify.py",
                                  "/nazelo_spawn_denials.jsonl", "--"], command
    assert command[-1] == "id"
    assert gates and gates[0][1].get("spawn_free") is False


def test_where_spawning_is_forbidden_the_gate_starts_nothing(tmp_path, monkeypatch):
    argv, gates = _tl1_egress_argv(tmp_path, monkeypatch, ("proc:no-spawn",))
    assert gates and gates[0][1].get("spawn_free") is True
    sep = argv.index("--chdir") + 2
    assert argv[sep + 1:sep + 3] == ["sh", "-c"]
    assert "sleep" not in argv[sep + 3]
