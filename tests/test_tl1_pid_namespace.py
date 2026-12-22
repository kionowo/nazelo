"""A TL1 workload has a PID namespace of its own, as TL2's always had.

Sharing the host's, it saw every process of its user on the host and could
signal them, and a timeout killed bwrap and its child but not what the
workload had started in the background. Built here, not run: the root CI
(tests/integration/test_workload_isolation_choices.py) proves it on a kernel.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from nazelo import backends
from nazelo.backends import TrustLevel1Backend, WorkloadIdentity
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

_ALICE = WorkloadIdentity(1234, 2345, "sudo")


def _proc():
    proc = MagicMock()
    proc.communicate.return_value = ("ok\n", "")
    proc.returncode = 0
    proc.pid = 7100
    return proc


def _command_at(argv):
    """Where bwrap's command starts: its last ``--`` (setpriv has one too)."""
    return len(argv) - 1 - argv[::-1].index("--")


def _tl1_argv(tmp_path, monkeypatch, identity, capabilities=()):
    monkeypatch.setattr(backends, "workload_identity", lambda: identity)
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    ws = tmp_path / "ws"
    ws.mkdir()
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:write:workspace",
                                                     *capabilities}))
    with patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
            patch("nazelo.backends.subprocess.Popen", return_value=_proc()) as popen:
        TrustLevel1Backend(workspace_path=ws, profile=profile,
                           state_dir=str(tmp_path / "state")).execute(
            ExecutionRequest(command=["id"]))
    return popen.call_args[0][0]


@pytest.mark.parametrize("identity", [None, _ALICE], ids=["user", "root"])
def test_tl1_unshares_the_pid_namespace_and_mounts_its_own_proc(tmp_path, monkeypatch,
                                                                identity):
    argv = _tl1_argv(tmp_path, monkeypatch, identity)
    at = argv.index("--unshare-pid")
    # --proc after --unshare-pid: a procfs of the new namespace, not the host's.
    assert argv[at:at + 3] == ["--unshare-pid", "--proc", "/proc"]
    # bwrap's options, before the command; and still --die-with-parent, which
    # makes the namespace's init die with bwrap, and the kernel the rest.
    assert at < argv.index("--die-with-parent") < _command_at(argv)
    assert argv[-2:] == ["--", "id"]


def test_the_spawn_supervisor_runs_inside_the_namespace(tmp_path, monkeypatch):
    """proc:observe-spawn: the supervisor is the workload's parent, inside the
    same namespace, so the notification's pid is one it can name."""
    argv = _tl1_argv(tmp_path, monkeypatch, None, ("proc:observe-spawn",))
    sep = argv.index("--chdir") + 2       # bwrap's "--"; the supervisor has one too
    assert argv[sep] == "--"
    assert "--unshare-pid" in argv[:sep]
    assert argv[sep + 1:sep + 3] == ["python3", "/nazelo_seccomp_notify.py"]


@pytest.mark.parametrize("identity", [None, _ALICE], ids=["user", "root"])
def test_the_probe_measures_the_pid_namespace_a_run_has(monkeypatch, identity):
    seen: list = []

    def spawn(argv, **kw):
        seen.append(argv)
        return 0, ""
    monkeypatch.setattr(backends, "workload_identity", lambda: identity)
    monkeypatch.setattr(backends, "_FS_LAUNCHER_WORKS", False)
    monkeypatch.setattr(backends, "_read_first_line", lambda path: None)
    monkeypatch.setattr(backends.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(backends, "_spawn_and_wait", spawn)
    assert backends.fs_launcher_status() == (True, "")
    argv = seen[0]
    at = argv.index("--unshare-pid")
    assert argv[at:at + 3] == ["--unshare-pid", "--proc", "/proc"]
    assert at < _command_at(argv)
