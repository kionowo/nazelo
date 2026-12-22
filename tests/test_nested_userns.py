"""A TL1/TL2 workload cannot make user namespaces of its own, unless its
signed profile says it may (``proc:nested-userns``, ``nazelo run
--allow-nested-userns``), and a run that let it says so.

A user namespace hands its creator every capability over what it then makes,
which opens kernel code to an unprivileged workload. bwrap's
``--disable-userns`` blocks them. Built here, not run: the root CI
(tests/integration/test_workload_isolation_choices.py) runs ``unshare -U``
inside both levels, with and without the grant.
"""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from nazelo import backends
from nazelo.backends import (
    NESTED_USERNS,
    TrustLevel1Backend,
    TrustLevel2Backend,
    WorkloadIdentity,
    build_fs_restricted_argv,
    explain_userns_failure,
    nested_userns,
)
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

_ALICE = WorkloadIdentity(1234, 2345, "sudo")
_IDS = [pytest.param(None, id="user"), pytest.param(_ALICE, id="root")]


def _proc():
    proc = MagicMock()
    proc.communicate.return_value = ("ok\n", "")
    proc.returncode = 0
    proc.pid = 7100
    return proc


class _Rec:
    def __init__(self):
        self.events: list = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True


def _run(cls, level, tmp_path, monkeypatch, identity, caps=()):
    """The argv *cls* starts, and the sandbox.create it seals."""
    monkeypatch.setattr(backends, "workload_identity", lambda: identity)
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    ws = tmp_path / "ws"
    ws.mkdir()
    rec = _Rec()
    profile = SandboxProfile(trust_level=level, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:write:workspace", *caps}))
    with patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
            patch("nazelo.backends.subprocess.Popen", return_value=_proc()) as popen:
        cls(workspace_path=ws, profile=profile, state_dir=str(tmp_path / "state"),
            evidence_recorder=rec).execute(ExecutionRequest(command=["id"]))
    created = next(d for e, d in rec.events if e == "sandbox.create")
    _POPEN_KW.clear()
    _POPEN_KW.update(popen.call_args[1])
    return popen.call_args[0][0], created


#: The keyword arguments of the last Popen _run saw.
_POPEN_KW: dict = {}


_LEVELS = [pytest.param(TrustLevel1Backend, TrustLevel.LOCAL, id="TL1"),
           pytest.param(TrustLevel2Backend, TrustLevel.CONTAINED, id="TL2")]


def _blocks(argv, identity) -> bool:
    """Whether *argv* blocks nested user namespaces the way its mode does."""
    bwrap = argv.index("bwrap")
    if identity is None:
        # bwrap's own block, right behind the user namespace it makes, which
        # it requires said.
        return argv[bwrap + 1:bwrap + 3] == ["--unshare-user", "--disable-userns"]
    # As root --disable-userns fails (bwrap, as if set-uid, cannot open the
    # sandbox's max_user_namespaces): a seccomp program, on a descriptor.
    return (argv[bwrap + 1:bwrap + 3] == ["--unshare-user", "--add-seccomp-fd"]
            and argv[bwrap + 3].isdigit() and "--disable-userns" not in argv)


@pytest.mark.parametrize("cls, level", _LEVELS)
@pytest.mark.parametrize("identity", _IDS)
def test_blocked_by_default(cls, level, tmp_path, monkeypatch, identity):
    argv, created = _run(cls, level, tmp_path, monkeypatch, identity)
    assert _blocks(argv, identity), argv
    assert created["nested_userns"] is False
    assert NESTED_USERNS not in created["capabilities"]


@pytest.mark.parametrize("cls, level", _LEVELS)
def test_as_root_the_program_is_passed_to_bwrap_and_closed_after(cls, level, tmp_path,
                                                                 monkeypatch):
    argv, _ = _run(cls, level, tmp_path, monkeypatch, _ALICE)
    fd = int(argv[argv.index("--add-seccomp-fd") + 1])
    assert fd in _POPEN_KW["pass_fds"]
    assert fd not in backends._LAUNCH_FDS      # handed over, then closed


@pytest.mark.parametrize("cls, level", _LEVELS)
@pytest.mark.parametrize("identity", _IDS)
def test_allowed_when_the_signed_profile_grants_it_and_the_run_says_so(
        cls, level, tmp_path, monkeypatch, identity):
    argv, created = _run(cls, level, tmp_path, monkeypatch, identity, (NESTED_USERNS,))
    assert "--disable-userns" not in argv and "--add-seccomp-fd" not in argv
    # As root the workload still gets its own user namespace and identity.
    assert ("--unshare-user" in argv) == (identity is not None)
    assert created["nested_userns"] is True
    assert NESTED_USERNS in created["capabilities"]


def test_the_shared_launcher_blocks_them_unless_told(tmp_path):
    """What naZelo Critical's backends compose: blocked unless they pass it."""
    for identity in (None, _ALICE):
        kw = dict(workspace_path=tmp_path, can_read_ws=True, can_write_ws=False,
                  identity=identity)
        argv = build_fs_restricted_argv(["id"], **kw)
        assert _blocks(argv, identity), argv
        backends.release_launch_fds(backends.launch_fds(argv))
        allowed = build_fs_restricted_argv(["id"], nested_userns=True, **kw)
        assert "--disable-userns" not in allowed and "--add-seccomp-fd" not in allowed


def test_launch_in_cgroup_hands_the_program_over_and_closes_it(tmp_path):
    """naZelo Critical starts what build_fs_restricted_argv built through
    launch_in_cgroup, unchanged: the descriptor goes with it."""
    argv = build_fs_restricted_argv(["id"], workspace_path=tmp_path, can_read_ws=True,
                                    can_write_ws=False, identity=_ALICE)
    fd = int(argv[argv.index("--add-seccomp-fd") + 1])
    with patch("nazelo.backends.subprocess.Popen") as popen:
        backends.launch_in_cgroup(argv, None, pass_fds=(42,))
    assert popen.call_args[1]["pass_fds"] == (42, fd)
    assert fd not in backends._LAUNCH_FDS
    # A word of the workload's that looks like the option names nothing.
    assert backends.launch_fds(["bwrap", "--", "x", "--add-seccomp-fd", str(fd)]) == ()


def test_the_program_blocks_a_user_namespace_and_nothing_else():
    """Installed in a child of its own (no privilege: no_new_privs first):
    unshare(CLONE_NEWUSER) is refused, a fork and a network namespace request
    reach the kernel, clone3 says ENOSYS."""
    import subprocess
    import sys

    from nazelo.seccomp_filter import no_nested_userns_program

    if sys.platform != "linux" or os.uname().machine != "x86_64":
        pytest.skip("x86_64 Linux")
    child = (
        "import ctypes, os, sys\n"
        "prog = bytes.fromhex(sys.argv[1])\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "class F(ctypes.Structure):\n"
        "    _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]\n"
        "buf = ctypes.create_string_buffer(prog, len(prog))\n"
        "f = F(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p))\n"
        "assert libc.prctl(38, 1, 0, 0, 0) == 0\n"
        "assert libc.prctl(22, 2, ctypes.byref(f), 0, 0) == 0\n"
        "def errno_of(call):\n"
        "    try:\n"
        "        call(); return 0\n"
        "    except OSError as e:\n"
        "        return e.errno\n"
        "print('userns', errno_of(lambda: os.unshare(os.CLONE_NEWUSER)))\n"
        "print('unshare0', errno_of(lambda: os.unshare(0)))\n"
        "libc.syscall.restype = ctypes.c_long\n"
        "r = libc.syscall(435, None, 0)\n"
        "print('clone3', ctypes.get_errno() if r < 0 else 0)\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    os._exit(0)\n"
        "print('fork', os.waitpid(pid, 0)[1])\n"
    )
    out = subprocess.run([sys.executable, "-c", child, no_nested_userns_program().hex()],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    seen = dict(line.split() for line in out.stdout.splitlines())
    assert seen["userns"] == "1"                     # EPERM
    assert seen["unshare0"] == "0"                   # unshare without NEWUSER passes
    assert seen["clone3"] == "38"                    # ENOSYS
    assert seen["fork"] == "0"


def test_the_capability_is_read_from_the_profile():
    assert nested_userns(frozenset({"exec", NESTED_USERNS}))
    assert not nested_userns(frozenset({"exec"})) and not nested_userns(None)
    assert NESTED_USERNS == "proc:nested-userns"


def test_a_bwrap_without_disable_userns_is_refused_and_said_so():
    said = "bwrap: Unknown option --disable-userns"
    why = explain_userns_failure(said, _ALICE, bwrap="/usr/bin/bwrap",
                                 read=lambda path: None)
    assert why is not None and "0.8.0" in why and said in why
    assert "run nothing without that block" in why


# --- the command line ---------------------------------------------------------------


def test_the_cli_grants_it_into_the_signed_profile(monkeypatch):
    from nazelo.cli import main

    seen: dict = {}

    def execute(self, request):
        seen["capabilities"] = self._profile_template.capabilities
        raise RuntimeError("stop here")
    monkeypatch.setattr(TrustLevel1Backend, "is_available", lambda self: True)
    monkeypatch.setattr(TrustLevel1Backend, "execute", execute)
    CliRunner().invoke(main, ["run", "-t", "1", "--allow-nested-userns", "true"])
    assert NESTED_USERNS in seen["capabilities"]
    CliRunner().invoke(main, ["run", "-t", "1", "true"])
    assert NESTED_USERNS not in seen["capabilities"]


@pytest.mark.parametrize("level", ["3", "4"])
def test_the_cli_refuses_it_where_bwrap_does_not_run_the_workload(level):
    from nazelo.cli import main

    result = CliRunner().invoke(main, ["run", "-t", level, "--allow-nested-userns", "true"])
    assert result.exit_code == 1
    assert "trust levels 1 and 2" in result.output and "Nothing ran" in result.output
