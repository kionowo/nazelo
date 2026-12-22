"""TL1 and TL2 run by an unprivileged user, against a real kernel. CI: ci.yml's
tl12-unprivileged job, as the runner's own user, never under sudo.

Every root path has its CI job; this one had none. Without root bwrap makes the
user namespace itself, so what differs is exactly what the root jobs cannot see:

1. Where Ubuntu's AppArmor restriction is on (the runner's default, and every
   Ubuntu 24.04 machine's), bwrap is refused its namespace: TL1 and TL2 refuse
   with the AppArmor reason and its way out (NAZELO_TL12_EXPECT=refused).
2. With an AppArmor profile that lets bwrap make it (NAZELO_TL12_EXPECT=works):
   a TL1 run, as the user; the workload's own user namespace blocked by bwrap's
   --disable-userns (ENOSPC), and let through by proc:nested-userns /
   --allow-nested-userns; a PID namespace of its own.
3. A bwrap too old for --disable-userns is refused, and the refusal names the
   version that has it.

NAZELO_TL12_EXPECT unset: what the host allows runs, the rest skips — locally,
say. Set, a host that does not match fails: CI asserts what it set up.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import subprocess
import time

import pytest
from click.testing import CliRunner

from nazelo import backends, cli
from nazelo.backends import TrustLevel1Backend, TrustLevel2Backend
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, issue_token, new_execution_profile

_EXPECT = os.environ.get("NAZELO_TL12_EXPECT")
if os.geteuid() == 0:
    pytestmark = pytest.mark.skip(reason="the unprivileged paths; root has its own jobs")
elif shutil.which("bwrap") is None:
    if _EXPECT:
        raise RuntimeError(f"NAZELO_TL12_EXPECT={_EXPECT} but bwrap is not installed")
    pytestmark = pytest.mark.skip(reason="bwrap is not installed")


def _restricted() -> bool:
    try:
        with open("/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                  encoding="utf-8") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


@pytest.fixture(autouse=True)
def _measured_again(monkeypatch):
    """Each test measures bwrap itself: the probe caches a pass per process,
    and tests here change what bwrap answers."""
    monkeypatch.setattr(backends, "_FS_LAUNCHER_WORKS", False)


def _tl1_works() -> tuple:
    backends._FS_LAUNCHER_WORKS = False
    return backends.fs_launcher_status()


def _needs(expect: str):
    """Run when the host is in the state *expect* names, skip otherwise —
    unless NAZELO_TL12_EXPECT asks for it, which turns a mismatch into a
    failure (in the test, where the reason is printed)."""
    if _EXPECT is not None and _EXPECT != expect:
        pytest.skip(f"NAZELO_TL12_EXPECT={_EXPECT}")
    if _EXPECT is None:
        works, why = _tl1_works()
        if (expect == "works") != works:
            pytest.skip(f"bwrap here: {'works' if works else why}")


def _profile(preset, **changes):
    """*preset* without its egress: a network is root's (an anchor, eBPF)."""
    profile = new_execution_profile(preset(owner="unprivileged-test"))
    caps = frozenset(c for c in profile.capabilities if not c.startswith("egress"))
    caps |= frozenset(changes.pop("add", ()))
    return dataclasses.replace(profile, capabilities=caps, network_rules=(), **changes)


class _Rec:
    def __init__(self):
        self.events: list = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True


def _backend(backend_cls, preset, workspace, rec=None, add=()):
    profile = _profile(preset, add=add)
    return backend_cls(workspace_path=workspace, profile=profile, token=issue_token(profile),
                       evidence_recorder=rec or _Rec())


_TIERS = [
    pytest.param(TrustLevel1Backend, SandboxProfile.for_dev, id="TL1"),
    pytest.param(TrustLevel2Backend, SandboxProfile.for_ci, id="TL2"),
]


def _lines(stdout: str) -> dict:
    return dict(line.split(None, 1) for line in stdout.splitlines() if line.strip())


# --- 1. AppArmor's restriction on: refused, and said why ----------------------------

_APPARMOR = "Ubuntu's AppArmor restriction refused bwrap"


def test_under_the_restriction_tl1_and_tl2_are_refused_and_say_why(tmp_path):
    _needs("refused")
    assert _restricted(), "kernel.apparmor_restrict_unprivileged_userns is not 1 here"
    works, why = _tl1_works()
    assert not works and _APPARMOR in why, why
    # The way out it gives, and the one it warns against.
    assert "apparmor-profile" in why and "Do not set" in why, why
    runner = CliRunner()
    report = runner.invoke(cli.main, ["backends"])
    assert _APPARMOR in report.output, report.output
    run = runner.invoke(cli.main, ["run", "-t", "1", "-c", "exec", "true"])
    assert run.exit_code != 0 and _APPARMOR in run.output, run.output
    with pytest.raises(RuntimeError, match="AppArmor restriction"):
        _backend(TrustLevel2Backend, SandboxProfile.for_ci, tmp_path).execute(
            ExecutionRequest(command=["true"], timeout=30))
    # TL1 from the library, not the command: the same sentence, and nothing of
    # the run left behind — no evidence, no state file.
    rec = _Rec()
    state = tmp_path / "state"
    ws = tmp_path / "ws"
    ws.mkdir()
    profile = _profile(SandboxProfile.for_dev)
    tl1 = TrustLevel1Backend(workspace_path=ws, profile=profile, token=issue_token(profile),
                             evidence_recorder=rec, state_dir=str(state))
    with pytest.raises(RuntimeError, match="AppArmor restriction") as refused:
        tl1.execute(ExecutionRequest(command=["true"], timeout=30))
    assert "apparmor-profile" in str(refused.value), refused.value
    assert rec.events == []
    assert not (state.exists() and list(state.glob("*.json")))


# --- 2. a profile lets bwrap make it: runs, and the choices hold ---------------------

def test_a_tl1_run_is_the_user_and_nothing_more(tmp_path):
    _needs("works")
    rec = _Rec()
    result = _backend(TrustLevel1Backend, SandboxProfile.for_dev, tmp_path, rec).execute(
        ExecutionRequest(command=["sh", "-c", "id -u; id -g; grep CapEff /proc/self/status"],
                         timeout=60))
    assert result.exit_code == 0, result.stderr
    uid, gid, caps = result.stdout.split("\n")[:3]
    assert (int(uid), int(gid)) == (os.getuid(), os.getgid()), result.stdout
    assert caps.split()[1] == "0000000000000000", caps       # no capability
    created = next(d for e, d in rec.events if e == "sandbox.create")
    assert created["nested_userns"] is False and created["network_isolated"] is True


# Makes a user namespace twice: the unshare(1) a script would run, and the
# system call itself.
_NEST = (
    "import os, subprocess\n"
    "r = subprocess.run(['unshare', '-U', 'true'], capture_output=True, text=True)\n"
    "print('unshare', r.returncode)\n"
    "try:\n"
    "    os.unshare(os.CLONE_NEWUSER); print('syscall', 'made')\n"
    "except OSError as e:\n"
    "    print('syscall', e.errno)\n"
)


@pytest.mark.parametrize("backend_cls, preset", _TIERS)
def test_by_default_the_workload_cannot_make_a_user_namespace(backend_cls, preset, tmp_path):
    _needs("works")
    rec = _Rec()
    result = _backend(backend_cls, preset, tmp_path, rec).execute(
        ExecutionRequest(command=["python3", "-c", _NEST], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["unshare"] != "0", (seen, result.stderr)
    # Without root: bwrap's --disable-userns, the sandbox's own limit at 0.
    assert seen["syscall"] == "28", seen                     # ENOSPC
    assert next(d for e, d in rec.events if e == "sandbox.create")["nested_userns"] is False


@pytest.mark.parametrize("backend_cls, preset", _TIERS)
def test_with_the_grant_it_can_and_the_run_says_so(backend_cls, preset, tmp_path):
    _needs("works")
    rec = _Rec()
    result = _backend(backend_cls, preset, tmp_path, rec, add=(backends.NESTED_USERNS,)
                      ).execute(ExecutionRequest(command=["python3", "-c", _NEST], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["unshare"] == "0", (seen, result.stderr)
    assert seen["syscall"] == "made", seen
    created = next(d for e, d in rec.events if e == "sandbox.create")
    assert created["nested_userns"] is True, created


def test_the_command_line_blocks_it_and_lets_it_through_when_asked():
    _needs("works")
    runner = CliRunner()
    tl1 = ["run", "-t", "1", "-c", "exec", "-c", "fs:read:workspace"]
    blocked = runner.invoke(cli.main, [*tl1, "unshare -U true"])
    assert blocked.exit_code != 0, blocked.output
    assert "No space left on device" in blocked.output, blocked.output
    allowed = runner.invoke(cli.main, [*tl1, "--allow-nested-userns", "unshare -U true"])
    assert allowed.exit_code == 0, allowed.output
    # gVisor has a kernel of its own: the grant is refused there, not ignored.
    untrusted = runner.invoke(cli.main, ["run", "--preset", "untrusted",
                                         "--allow-nested-userns", "true"])
    assert untrusted.exit_code == 1, untrusted.output
    assert "applies at trust levels 1 and 2" in untrusted.output, untrusted.output


# Tries to see and to signal the host process whose pid it is given.
_REACH = (
    "import os, signal, sys\n"
    "pid = int(sys.argv[1])\n"
    "for sig, name in ((0, 'probe'), (signal.SIGTERM, 'term')):\n"
    "    try:\n"
    "        os.kill(pid, sig); print(name, 'delivered')\n"
    "    except ProcessLookupError:\n"
    "        print(name, 'no-such-process')\n"
    "print('visible', os.path.exists('/proc/%d' % pid))\n"
    "print('procs', len([p for p in os.listdir('/proc') if p.isdigit()]))\n"
    "print('me', os.getpid())\n"
)


@pytest.mark.parametrize("backend_cls, preset", _TIERS)
def test_the_workload_has_a_pid_namespace_of_its_own(backend_cls, preset, tmp_path):
    """A process of the same user on the host: the workload can neither see
    nor signal it, as it could before TL1 had a PID namespace."""
    _needs("works")
    host = subprocess.Popen(["sleep", "300"])
    try:
        time.sleep(0.2)
        os.kill(host.pid, 0)            # the control: from the host, it lands
        result = _backend(backend_cls, preset, tmp_path).execute(
            ExecutionRequest(command=["python3", "-c", _REACH, str(host.pid)], timeout=60))
        assert result.exit_code == 0, result.stderr
        seen = _lines(result.stdout)
        assert seen["probe"] == "no-such-process", seen
        assert seen["term"] == "no-such-process", seen
        assert seen["visible"] == "False", seen
        assert int(seen["procs"]) <= 4 and int(seen["me"]) < 10, seen
        assert host.poll() is None, "the host process was signalled from the sandbox"
    finally:
        host.kill()
        host.wait()


# --- 3. a bwrap too old for the block ----------------------------------------------------

def test_a_bwrap_without_disable_userns_is_refused_with_the_version_that_has_it(
        tmp_path, monkeypatch):
    """Bubblewrap before 0.8.0 does not know --disable-userns. naZelo runs
    nothing without the block; the probe and `nazelo run` name the version to
    install. A bwrap that answers as 0.7 would, in front of
    the real one, stands in for it."""
    _needs("works")
    old = tmp_path / "bin"
    old.mkdir()
    real = shutil.which("bwrap")
    fake = old / "bwrap"
    fake.write_text(
        "#!/bin/sh\n"
        "for a; do [ \"$a\" = --disable-userns ] && "
        "{ echo 'bwrap: Unknown option --disable-userns' >&2; exit 1; }; done\n"
        f"exec {real} \"$@\"\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{old}{os.pathsep}{os.environ['PATH']}")
    works, why = _tl1_works()
    assert not works, why
    assert "does not know --disable-userns" in why and "0.8.0" in why, why
    # `nazelo backends` prints the probe's reason (the refused test above);
    # not asked here, where it would also start a trial gVisor sandbox.
    run = CliRunner().invoke(cli.main, ["run", "-t", "1", "-c", "exec", "true"])
    assert run.exit_code != 0 and "0.8.0" in run.output, run.output
