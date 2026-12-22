"""Three isolation choices for a root-run TL1/TL2 workload, against a real
kernel. Root: CI's netns job.

1. A host that forbids user namespaces refuses the run before anything of it
   exists, and says which setting does it — never a fallback to uid 0.
2. TL1, like TL2, runs in a PID namespace of its own: the workload cannot see
   nor signal a host process of its own user, a timeout kills what it started
   in the background, exit statuses still come back, and the spawn supervisor
   still observes — with egress too, where only the workload's spawns are
   governed, not the launch gate's.
3. The workload cannot make a user namespace of its own, unless its signed
   profile grants it (proc:nested-userns), and the run says which.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid

import pytest
from click.testing import CliRunner

from nazelo import backends, cli
from nazelo.backends import (
    TrustLevel1Backend,
    TrustLevel2Backend,
    fs_launcher_status,
    handed_base,
    workload_identity,
)
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, issue_token, new_execution_profile

_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip", "unshare", "iptables", "bwrap",
          "setpriv")
_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
_WHY += [f"{t} missing" for t in _TOOLS if shutil.which(t) is None]
if _WHY and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError("isolation-choice coverage demanded here but: " + "; ".join(_WHY))
pytestmark = pytest.mark.skipif(bool(_WHY), reason="; ".join(_WHY) or "ok")

_PRESETS = [
    pytest.param(SandboxProfile.for_dev, TrustLevel1Backend, id="dev-TL1"),
    pytest.param(SandboxProfile.for_ci, TrustLevel2Backend, id="ci-TL2"),
]


class _Rec:
    def __init__(self):
        self.events: list = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True


def _backend(preset, backend_cls, workspace, *, state_dir=None, rec=None,
             capabilities=(), without=(), **profile_changes):
    profile = new_execution_profile(preset(owner="isolation-test"))
    if capabilities or without:
        profile_changes["capabilities"] = (profile.capabilities - frozenset(without)
                                           | frozenset(capabilities))
    if profile_changes:
        profile = dataclasses.replace(profile, **profile_changes)
    rec = rec or _Rec()
    kwargs = {"state_dir": str(state_dir)} if state_dir is not None else {}
    return backend_cls(workspace_path=workspace, profile=profile,
                       token=issue_token(profile),
                       egress_controller=EbpfEgressController(rec),
                       evidence_recorder=rec, **kwargs)


# --- 1. user namespaces disabled ---------------------------------------------------

_MAX_USERNS = "/proc/sys/user/max_user_namespaces"


@pytest.fixture
def no_user_namespaces():
    """user.max_user_namespaces = 0 for the test, and back after it, whatever
    happens: every other test on this runner needs them."""
    with open(_MAX_USERNS, encoding="utf-8") as f:
        before = f.read().strip()
    assert before != "0", "the runner already forbids user namespaces"
    try:
        with open(_MAX_USERNS, "w", encoding="utf-8") as f:
            f.write("0")
        yield
    finally:
        with open(_MAX_USERNS, "w", encoding="utf-8") as f:
            f.write(before)
    with open(_MAX_USERNS, encoding="utf-8") as f:
        assert f.read().strip() == before


def _what_exists() -> dict:
    """What a run would leave on the host: links (an anchor's veth), anchor
    processes, cgroups, launch gates and shares, state files."""
    links = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True,
                           check=True).stdout
    anchors = set()
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as f:
                    if f.read().split(b"\0")[:2] == [b"sleep", b"infinity"]:
                        anchors.add(entry)
            except OSError:
                pass
    temp = set()
    for d in {handed_base(workload_identity()) or tempfile.gettempdir(),
              tempfile.gettempdir(), "/tmp"}:
        temp |= {os.path.join(d, n) for n in os.listdir(d) if n.startswith("nazelo")}
    return {
        "links": {line.split(":")[1].strip() for line in links.splitlines()},
        "anchors": anchors,
        "local_anchors": set(backends._LOCAL_ANCHORS),
        "cgroups": {n for n in os.listdir("/sys/fs/cgroup") if n.startswith("nazelo")},
        "temp": temp,
    }


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_no_user_namespaces_refuses_before_anything_exists(preset, backend_cls, workspace,
                                                         tmp_path, no_user_namespaces):
    state = tmp_path / "state"
    rec = _Rec()
    before = _what_exists()
    backend = _backend(preset, backend_cls, workspace, state_dir=state, rec=rec)
    with pytest.raises(RuntimeError) as refused:
        backend.execute(ExecutionRequest(command=["id"], timeout=30))
    why = str(refused.value)
    # The cause, the setting, its value, and the fix.
    assert "User namespaces are disabled on this host" in why, why
    assert "user.max_user_namespaces is 0" in why, why
    assert "sudo sysctl -w user.max_user_namespaces=" in why, why
    # Never a fallback to uid 0: who it would have run as, and that it did not.
    assert f"uid {workload_identity().uid}" in why and "never as root" in why, why
    # Nothing of the run exists, nor was ever begun.
    assert rec.events == [], rec.events
    assert not (state.exists() and any(state.iterdir())), list(state.iterdir())
    assert _what_exists() == before


def test_the_probe_and_the_cli_say_the_same(no_user_namespaces):
    ok, why = fs_launcher_status()
    assert not ok and "user.max_user_namespaces is 0" in why, why
    runner = CliRunner()
    report = runner.invoke(cli.main, ["backends", "--json"])
    assert report.exit_code == 0, report.output
    rows = {r["trust_level"]: r for r in json.loads(report.output)}
    for tl in (1, 2):
        assert rows[tl]["available"] is False and rows[tl]["reason"] == why, rows[tl]
    info = runner.invoke(cli.main, ["info"])
    assert "user.max_user_namespaces is 0" in info.output, info.output
    run = runner.invoke(cli.main, ["run", "--preset", "dev", "true"])
    assert run.exit_code == 1, run.output
    assert "user.max_user_namespaces is 0" in run.output, run.output


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_once_allowed_again_the_same_run_works(preset, backend_cls, workspace):
    """The control, after the setting is restored: the refusal above was the
    setting's, not this runner's — and the probe did not keep it."""
    assert fs_launcher_status() == (True, "")
    result = _backend(preset, backend_cls, workspace).execute(
        ExecutionRequest(command=["id", "-u"], timeout=60))
    assert result.exit_code == 0, result.stderr
    assert result.stdout.strip() == str(workload_identity().uid)


# --- 2. a PID namespace of its own ----------------------------------------------------


def _lines(stdout: str) -> dict:
    return dict(line.split(None, 1) for line in stdout.splitlines() if line.strip())


def _as_workload_user(argv: list) -> subprocess.Popen:
    """*argv* on the HOST, as the workload's user: same uid, same gid."""
    ident = workload_identity()
    return subprocess.Popen(["setpriv", f"--reuid={ident.uid}", f"--regid={ident.gid}",
                             "--clear-groups", "--", *argv])


# Tries to see and to signal the host process whose pid it is given.
_REACH = (
    "import os, signal, sys\n"
    "pid = int(sys.argv[1])\n"
    "for sig, name in ((0, 'probe'), (signal.SIGTERM, 'term')):\n"
    "    try:\n"
    "        os.kill(pid, sig); print(name, 'delivered')\n"
    "    except ProcessLookupError:\n"
    "        print(name, 'no-such-process')\n"
    "    except PermissionError:\n"
    "        print(name, 'refused')\n"
    "print('visible', os.path.exists('/proc/%d' % pid))\n"
    "print('procs', len([p for p in os.listdir('/proc') if p.isdigit()]))\n"
)


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_the_workload_cannot_see_nor_signal_a_host_process_of_its_own_user(
        preset, backend_cls, workspace):
    host = _as_workload_user(["sleep", "300"])
    try:
        time.sleep(0.2)
        assert host.poll() is None
        # The control: from the host, as that user, the signal would land.
        assert subprocess.run(["setpriv", f"--reuid={workload_identity().uid}",
                               f"--regid={workload_identity().gid}", "--clear-groups",
                               "--", "kill", "-0", str(host.pid)]).returncode == 0
        result = _backend(preset, backend_cls, workspace).execute(
            ExecutionRequest(command=["python3", "-c", _REACH, str(host.pid)], timeout=60))
        assert result.exit_code == 0, result.stderr
        seen = _lines(result.stdout)
        assert seen["probe"] == "no-such-process", seen
        assert seen["term"] == "no-such-process", seen
        assert seen["visible"] == "False", seen
        # Its /proc shows its own namespace: bwrap's init, the workload, a
        # gate's or a door's shell at most — not the host's hundreds.
        assert int(seen["procs"]) <= 6, seen
        assert host.poll() is None, "the host process was signalled from the sandbox"
    finally:
        host.kill()
        host.wait()


def _marked(marker: str) -> list:
    """Host pids whose command line carries *marker*, bwrap's own excepted."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm", encoding="utf-8") as f:
                comm = f.read().strip()
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if comm != "bwrap" and marker.encode() in argv:
            found.append(int(entry))
    return found


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_a_timeout_kills_what_the_workload_started_in_the_background(
        preset, backend_cls, workspace):
    """Before, a timeout killed bwrap and, through --die-with-parent, its
    child: a process the workload had put in the background lived on, outside
    any sandbox's lifetime. Now the child is the namespace's init."""
    marker = f"nazelo-bg-{uuid.uuid4().hex}"
    sleeper = f"python3 -c 'import time; time.sleep(300)' {marker}"
    out: dict = {}
    run = threading.Thread(target=lambda: out.setdefault("result", _backend(
        preset, backend_cls, workspace).execute(ExecutionRequest(
            command=["sh", "-c", f"{sleeper} & exec {sleeper}"], timeout=8))))
    run.start()
    deadline = time.monotonic() + 30
    while len(_marked(marker)) < 2 and run.is_alive() and time.monotonic() < deadline:
        time.sleep(0.1)
    started = _marked(marker)
    run.join(60)
    result = out["result"]
    # The control: both were running, seen from the host.
    assert len(started) == 2, (started, result.stderr)
    assert result.reason is not None and result.reason.name == "TIMEOUT", result
    deadline = time.monotonic() + 10
    while _marked(marker) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _marked(marker) == [], "a process of the timed-out workload survived it"


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
@pytest.mark.parametrize("script, status", [("exit 7", 7), ("kill -TERM $$", 143)],
                         ids=["exit-7", "sigterm"])
def test_the_exit_status_still_comes_back(preset, backend_cls, workspace, script, status):
    result = _backend(preset, backend_cls, workspace).execute(
        ExecutionRequest(command=["sh", "-c", script], timeout=60))
    assert result.exit_code == status, (result.exit_code, result.stderr)


# Forks once: the supervisor must see it, record it and answer EPERM.
_FORK = (
    "import os\n"
    "try:\n"
    "    os.fork(); print('fork', 'allowed')\n"
    "except OSError as e:\n"
    "    print('fork', e.errno)\n"
)


def test_the_spawn_supervisor_still_observes_in_the_pid_namespace(workspace):
    """Without egress, so without a launch gate: the one below has one."""
    rec = _Rec()
    result = _backend(SandboxProfile.for_dev, TrustLevel1Backend, workspace, rec=rec,
                      capabilities=("proc:observe-spawn",), without=("egress",)).execute(
        ExecutionRequest(command=["python3", "-c", _FORK], timeout=60))
    assert result.exit_code == 0, result.stderr
    assert _lines(result.stdout)["fork"] == "1", result.stdout      # EPERM
    blocked = [d for e, d in rec.events if e == "sandbox.process.blocked"]
    assert blocked and blocked[0]["denials"], rec.events
    denial = blocked[0]["denials"][0]
    assert denial["syscall"] in ("clone", "clone3", "fork") and denial["action"] == "denied"
    # The pid it records is the namespace's: the workload is a child of the
    # supervisor, both a few processes after bwrap's init.
    assert 1 < int(denial["pid"]) < 100, denial


# Says who it is, then forks once, as _FORK does.
_FORK_AS = "import os\nprint('me', os.getpid())\n" + _FORK


def test_with_egress_only_the_workloads_spawns_are_observed(workspace):
    """With egress the workload waits behind the launch gate, whose shell
    polls with `sleep`. That is naZelo's helper, not the workload: the
    supervisor starts after the gate opens, so the gate's `sleep` is neither
    refused nor recorded, and what the workload forks still is."""
    rec = _Rec()
    result = _backend(SandboxProfile.for_dev, TrustLevel1Backend, workspace, rec=rec,
                      capabilities=("proc:observe-spawn",)).execute(
        ExecutionRequest(command=["python3", "-c", _FORK_AS], timeout=60))
    assert result.exit_code == 0, result.stderr
    gated = next(d for e, d in rec.events if e == "sandbox.create")
    assert gated["network_isolated"] is False, gated      # the gate was there
    seen = _lines(result.stdout)
    assert seen["fork"] == "1", result.stdout             # EPERM, still
    # The gate's shell never failed to start its `sleep`.
    assert "fork" not in result.stderr.lower(), result.stderr
    blocked = [d for e, d in rec.events if e == "sandbox.process.blocked"]
    assert blocked, [e for e, _ in rec.events]
    denials = blocked[0]["denials"]
    # One fork, one denial, and it is the workload's: none of the gate's.
    assert len(denials) == 1, denials
    assert denials[0]["pid"] == int(seen["me"]), (denials, seen)
    assert denials[0]["syscall"] in ("clone", "clone3", "fork"), denials


def test_with_egress_a_workload_that_may_not_spawn_still_runs(workspace):
    """proc:no-spawn holds everything bwrap starts, the gate's shell too: its
    `sleep` failed and the workload never ran. The gate then waits on a FIFO,
    without a process, and the workload's own fork is still refused."""
    rec = _Rec()
    result = _backend(SandboxProfile.for_dev, TrustLevel1Backend, workspace, rec=rec,
                      capabilities=("proc:no-spawn",)).execute(
        ExecutionRequest(command=["python3", "-c", _FORK_AS], timeout=60))
    assert result.exit_code == 0, result.stderr
    assert next(d for e, d in rec.events
                if e == "sandbox.create")["network_isolated"] is False
    assert _lines(result.stdout)["fork"] == "1", result.stdout     # EPERM
    assert "fork" not in result.stderr.lower(), result.stderr

# --- 3. nested user namespaces, blocked unless granted --------------------------------

# Makes a user namespace twice: the unshare(1) a script would run, and the
# system call itself (clone(CLONE_NEWUSER) is the same check in the kernel).
_NEST = (
    "import os, subprocess\n"
    "r = subprocess.run(['unshare', '-U', 'true'], capture_output=True, text=True)\n"
    "print('unshare', r.returncode)\n"
    "try:\n"
    "    os.unshare(os.CLONE_NEWUSER); print('syscall', 'made')\n"
    "except OSError as e:\n"
    "    print('syscall', e.errno)\n"
)


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_by_default_the_workload_cannot_make_a_user_namespace(preset, backend_cls,
                                                             workspace):
    rec = _Rec()
    result = _backend(preset, backend_cls, workspace, rec=rec).execute(
        ExecutionRequest(command=["python3", "-c", _NEST], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["unshare"] != "0", (seen, result.stderr)
    # As root, the seccomp program's EPERM (bwrap's --disable-userns cannot
    # set the sandbox's limit there); without root, that limit's ENOSPC.
    assert seen["syscall"] == ("1" if workload_identity() is not None else "28"), seen
    created = next(d for e, d in rec.events if e == "sandbox.create")
    assert created["nested_userns"] is False, created


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_with_the_grant_it_can_and_the_run_says_so(preset, backend_cls, workspace):
    rec = _Rec()
    result = _backend(preset, backend_cls, workspace, rec=rec,
                      capabilities=(backends.NESTED_USERNS,)).execute(
        ExecutionRequest(command=["python3", "-c", _NEST], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["unshare"] == "0", (seen, result.stderr)
    assert seen["syscall"] == "made", seen
    created = next(d for e, d in rec.events if e == "sandbox.create")
    assert created["nested_userns"] is True, created
    assert backends.NESTED_USERNS in created["capabilities"], created

