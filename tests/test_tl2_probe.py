"""TL2 says it is available exactly when its run would get its limits.

``TrustLevel2Backend.is_available`` checked bwrap only, while ``execute``
refuses without a cgroup holding CPU and memory limits: on a host with no
cgroup delegation — a hosted CI runner, an unprivileged container, a
developer's WSL — TL2 said "available" and then refused every run, and a
caller choosing a trust level by it had no way to step down cleanly.

The probe answers by trying: the same ``setup_limited_cgroup`` steps, a child
joining through ``cgroup.procs``, then removal. Here it runs against a model of
the kernel's rules (each case both ways, and against the real setup), and once
against this host's real cgroup tree.
"""

from __future__ import annotations

import errno
import os
import platform
import shutil
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path

import pytest

from nazelo import backends
from nazelo.backends import (
    GVisorExecutionBackend,
    Probe,
    TrustLevel2Backend,
    probe_cgroup_limits,
    probe_tl2,
)
from nazelo.tokens import SandboxProfile, TrustLevel

#: The real ones: an unprivileged run's fixture stands them in for the others.
_REAL_TRIAL = backends._cgroup_trial
_REAL_SETUP = backends.setup_limited_cgroup


@pytest.fixture(autouse=True)
def _the_real_trial(monkeypatch):
    monkeypatch.setattr(backends, "_cgroup_trial", _REAL_TRIAL)


# --- a model of the kernel's cgroup v2 rules ---------------------------------

_REAL_MKDIR, _REAL_RMDIR, _REAL_WRITE = Path.mkdir, Path.rmdir, Path.write_text


class FakeCgroupFS:
    """cgroup v2 as the kernel answers, over a tmp directory.

    ``top`` stands for an ancestor and ``root`` (``top/deleg``) for the
    cgroup the probe is pointed at. What the kernel does on its own is done
    here: a new cgroup gets its interface files, ``cpu.max``/``memory.max``/``pids.max``
    only for controllers its parent enables; a missing interface file cannot
    be created; ``cgroup.max.descendants`` and ``cgroup.max.depth`` hold on
    every ancestor; a populated cgroup cannot be removed; a process joins only
    when ``cgroup.procs`` of the common ancestor lets it.
    """

    def __init__(self, tmp_path: Path, monkeypatch, *, writable: bool = True,
                 delegated=("cpu", "memory", "pids"), procs_ok: bool = True,
                 limits: dict | None = None):
        self.top = tmp_path / "cgroupfs"
        self.root = self.top / "deleg"
        self.procs_ok = procs_ok
        self.joined: list[Path] = []
        _REAL_MKDIR(self.top)
        self._interface_files(self.top, ("cpu", "memory", "pids"))
        _REAL_WRITE(self.top / "cgroup.subtree_control", "cpu memory pids")
        _REAL_MKDIR(self.root)
        self._interface_files(self.root, ("cpu", "memory", "pids"))
        _REAL_WRITE(self.root / "cgroup.subtree_control", " ".join(delegated))
        for (where, name), value in (limits or {}).items():
            _REAL_WRITE(getattr(self, where) / name, value)
        self.writable = {self.root} if writable else set()
        self._before = self._dirs()

        # Functions, not bound methods: a Path is what they must bind to.
        monkeypatch.setattr(Path, "mkdir", lambda p, *a, **k: self._mkdir(p, *a, **k))
        monkeypatch.setattr(Path, "rmdir", lambda p: self._rmdir(p))
        monkeypatch.setattr(Path, "write_text",
                            lambda p, *a, **k: self._write_text(p, *a, **k))
        monkeypatch.setattr(backends, "_join_probe_child", self.join)

    # -- what the probe and setup_limited_cgroup touch -----------------------

    def _under(self, path: Path) -> bool:
        return path != self.top and self.top in path.parents

    def _mkdir(self, path, mode=0o777, parents=False, exist_ok=False):
        path = Path(path)
        if not self._under(path) or (exist_ok and path.is_dir()):
            return _REAL_MKDIR(path, mode, parents, exist_ok)
        parent = path.parent
        if parent not in self.writable:
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        for ancestor in (parent, *parent.parents):
            if ancestor != self.top and not self._under(ancestor):
                break
            depth = len(path.relative_to(ancestor).parts)
            if (self._limit(ancestor, "cgroup.max.descendants") <= self._descendants(ancestor)
                    or self._limit(ancestor, "cgroup.max.depth") < depth):
                raise OSError(errno.EAGAIN, "Resource temporarily unavailable", str(path))
        _REAL_MKDIR(path, mode)
        enabled = (parent / "cgroup.subtree_control").read_text(encoding="utf-8").split()
        self._interface_files(path, enabled)

    def _write_text(self, path, data, encoding=None, errors=None, newline=None):
        path = Path(path)
        if self._under(path) and not path.exists():
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return _REAL_WRITE(path, data, encoding, errors, newline)

    def _rmdir(self, path):
        path = Path(path)
        if not self._under(path) or not path.is_dir():
            return _REAL_RMDIR(path)
        if (path / "cgroup.procs").read_text(encoding="utf-8").strip() or any(
                p.is_dir() for p in path.iterdir()):
            raise OSError(errno.EBUSY, "Device or resource busy", str(path))
        for f in path.iterdir():
            f.unlink()
        return _REAL_RMDIR(path)

    def join(self, procs_file: Path):
        """A child of this process writes its pid, then exits (and leaves)."""
        if not procs_file.exists():
            return f"FileNotFoundError: [Errno {errno.ENOENT}] No such file"
        if not self.procs_ok:
            return f"PermissionError: [Errno {errno.EACCES}] Permission denied"
        self.joined.append(procs_file.parent)
        return None

    # -- helpers ---------------------------------------------------------------

    @staticmethod
    def _interface_files(path: Path, enabled) -> None:
        files = {"cgroup.procs": "", "cgroup.subtree_control": "",
                 "cgroup.max.descendants": "max", "cgroup.max.depth": "max"}
        if "cpu" in enabled:
            files["cpu.max"] = "max 100000"
        if "memory" in enabled:
            files["memory.max"] = "max"
        if "pids" in enabled:
            files["pids.max"] = "max"
        for name, value in files.items():
            _REAL_WRITE(path / name, value)

    @staticmethod
    def _limit(cgroup: Path, name: str) -> float:
        value = (cgroup / name).read_text(encoding="utf-8").strip()
        return float("inf") if value == "max" else int(value)

    @staticmethod
    def _descendants(cgroup: Path) -> int:
        return sum(len(dirs) for _w, dirs, _f in os.walk(cgroup))

    def _dirs(self) -> set:
        return {Path(w) for w, _d, _f in os.walk(self.top)}

    def leftovers(self) -> set:
        return self._dirs() - self._before

    def looks_delegated(self) -> bool:
        """The read-only test the earlier probe had: a writable root with ``cpu`` and
        ``memory`` in its ``cgroup.subtree_control``."""
        enabled = (self.root / "cgroup.subtree_control").read_text(encoding="utf-8").split()
        return self.root in self.writable and {"cpu", "memory"} <= set(enabled)

    def tl2_would_run(self) -> bool:
        """What TL2's own run gets: setup_limited_cgroup, then the join."""
        path, why = _REAL_SETUP("nazelo", "sb", cgroup_root=self.root)
        try:
            return why is None and self.join(path / "cgroup.procs") is None
        finally:
            if path is not None:
                backends.cleanup_cgroup(path)


# --- each case, both ways ----------------------------------------------------

CASES = {
    "full delegation": ({}, True, None),
    "root not writable": ({"writable": False}, False, "is not delegated to uid"),
    "cpu not delegated": ({"delegated": ("memory",)}, False,
                          "cpu not enabled in"),
    "memory not delegated": ({"delegated": ("cpu",)}, False,
                             "memory not enabled in"),
    "max.descendants=0 on the root": (
        {"limits": {("root", "cgroup.max.descendants"): "0"}}, False,
        "cgroup.max.descendants or cgroup.max.depth"),
    "max.descendants reached on an ancestor": (
        {"limits": {("top", "cgroup.max.descendants"): "1"}}, False,
        "cgroup.max.descendants or cgroup.max.depth"),
    "max.depth reached on the root": (
        {"limits": {("root", "cgroup.max.depth"): "0"}}, False,
        "cgroup.max.descendants or cgroup.max.depth"),
    "max.depth reached on an ancestor": (
        {"limits": {("top", "cgroup.max.depth"): "1"}}, False,
        "cgroup.max.descendants or cgroup.max.depth"),
    "cgroup.procs refused": ({"procs_ok": False}, False, "common ancestor"),
}


@pytest.mark.parametrize("case", list(CASES), ids=list(CASES))
def test_the_probe_says_what_tl2_would_get(case, tmp_path, monkeypatch):
    options, expected, reason = CASES[case]
    fs = FakeCgroupFS(tmp_path, monkeypatch, **options)

    probe = probe_cgroup_limits(cgroup_root=fs.root)

    assert probe.ok is expected, probe.reason
    assert fs.tl2_would_run() is expected          # the run agrees with it
    if reason is None:
        assert probe.reason == ""
        assert fs.joined[0].name.startswith("nazelo-probe-")   # it did join
    else:
        assert reason in probe.reason, probe.reason
    assert fs.leftovers() == set()                  # nothing left, either way


@pytest.mark.parametrize("case", [
    "max.descendants reached on an ancestor", "max.depth reached on an ancestor",
    "cgroup.procs refused",
])
def test_a_tree_that_looks_delegated_can_still_refuse(case, tmp_path, monkeypatch):
    # The read-only test passes and the run would be refused: the reason the
    # probe tries instead of reading.
    fs = FakeCgroupFS(tmp_path, monkeypatch, **CASES[case][0])
    assert fs.looks_delegated()
    assert probe_cgroup_limits(cgroup_root=fs.root).ok is False
    assert fs.tl2_would_run() is False


def test_no_cgroup_filesystem(tmp_path):
    probe = probe_cgroup_limits(cgroup_root=tmp_path / "absent")
    assert probe == Probe(False, f"no cgroup v2 filesystem at {tmp_path / 'absent'}")


def test_the_probe_writes_the_profiles_limits(tmp_path, monkeypatch):
    fs = FakeCgroupFS(tmp_path, monkeypatch)
    written = {}
    real_write = Path.write_text

    def spy(path, data, *a, **k):
        if Path(path).name in ("cpu.max", "memory.max"):
            written[Path(path).name] = data
        return real_write(path, data, *a, **k)

    monkeypatch.setattr(Path, "write_text", spy)
    assert probe_cgroup_limits(cgroup_root=fs.root, memory_max_bytes=64 << 20,
                               cpu_millicores=250).ok
    assert written == {"cpu.max": "25000 100000", "memory.max": str(64 << 20)}


# --- nothing is left, whatever happens ----------------------------------------


def test_a_probe_cgroup_that_will_not_go_is_a_failure(tmp_path, monkeypatch):
    fs = FakeCgroupFS(tmp_path, monkeypatch)
    real_cleanup = backends.cleanup_cgroup
    monkeypatch.setattr(backends, "cleanup_cgroup", lambda path, timeout=2.0: False)
    probe = probe_cgroup_limits(cgroup_root=fs.root)
    assert probe.ok is False and "could not be removed" in probe.reason
    for path in fs.leftovers():
        real_cleanup(path)


def test_an_interrupted_probe_still_removes_its_cgroup(tmp_path, monkeypatch):
    fs = FakeCgroupFS(tmp_path, monkeypatch)

    def interrupted(procs_file):
        raise KeyboardInterrupt

    monkeypatch.setattr(backends, "_join_probe_child", interrupted)
    with pytest.raises(KeyboardInterrupt):
        probe_cgroup_limits(cgroup_root=fs.root)
    assert fs.leftovers() == set()


def test_what_a_killed_probe_left_is_swept(tmp_path, monkeypatch):
    fs = FakeCgroupFS(tmp_path, monkeypatch)
    nsino, me, start = backends._probe_maker()
    dead = subprocess.Popen([sys.executable, "-c", ""])
    dead.wait()
    stale = fs.root / f"nazelo-probe-{nsino}-{dead.pid}-{start}-{'a' * 32}"
    reused = fs.root / f"nazelo-probe-{nsino}-{me}-{start + 1}-{'b' * 32}"
    live = fs.root / backends._probe_cgroup_name("nazelo")
    foreign = fs.root / f"nazelo-probe-{nsino + 1}-{dead.pid}-{start}-{'c' * 32}"
    unknown = fs.root / f"nazelo-probe-0-0-0-{'d' * 32}"
    odd = [fs.root / f"nazelo-probe-{nsino}-{dead.pid}-{start}-{'e' * 31}",
           fs.root / f"nazelo-probe-{nsino}-{dead.pid}-{start}-{'f' * 32}-x",
           fs.root / f"nazelo-probe-{nsino}-{dead.pid}-{start}-{'A' * 32}"]
    for path in (stale, reused, live, foreign, unknown, *odd):
        path.mkdir()

    assert probe_cgroup_limits(cgroup_root=fs.root).ok
    assert not stale.exists() and not reused.exists()
    assert live.exists()                         # a trial in flight is not touched
    assert foreign.exists() and unknown.exists()   # unprovable: never removed
    assert all(p.exists() for p in odd)          # not the probe's name


#: A new pid namespace with its own /proc. Root needs no user namespace, and
#: one would hide from it every file of another owner (this interpreter's).
_UNSHARE_PIDNS = ["unshare", "-pf", "--mount-proc"] if os.geteuid() == 0 \
    else ["unshare", "-Urpf", "--mount-proc"]


def _unshare_pidns_works() -> bool:
    if not shutil.which("unshare"):
        return False
    done = subprocess.run([*_UNSHARE_PIDNS, "true"], capture_output=True, timeout=30)
    return done.returncode == 0


@pytest.mark.skipif(platform.system() != "Linux" or not _unshare_pidns_works(),
                    reason="needs unprivileged pid namespaces (unshare -Urpf)")
def test_a_probe_in_another_pid_namespace_is_never_swept(tmp_path):
    """Its pid means nothing here: alive, it must not lose its cgroup; gone,
    nothing here can prove it, so its cgroup stays too."""
    src = Path(backends.__file__).resolve().parents[1]
    code = textwrap.dedent(f"""
        import os, sys
        from pathlib import Path
        sys.path.insert(0, {str(src)!r})
        from nazelo import backends
        name = backends._probe_cgroup_name("nazelo")
        (Path({str(tmp_path)!r}) / name).mkdir()
        print(os.getpid(), name, flush=True)
        sys.stdin.read()
    """)
    inside = subprocess.Popen(
        [*_UNSHARE_PIDNS, sys.executable, "-I", "-B", "-c", code],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        pid, name = inside.stdout.readline().split()
        probe_dir = tmp_path / name
        assert probe_dir.is_dir()
        nsino = backends._probe_maker()[0]
        assert not name.startswith(f"nazelo-probe-{nsino}-")    # another namespace
        backends._sweep_probe_cgroups(tmp_path, "nazelo")
        assert probe_dir.is_dir(), f"a live probe (pid {pid} in its namespace) lost it"
    finally:
        inside.stdin.close()
        inside.wait(timeout=30)
    backends._sweep_probe_cgroups(tmp_path, "nazelo")
    assert probe_dir.is_dir()                    # its maker is gone; unprovable here
    probe_dir.rmdir()


# --- cached as the bwrap probe is ----------------------------------------------


def test_a_pass_is_kept_and_a_failure_measured_again(tmp_path, monkeypatch):
    answers = [Probe(False, "busy"), Probe(True), Probe(False, "revoked")]
    calls = []

    def trial(*args):
        calls.append(args)
        return answers[len(calls) - 1]

    monkeypatch.setattr(backends, "_cgroup_trial", trial)
    assert probe_cgroup_limits(cgroup_root=tmp_path).ok is False
    assert probe_cgroup_limits(cgroup_root=tmp_path).ok is True
    assert probe_cgroup_limits(cgroup_root=tmp_path).ok is True     # kept
    assert len(calls) == 2
    assert probe_cgroup_limits(cgroup_root=tmp_path, refresh=True) == Probe(False, "revoked")
    assert len(calls) == 3
    # Other limits are another question.
    monkeypatch.setattr(backends, "_cgroup_trial", lambda *a: Probe(True))
    assert probe_cgroup_limits(cgroup_root=tmp_path, cpu_millicores=500).ok


# --- the real child ------------------------------------------------------------


@pytest.mark.skipif(platform.system() != "Linux", reason="posix_spawn of the probe child")
def test_the_probe_child_writes_its_own_pid(tmp_path):
    procs = tmp_path / "cgroup.procs"
    assert backends._join_probe_child(procs) is None
    pid = int(procs.read_text(encoding="utf-8"))
    assert pid != os.getpid()
    refused = backends._join_probe_child(tmp_path / "no-such-dir" / "cgroup.procs")
    assert "No such file or directory" in refused


# --- the backends answer by it -------------------------------------------------


def _profile(level=TrustLevel.CONTAINED, **limits):
    return SandboxProfile(trust_level=level, capabilities=frozenset({"exec"}),
                          ttl_seconds=60, owner="test", **limits)


def test_tl2_is_unavailable_when_its_limits_would_be_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(backends.platform, "system", lambda: "Linux")
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    seen = []

    def trial(root, prefix, memory, cpu):
        seen.append((root, prefix, memory, cpu))
        return Probe(False, "cannot create /sys/fs/cgroup/x: not delegated")

    monkeypatch.setattr(backends, "_cgroup_trial", trial)
    backend = TrustLevel2Backend(workspace_path=tmp_path, cgroup_prefix="nz",
                                 profile=_profile(memory_max_bytes=1 << 28,
                                                  cpu_millicores=500))
    assert backend.is_available() is False
    assert backend.probe() == Probe(False, "cannot create /sys/fs/cgroup/x: not delegated")
    assert seen[0] == (Path("/sys/fs/cgroup"), "nz", 1 << 28, 500)

    monkeypatch.setattr(backends, "_cgroup_trial", lambda *a: Probe(True))
    assert backend.is_available() is True


def test_tl2_without_bwrap_does_not_try_a_cgroup(tmp_path, monkeypatch):
    monkeypatch.setattr(backends.platform, "system", lambda: "Linux")
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (False, "no bwrap"))
    monkeypatch.setattr(backends, "_cgroup_trial", lambda *a: pytest.fail("tried"))
    assert probe_tl2() == Probe(False, "no bwrap")


def test_tl2_off_linux(monkeypatch):
    monkeypatch.setattr(backends.platform, "system", lambda: "Darwin")
    assert probe_tl2() == Probe(False, "TL2 needs Linux")


def test_tl3_with_limits_needs_the_same_cgroup(tmp_path, monkeypatch):
    monkeypatch.setattr(backends.platform, "system", lambda: "Linux")
    monkeypatch.setattr(backends.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(backends, "_cgroup_trial", lambda *a: Probe(False, "refused"))
    limited = GVisorExecutionBackend(
        workspace_path=tmp_path, profile=_profile(TrustLevel.ISOLATED, memory_max_bytes=1 << 28))
    unlimited = GVisorExecutionBackend(
        workspace_path=tmp_path, profile=_profile(TrustLevel.ISOLATED))
    assert limited.is_available() is False
    assert unlimited.is_available() is True      # it makes no cgroup


def test_the_probe_is_public():
    from nazelo import sandbox_api

    assert sandbox_api.probe_tl2 is probe_tl2
    assert sandbox_api.probe_cgroup_limits is probe_cgroup_limits
    assert sandbox_api.Probe is Probe


# --- in a fresh interpreter: no conftest, no stand-in, the real probe ---------


def _fresh(code: str) -> str:
    """Run *code* in a new interpreter on this checkout and return its stdout;
    a failure there fails here, with what it printed."""
    src = str(Path(backends.__file__).resolve().parents[1])
    env = {**os.environ, "PYTHONPATH": src, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", textwrap.dedent(code)],
                          capture_output=True, text=True, timeout=120, env=env)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


linux_only = pytest.mark.skipif(platform.system() != "Linux", reason="Linux probe")
root_only = pytest.mark.skipif(
    platform.system() != "Linux" or os.geteuid() != 0
    or not Path("/sys/fs/cgroup/cgroup.controllers").exists(),
    reason="needs root and a cgroup v2 host")


@linux_only
def test_a_refused_spawn_leaks_no_descriptor():
    out = _fresh("""
        import os, tempfile
        from pathlib import Path
        from nazelo import backends

        def refuse(*a, **k):
            raise OSError(12, "Cannot allocate memory")

        backends.os.posix_spawn = refuse
        before = len(os.listdir("/proc/self/fd"))
        with tempfile.TemporaryDirectory() as d:
            answers = [backends._join_probe_child(Path(d) / "cgroup.procs") for _ in range(5)]
        after = len(os.listdir("/proc/self/fd"))
        assert after == before, (before, after)
        assert "could not be started" in answers[0], answers
        print("ok")
    """)
    assert out.strip() == "ok"


_INTERRUPTED = """
    import os, signal, threading
    from pathlib import Path
    from nazelo import backends

    if {ignore_sigchld}:
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    real_spawn, pids = os.posix_spawn, []

    def spy(*a, **k):
        pids.append(real_spawn(*a, **k))
        return pids[-1]

    backends.os.posix_spawn = spy
    threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGINT)).start()
    try:
        backends._spawn_probe([backends.sys.executable, "-c", "import time; time.sleep(60)"])
        raise SystemExit("not interrupted")
    except KeyboardInterrupt:
        pass
    (pid,) = pids
    assert not Path(f"/proc/{{pid}}").exists(), "the child outlived the interrupt"
    try:
        os.waitpid(pid, os.WNOHANG)
        raise SystemExit("the child was not reaped")
    except ChildProcessError:
        pass
    print("killed and reaped")
"""


@linux_only
@pytest.mark.parametrize("ignore_sigchld", [False, True], ids=["default", "sigchld-ignored"])
def test_an_interrupt_in_the_wait_kills_and_reaps_the_child(ignore_sigchld):
    assert _fresh(_INTERRUPTED.format(ignore_sigchld=ignore_sigchld)).strip() \
        == "killed and reaped"


#: For a fresh process: no pidfds, as on a kernel older than 5.3.
_NO_PIDFD = """
    import errno, os, signal, sys, threading, time
    from pathlib import Path
    from nazelo import backends

    def no_pidfd(*a, **k):
        raise OSError(errno.ENOSYS, "Function not implemented")

    backends.os.pidfd_open = no_pidfd
    real_kill, real_spawn = os.kill, os.posix_spawn
    kills, pids = [], []
    backends.os.kill = lambda pid, sig: kills.append(pid) or real_kill(pid, sig)

    def spawn(*a, **k):
        pids.append(real_spawn(*a, **k))
        return pids[-1]

    backends.os.posix_spawn = spawn
"""


@linux_only
def test_without_pidfd_and_with_sigchld_ignored_no_child_is_started():
    """The kernel reaps such children itself: a pid could be signalled after
    it went to another process, so there is no child to supervise at all."""
    out = _fresh(_NO_PIDFD + """
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    joined = backends._join_probe_child(Path("/nonexistent/cgroup.procs"))
    usable, why = backends.fs_launcher_status()
    assert pids == [] and kills == [], (pids, kills)
    assert "cannot supervise a child safely" in joined, joined
    assert "no pidfd and SIGCHLD ignored" in joined, joined
    assert usable is False and "cannot supervise" in why, why
    print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
@pytest.mark.skipif(platform.machine() not in backends._GENERIC_SIGACTION,
                    reason="sigaction layout read only on known machines")
def test_without_pidfd_sa_nocldwait_is_refused_too():
    out = _fresh(_NO_PIDFD + """
    import ctypes

    class SigAction(ctypes.Structure):
        _fields_ = [("handler", ctypes.c_void_p), ("mask", ctypes.c_ubyte * 128),
                    ("flags", ctypes.c_int), ("restorer", ctypes.c_void_p)]

    assert backends._children_not_reserved() is None
    act = SigAction(handler=0, flags=0x2)              # SIG_DFL, SA_NOCLDWAIT
    assert ctypes.CDLL(None).sigaction(int(signal.SIGCHLD), ctypes.byref(act), None) == 0
    assert backends._children_not_reserved() == "SIGCHLD set SA_NOCLDWAIT"
    try:
        backends._spawn_probe([sys.executable, "-c", ""])
        raise SystemExit("started")
    except backends._Unsupervisable as exc:
        assert "SA_NOCLDWAIT" in str(exc)
    assert pids == []
    print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
def test_without_pidfd_only_a_reserved_pid_is_signalled():
    """Ours and unreaped: killed by pid. Reaped by another collector: its
    number may be anyone's now, and nothing is sent to it."""
    out = _fresh(_NO_PIDFD + """
    backends._FS_PROBE_TIMEOUT_S = 1.0
    done = backends._spawn_probe([sys.executable, "-c", "import time; time.sleep(30)"])
    assert done.timed_out and kills == [pids[0]], (kills, pids)
    assert not Path(f"/proc/{pids[0]}").exists()

    kills.clear(); pids.clear()
    def spawn_reaped_elsewhere(*a, **k):
        pid = real_spawn(*a, **k)
        pids.append(pid)
        threading.Thread(target=os.waitpid, args=(pid, 0), daemon=True).start()
        return pid

    backends.os.posix_spawn = spawn_reaped_elsewhere
    # The child exits at once; its own child keeps the pipes past the budget.
    backends._spawn_probe([sys.executable, "-c",
                           "import os, time\\nif os.fork() == 0: time.sleep(3)"])
    assert pids[0] not in kills, (kills, pids)
    print("ok")
    """)
    assert out.strip() == "ok"


@pytest.mark.skipif(platform.system() != "Linux" or not _unshare_pidns_works(),
                    reason="needs a private pid namespace (unshare)")
def test_a_pid_reused_before_the_hold_is_taken_is_never_signalled(tmp_path):
    """SIGCHLD ignored: a child that dies before its pidfd is opened is reaped
    by the kernel, and its number can go to the next process. Here it does,
    for real — in a pid namespace of the test's own, ns_last_pid set so that
    a ``sleep 30`` gets it. The probe must not kill that sleep."""
    src = Path(backends.__file__).resolve().parents[1]
    code = textwrap.dedent(f"""
        import os, signal, subprocess, sys, time
        from pathlib import Path
        sys.path.insert(0, {str(src)!r})
        from nazelo import backends

        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        real_open, taken = os.pidfd_open, []

        def pidfd_open(pid, *a):
            if pid != os.getpid():
                os.kill(pid, signal.SIGKILL)          # the child dies first
                while Path(f"/proc/{{pid}}").exists():
                    time.sleep(0.005)
                Path("/proc/sys/kernel/ns_last_pid").write_text(str(pid - 1))
                taken.append(subprocess.Popen(["/bin/sleep", "30"]).pid)
                assert taken == [pid], (taken, pid)
            return real_open(pid, *a)

        backends.os.pidfd_open = pidfd_open
        backends._FS_PROBE_TIMEOUT_S = 2.0
        try:
            backends._spawn_probe(["/bin/sleep", "5"])
            raise SystemExit("not refused")
        except backends._Unsupervisable as exc:
            assert "cannot be shown to be the probe's child" in str(exc), exc
            assert "could not be confirmed stopped" not in str(exc), exc
        state = Path(f"/proc/{{taken[0]}}/stat").read_text().rsplit(")", 1)[1].split()[0]
        assert state != "Z", "the process that got the pid was killed"
        os.kill(taken[0], signal.SIGKILL)
        print("ok")
    """)
    done = subprocess.run([*_UNSHARE_PIDNS, sys.executable, "-I", "-B", "-c", code],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0 and done.stdout.strip() == "ok", done.stdout + done.stderr


@linux_only
def test_a_hold_lost_before_go_runs_nothing_and_signals_nothing(tmp_path):
    """No pidfd for the child (out of descriptors) and SIGCHLD ignored: no
    go, so the child leaves without running its command; nothing is sent."""
    marker = tmp_path / "ran"
    out = _fresh(f"""
        import errno, os, signal, sys, time
        from pathlib import Path
        from nazelo import backends

        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        real_open, real_spawn = os.pidfd_open, os.posix_spawn
        sent, pids = [], []

        def pidfd_open(pid, *a):
            if pid != os.getpid():
                raise OSError(errno.EMFILE, "Too many open files")
            return real_open(pid, *a)

        backends.os.pidfd_open = pidfd_open
        backends.os.kill = lambda *a: sent.append(a)
        backends.signal.pidfd_send_signal = lambda *a: sent.append(a)
        backends.os.posix_spawn = lambda *a, **k: pids.append(real_spawn(*a, **k)) or pids[-1]
        try:
            backends._spawn_probe([sys.executable, "-c", "open({str(marker)!r}, 'w')"])
            raise SystemExit("not refused")
        except backends._Unsupervisable as exc:
            assert "pidfd_open failed" in str(exc) and "SIGCHLD ignored" in str(exc), exc
        time.sleep(0.2)
        assert not Path(f"/proc/{{pids[0]}}").exists(), "the child outlived its release"
        assert sent == [], sent
        print("ok")
    """)
    assert out.strip() == "ok"
    assert not marker.exists(), "the released child ran its command"


@linux_only
def test_a_child_that_survives_its_kill_is_never_reported_killed(tmp_path):
    out = _fresh(f"""
        import os, signal, sys
        from pathlib import Path
        from nazelo import backends

        backends._FS_PROBE_TIMEOUT_S = 1.0
        backends._KILL_WAIT_S = 0.3
        real_spawn, pids = os.posix_spawn, []
        backends.os.posix_spawn = lambda *a, **k: pids.append(real_spawn(*a, **k)) or pids[-1]
        backends.signal.pidfd_send_signal = lambda *a: None     # the kill does nothing
        try:
            rc, why = backends._spawn_and_wait(["/bin/sleep", "30"])
            assert rc == -1 and "could not be confirmed stopped" in why, why
            assert "killed" not in why, why
            backends._PROBE_JOIN_CODE += "import time; time.sleep(30)\\n"
            refused = backends._join_probe_child(Path({str(tmp_path)!r}) / "procs")
            assert f"pid {{pids[1]}} could not be confirmed stopped" in refused, refused
        finally:
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except (ProcessLookupError, ChildProcessError):
                    pass
        print("ok")
    """)
    assert out.strip() == "ok"


#: For a fresh process: an interrupt right after the go has really been
#: written, once the child has had time to run.
_INTERRUPT_AFTER_GO = """
    import os, signal, sys, time
    from pathlib import Path
    from nazelo import backends

    real_write, real_spawn, pids = os.write, os.posix_spawn, []
    backends.os.posix_spawn = lambda *a, **k: pids.append(real_spawn(*a, **k)) or pids[-1]

    def write(fd, data):
        n = real_write(fd, data)
        if data == b"go":
            time.sleep(0.5)
            raise KeyboardInterrupt
        return n

    backends.os.write = write
"""


@linux_only
def test_an_interrupt_just_after_the_go_stops_the_child():
    out = _fresh(_INTERRUPT_AFTER_GO + """
    try:
        backends._spawn_probe(["/bin/sleep", "30"])
        raise SystemExit("not interrupted")
    except KeyboardInterrupt:
        pass
    assert not Path(f"/proc/{pids[0]}").exists(), "the child runs on"
    try:
        os.waitpid(pids[0], os.WNOHANG)
        raise SystemExit("not reaped")
    except ChildProcessError:
        pass
    print("ok")
    """)
    assert out.strip() == "ok"


@root_only
def test_an_interrupt_just_after_the_go_leaves_no_cgroup_on_this_host():
    out = _fresh(_INTERRUPT_AFTER_GO + """
    prefix = "nazelo-test-" + os.urandom(4).hex()
    backends._PROBE_JOIN_CODE += "import time; time.sleep(30)\\n"
    try:
        backends.probe_cgroup_limits(cgroup_prefix=prefix, refresh=True)
        raise SystemExit("not interrupted")
    except KeyboardInterrupt:
        pass
    left = list(Path("/sys/fs/cgroup").glob(prefix + "-*"))
    assert not left and not Path(f"/proc/{pids[0]}").exists(), (left, pids)
    print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
def test_an_interrupt_while_the_hold_is_checked_loses_no_descriptor():
    out = _fresh("""
        import os, time
        from pathlib import Path
        from nazelo import backends

        real_start, real_spawn, pids = backends._proc_start_time, os.posix_spawn, []
        backends.os.posix_spawn = lambda *a, **k: pids.append(real_spawn(*a, **k)) or pids[-1]

        def interrupted(pid, *a, **k):
            if str(pid) != "self":
                raise KeyboardInterrupt
            return real_start(pid, *a, **k)

        backends._proc_start_time = interrupted
        before = len(os.listdir("/proc/self/fd"))
        try:
            backends._spawn_probe(["/bin/sleep", "30"])
            raise SystemExit("not interrupted")
        except KeyboardInterrupt:
            pass
        assert len(os.listdir("/proc/self/fd")) == before, "the pidfd leaked"
        time.sleep(0.3)
        assert not Path(f"/proc/{pids[0]}").exists(), "released without a go, yet running"
        print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
def test_an_interrupt_another_thread_receives_loses_no_descriptor():
    """The mask is the main thread's only: a SIGINT to the process goes to an
    unmasked thread, and CPython raises it in the main thread anyway — here
    as the hold is handed back. The descriptor is in the caller's hold, not
    in a return value, so nothing leaks."""
    out = _fresh("""
        import gc, os, signal, threading, time
        from pathlib import Path
        from nazelo import backends

        threading.Thread(target=time.sleep, args=(10,), daemon=True).start()
        real_take, real_spawn, pids = backends._take_hold, os.posix_spawn, []
        backends.os.posix_spawn = lambda *a, **k: pids.append(real_spawn(*a, **k)) or pids[-1]

        def take_hold(*args):
            result = real_take(*args)
            os.kill(os.getpid(), signal.SIGINT)     # this thread blocks it
            until = time.monotonic() + 5
            while time.monotonic() < until:         # raised here, once received
                pass
            raise SystemExit("the interrupt never came")

        backends._take_hold = take_hold
        before = len(os.listdir("/proc/self/fd"))
        try:
            backends._spawn_probe(["/bin/sleep", "30"])
            raise SystemExit("not interrupted")
        except KeyboardInterrupt as exc:
            tb = exc.__traceback__
            while tb.tb_next:
                tb = tb.tb_next
            assert tb.tb_frame.f_code.co_name == "take_hold", tb.tb_frame.f_code.co_name
        gc.collect()
        assert len(os.listdir("/proc/self/fd")) == before, "the pidfd leaked"
        time.sleep(0.3)
        assert not Path(f"/proc/{pids[0]}").exists(), "released without a go, yet running"
        print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
def test_a_hold_dropped_with_its_descriptor_closes_it():
    out = _fresh("""
        import gc, os
        from nazelo import backends

        before = len(os.listdir("/proc/self/fd"))
        hold = backends._Hold()
        hold.keep(os.pidfd_open(os.getpid()))
        assert len(os.listdir("/proc/self/fd")) == before + 1
        del hold                                    # lost, not closed
        gc.collect()
        assert len(os.listdir("/proc/self/fd")) == before, "not closed when collected"
        kept = backends._Hold()
        kept.keep(os.pidfd_open(os.getpid()))
        kept.close()
        kept.close()                                # once only
        assert kept.fd is None and len(os.listdir("/proc/self/fd")) == before
        print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
def test_a_real_interrupt_waits_for_the_critical_section_to_end():
    out = _fresh("""
        import os, signal, time
        from nazelo import backends

        reached = []
        try:
            with backends._signals_held():
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(0.2)
                reached.append("end of the section")
            raise SystemExit("the interrupt was lost")
        except KeyboardInterrupt:
            pass
        assert reached == ["end of the section"], reached
        assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == set(), "mask not restored"
        print("ok")
    """)
    assert out.strip() == "ok"


@linux_only
@pytest.mark.parametrize("pidfd", [True, False], ids=["pidfd", "no-pidfd"])
def test_a_child_that_closes_its_output_and_stays_is_bounded_too(pidfd):
    out = _fresh(("" if pidfd else _NO_PIDFD) + """
    import os, sys, time
    from pathlib import Path
    from nazelo import backends

    backends._FS_PROBE_TIMEOUT_S = 0.5
    real = os.posix_spawn
    spawned = []
    backends.os.posix_spawn = lambda *a, **k: spawned.append(real(*a, **k)) or spawned[-1]
    started = time.monotonic()
    done = backends._spawn_probe(
        [sys.executable, "-c", "import os, time; os.close(1); os.close(2); time.sleep(30)"])
    took = time.monotonic() - started
    assert done.timed_out and took < 5, (done, took)
    assert not Path(f"/proc/{spawned[0]}").exists()
    try:
        os.waitpid(spawned[0], os.WNOHANG)
        raise SystemExit("not reaped")
    except ChildProcessError:
        pass
    print("ok")
    """)
    assert out.strip() == "ok"


# --- a sweep removes only what it can prove abandoned -------------------------


def _fake_proc(tmp_path, *, hidepid=None, stat=None, mounts=1):
    """A /proc of the test's: *stat* is pid 4242's stat line (``None``: no such
    process), *hidepid* the mount's option."""
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    options = "rw" + (f",hidepid={hidepid}" if hidepid is not None else "")
    lines = [f"{20 + i} 1 0:2{i} / {proc} rw,nosuid shared:1 - proc proc {options}"
             for i in range(mounts)]
    (proc / "self" / "mountinfo").write_text(
        "1 0 0:1 / / rw - ext4 /dev/sda rw\n" + "\n".join(lines) + "\n", encoding="utf-8")
    if stat is not None:
        (proc / "4242").mkdir()
        (proc / "4242" / "stat").write_text(stat, encoding="utf-8")
    return proc


def _stat_line(start: int) -> str:
    fields = ["S"] + ["0"] * 18 + [str(start)] + ["0"] * 10
    return f"4242 (py thon) {' '.join(fields)}\n"     # a name with a space


@pytest.mark.parametrize("hidepid,proved", [
    (None, True), ("0", True), ("off", True),
    ("1", False), ("2", False), ("invisible", False), ("noaccess", False),
], ids=lambda v: str(v))
def test_an_absence_proves_nothing_on_a_proc_that_hides_pids(tmp_path, hidepid, proved):
    proc = _fake_proc(tmp_path, hidepid=hidepid)
    assert backends._probe_maker_gone(4242, 7, proc) is proved


def test_a_reused_pid_is_proof_and_the_same_start_is_not(tmp_path):
    proc = _fake_proc(tmp_path, stat=_stat_line(7))
    assert backends._probe_maker_gone(4242, 7, proc) is False      # still running
    assert backends._probe_maker_gone(4242, 8, proc) is True       # another process


@pytest.mark.parametrize("trouble", ["refused", "malformed", "a directory"])
def test_a_maker_that_cannot_be_inspected_is_kept(tmp_path, monkeypatch, trouble):
    proc = _fake_proc(tmp_path, stat="garbage" if trouble == "malformed" else _stat_line(7))
    stat = proc / "4242" / "stat"
    if trouble == "a directory":
        stat.unlink()
        stat.mkdir()
    if trouble == "refused":
        real = Path.read_text

        def read_text(self, *a, **k):
            if self == stat:
                raise PermissionError(errno.EACCES, "Permission denied", str(self))
            return real(self, *a, **k)

        monkeypatch.setattr(Path, "read_text", read_text)
    assert backends._probe_maker_gone(4242, 8, proc) is False


def test_an_unreadable_mount_table_proves_no_absence(tmp_path):
    proc = _fake_proc(tmp_path)
    (proc / "self" / "mountinfo").unlink()
    assert backends._probe_maker_gone(4242, 7, proc) is False


def test_the_last_proc_mount_is_the_one_that_counts(tmp_path):
    proc = _fake_proc(tmp_path, mounts=2)
    info = proc / "self" / "mountinfo"
    lines = info.read_text(encoding="utf-8").splitlines()
    lines[-1] += ",hidepid=2"                     # mounted over the first one
    info.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert backends._probe_maker_gone(4242, 7, proc) is False


def test_a_live_maker_whose_stat_is_refused_keeps_its_cgroup(tmp_path, monkeypatch):
    cg = tmp_path / backends._probe_cgroup_name("nazelo")     # this live process
    cg.mkdir()
    blocked = Path(f"/proc/{os.getpid()}/stat")
    real = Path.read_text

    def read_text(self, *a, **k):
        if self == blocked:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", read_text)
    backends._sweep_probe_cgroups(tmp_path, "nazelo")
    assert cg.exists()


@linux_only
def test_this_hosts_proc_answers_for_itself():
    dead = subprocess.Popen([sys.executable, "-c", ""])
    dead.wait()
    _nsino, me, start = backends._probe_maker()
    assert backends._probe_maker_gone(me, start) is False
    assert backends._probe_maker_gone(dead.pid, start) is not backends._proc_hides_pids()


@linux_only
def test_with_sigchld_ignored_the_answer_comes_from_the_child():
    """The kernel reaps the child itself, so no exit status exists; the join
    and bwrap still answer, and the disposition is left as it was."""
    out = _fresh("""
        import signal, tempfile
        from pathlib import Path
        from nazelo import backends

        measured = backends.fs_launcher_status()
        backends._FS_LAUNCHER_WORKS = False
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        with tempfile.TemporaryDirectory() as d:
            procs = Path(d) / "cgroup.procs"
            joined = backends._join_probe_child(procs)
            assert joined is None, joined
            assert int(procs.read_text()) > 0
            refused = backends._join_probe_child(Path(d) / "absent" / "cgroup.procs")
            assert "No such file or directory" in refused, refused
        assert backends.fs_launcher_status() == measured, measured
        assert signal.getsignal(signal.SIGCHLD) is signal.SIG_IGN
        print("ok")
    """)
    assert out.strip() == "ok"


@root_only
def test_with_sigchld_ignored_root_still_gets_tl2_and_tl3():
    out = _fresh("""
        import signal, sys, uuid
        from nazelo import backends

        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        probe = backends.probe_cgroup_limits(memory_max_bytes=1 << 28, refresh=True)
        cg, why = backends.setup_limited_cgroup("nazelo", uuid.uuid4().hex)
        try:
            backends.launch_in_cgroup([sys.executable, "-c", ""], cg).wait()
        finally:
            backends.cleanup_cgroup(cg)
        assert why is None and probe.ok, probe
        print("ok")
    """)
    assert out.strip() == "ok"


@root_only
def test_an_interrupted_trial_leaves_no_cgroup_on_this_host():
    out = _fresh("""
        import os, signal, threading
        from pathlib import Path
        from nazelo import backends

        prefix = "nazelo-test-" + os.urandom(4).hex()
        backends._PROBE_JOIN_CODE += "import time; time.sleep(60)\\n"
        threading.Timer(1.5, os.kill, (os.getpid(), signal.SIGINT)).start()
        try:
            backends.probe_cgroup_limits(cgroup_prefix=prefix, refresh=True)
            raise SystemExit("not interrupted")
        except KeyboardInterrupt:
            pass
        left = list(Path("/sys/fs/cgroup").glob(prefix + "-*"))
        assert not left, left
        print("no cgroup left")
    """)
    assert out.strip() == "no cgroup left"


@root_only
def test_a_pass_as_root_is_not_handed_to_a_forked_child_that_dropped_to_a_user():
    out = _fresh("""
        import ast, os
        from nazelo import backends

        assert backends.probe_tl2().ok and backends.probe_cgroup_limits().ok
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
            cached = (backends.probe_cgroup_limits().ok, backends.probe_tl2().ok)
            measured = (backends.probe_cgroup_limits(refresh=True).ok,
                        backends.probe_tl2(refresh=True).ok)
            os.write(w, repr((cached, measured)).encode())
            os._exit(0)
        os.close(w)
        answer = os.read(r, 4096).decode()
        os.waitpid(pid, 0)
        cached, measured = ast.literal_eval(answer)
        assert cached == measured, (cached, measured)
        assert measured[0] is False      # nobody cannot make a cgroup under the root
        print("ok")
    """)
    assert out.strip() == "ok"


def test_a_pass_is_kept_for_its_identity_only(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(backends, "_cgroup_trial", lambda *a: calls.append(a) or Probe(True))
    (tmp_path / "link").symlink_to(tmp_path)
    assert probe_cgroup_limits(cgroup_root=tmp_path).ok
    assert probe_cgroup_limits(cgroup_root=tmp_path / "link").ok      # the same root
    assert len(calls) == 1
    for attribute, value in (("geteuid", lambda: 4242), ("getpid", lambda: 4242)):
        with monkeypatch.context() as m:
            m.setattr(backends.os, attribute, value)
            assert probe_cgroup_limits(cgroup_root=tmp_path).ok
    with monkeypatch.context() as m:
        m.setattr(backends, "_own_cgroup", lambda: "/elsewhere")
        assert probe_cgroup_limits(cgroup_root=tmp_path).ok
    assert len(calls) == 4


# --- this host, for real -------------------------------------------------------


@pytest.mark.skipif(not Path("/sys/fs/cgroup/cgroup.controllers").exists(),
                    reason="needs a cgroup v2 host")
def test_the_probe_and_the_real_run_agree_on_this_host():
    """Whatever this host allows — root, a delegated tree, nothing — the probe
    and TL2's own steps give the same answer, and neither leaves a cgroup."""
    from nazelo.backends import cleanup_cgroup, launch_in_cgroup

    prefix = f"nazelo-test-{uuid.uuid4().hex[:8]}"
    root = Path("/sys/fs/cgroup")
    probe = probe_cgroup_limits(cgroup_prefix=prefix, refresh=True)

    path, why = _REAL_SETUP(prefix, uuid.uuid4().hex)
    try:
        ran = why is None and launch_in_cgroup([sys.executable, "-c", ""], path).wait() == 0
    except subprocess.SubprocessError:           # the join, refused before exec
        ran = False
    finally:
        cleanup_cgroup(path)

    print(f"\nthis host (euid {os.geteuid()}): probe={probe}, run={ran}, setup={why}")
    assert probe.ok is ran, probe.reason
    assert not list(root.glob(f"{prefix}-*"))
