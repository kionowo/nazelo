"""Shared test configuration for nazelo."""

import os
import shutil
import tempfile

import pytest

from nazelo.tokens import set_signing_key

# tests/test_a_run_leaves_nothing_in_tmp.py runs a session of its own.
pytest_plugins = ("pytester",)

#: Set to keep the session's directory after the run, to inspect a failure; by
#: default nothing of the session is left in the temporary directory.
_KEEP_TMP = "NAZELO_TEST_KEEP_TMP"


def pytest_configure(config):
    """One directory for the whole session, removed when it ends: every
    ``tmp_path`` under it, and a temporary directory of its own that this
    process and every process it starts use (``TMPDIR``).

    pytest's default keeps ``pytest-of-<user>`` and its last three sessions in
    the temporary directory for good — a root run's owned by root — and the
    code under test put its launch gates, OCI bundles and certificate
    directories there too: ~120 after a few full runs. A private one is also
    what lets each test be held to leaving it as it found it (below), where the
    shared one has every other program's files coming and going.

    The names are short on purpose: tests bind Unix sockets under tmp_path,
    and a socket's path is capped at 108 bytes."""
    # What naZelo's own names this user already has where the run started,
    # and in /tmp: code that writes there and not under TMPDIR (a hard-coded
    # path, a process started without the environment) is caught at the end.
    watched = {tempfile.gettempdir()}
    if os.name != "nt":
        watched.add("/tmp")
    config._nazelo_watched = {d: _ours(d) for d in watched}
    session = tempfile.mkdtemp(prefix="nazelo-pytest-")
    private = os.path.join(session, "t")
    os.mkdir(private)
    if config.option.basetemp is None:
        config.option.basetemp = os.path.join(session, "b")
    os.environ["TMPDIR"] = private
    tempfile.tempdir = private
    config._nazelo_session = session


#: Names naZelo, and pytest, give what they leave: the session guard looks at
#: these alone — the shared directory has every other program's files coming
#: and going, and must not fail a run for them.
_OUR_NAMES = ("nazelo", "pytest-of-")


def _ours(directory: str) -> set[str]:
    """This user's entries in *directory* named like naZelo's or pytest's."""
    if not hasattr(os, "geteuid"):
        # Windows has no POSIX ownership test. Only the private session tree
        # is cleaned there; never infer ownership of shared temporary entries.
        return set()
    uid = os.geteuid()
    try:
        names = os.listdir(directory)
    except OSError:
        return set()
    out = set()
    for name in names:
        if name.startswith(_OUR_NAMES):
            try:
                if os.lstat(os.path.join(directory, name)).st_uid == uid:
                    out.add(name)
            except OSError:
                pass
    return out


def pytest_sessionfinish(session, exitstatus):
    """A run leaves nothing where it started, either: what a test left under
    the private TMPDIR fails that test (below); what it left in the TMPDIR the
    run was started with, or in /tmp, fails the run here — by its exit
    status, not a line in its output (``-q`` twice prints no summary)."""
    config = session.config
    if hasattr(config, "workerinput"):  # xdist: the controller looks
        return
    own = os.path.basename(getattr(config, "_nazelo_session", ""))
    left = sorted(os.path.join(d, n) for d, before in getattr(config, "_nazelo_watched", {}).items()
                  for n in _ours(d) - before - {own})
    if left:
        message = f"left in the temporary directory by this run: {left}"
        reporter = config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            reporter.write_line(message, red=True)
        else:
            print(message)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_unconfigure(config):
    session = getattr(config, "_nazelo_session", None)
    if session and not os.environ.get(_KEEP_TMP):
        shutil.rmtree(session, ignore_errors=True)


@pytest.fixture(autouse=True)
def _leaves_nothing_in_the_temporary_directory():
    """A test, and the code it runs, leave the temporary directory as they
    found it. What one leaves is removed, and the test fails with its names."""
    tmp = tempfile.gettempdir()
    before = set(os.listdir(tmp))
    yield
    left = sorted(set(os.listdir(tmp)) - before)
    if left:
        for name in left:
            path = os.path.join(tmp, name)
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        pytest.fail(f"left in the temporary directory: {left}", pytrace=False)

# A deterministic 32-byte key used across all test modules so that
# issue_token / verify_token never hit the "no signing key configured"
# RuntimeError.
_TEST_SIGNING_KEY = b"\x01" * 32


@pytest.fixture(autouse=True)
def _ensure_test_signing_key():
    """Set a stable signing key before every test."""
    set_signing_key(_TEST_SIGNING_KEY)
    yield
    set_signing_key(_TEST_SIGNING_KEY)


@pytest.fixture(autouse=True)
def _state_dir_of_its_own(monkeypatch, tmp_path_factory):
    """Each test's sandbox state in a directory of its own, beside (never
    under) its ``tmp_path``: tests use ``tmp_path`` as the workspace, and a
    state directory inside the workspace is refused. Without this the suite
    would write the user's real ``~/.local/state/nazelo`` — or, as root,
    ``/run/nazelo`` — and tests would see each other's sandboxes."""
    monkeypatch.setenv("NAZELO_STATE_DIR", str(tmp_path_factory.mktemp("state") / "sandboxes"))


@pytest.fixture(autouse=True)
def _tl2_cgroup_in_unprivileged_runs(monkeypatch):
    """TL2 refuses to run without verified CPU and memory limits, and an
    unprivileged test process cannot create a cgroup. Tests that are about
    something else run TL2 there as if its limits held; the refusal itself is
    tested by patching ``setup_limited_cgroup`` back to a failure. As root the
    real cgroup is used."""
    from nazelo.backends import Probe

    # A probe's pass is cached for the process; each test measures its own.
    monkeypatch.setattr("nazelo.backends._CGROUP_PROBE_OK", set())
    if getattr(os, "geteuid", lambda: -1)() != 0:
        monkeypatch.setattr("nazelo.backends.setup_limited_cgroup",
                            lambda prefix, sandbox_id, **_limits: (None, None))
        # …and its teardown as if that cgroup had been emptied: the no-cgroup
        # answer is "cannot prove", which would keep every filter in place.
        monkeypatch.setattr("nazelo.backends.kill_cgroup", lambda *a, **k: True)
        # …and the probe that says whether those limits would hold, likewise.
        # tests/test_tl2_probe.py measures the real one.
        monkeypatch.setattr("nazelo.backends._cgroup_trial", lambda *a, **k: Probe(True))


@pytest.fixture(autouse=True)
def _tl3_probe_stand_in(monkeypatch):
    """TL3's availability starts a real gVisor sandbox. Tests about something
    else — most patch ``shutil.which`` to make runsc "installed" — answer as
    if it started; tests/test_tl3_probe.py measures the real one."""
    from nazelo.backends import Probe

    monkeypatch.setattr("nazelo.backends._RUNSC_WORKS", set())
    monkeypatch.setattr("nazelo.backends._runsc_trial", lambda *a, **k: Probe(True))


@pytest.fixture(autouse=True)
def _bpf_pins_in_unprivileged_runs(monkeypatch, tmp_path):
    """A teardown checks the filter's pinned objects are gone from
    /sys/fs/bpf, which an unprivileged process cannot even read — every run
    with a stand-in controller would then end ``teardown incomplete``. No such
    process can have pinned anything there, so the check looks in an empty
    directory of the test's. As root the real one is used."""
    if getattr(os, "geteuid", lambda: -1)() != 0:
        pins = tmp_path / "bpf-pins"
        pins.mkdir(exist_ok=True)
        monkeypatch.setattr("nazelo.backends._BPF_ROOT", pins)
