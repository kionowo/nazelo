"""A nobody workload gets a user namespace map the kernel accepts, and a
launch that fails says so and leaves nothing behind.

As root without sudo the workload is ``nobody`` (65534). bwrap, as if
set-uid, writes the map itself; with ``--dev`` it maps the namespace's root
onto the overflow id too, 65534 as well, and the kernel refuses two lines on
one host id. The run exited 1 with no reason, its stderr never ended, and the
child bwrap left behind waited forever as root. The root integration test
(tests/integration/test_root_without_sudo_runs_as_nobody.py) runs it for real.
"""

from __future__ import annotations

import os
import subprocess
import time

import pytest

from nazelo import backends
from nazelo.backends import (
    NOBODY_ID,
    LauncherStatus,
    WorkloadIdentity,
    build_fs_restricted_argv,
    bwrap_index,
    bwrap_launcher,
    communicate_bounded,
    dev_mount,
)

_NOBODY = WorkloadIdentity(NOBODY_ID, NOBODY_ID, "nobody")
_ALICE = WorkloadIdentity(1000, 1000, "sudo")


@pytest.fixture(autouse=True)
def _overflow(monkeypatch):
    monkeypatch.setattr(backends, "_overflow_ids", lambda: (65534, 65534))
    # A launcher with no seccomp descriptor to make: the map is what is tested.
    monkeypatch.setattr(backends, "_nested_userns_block_fd", lambda: 99)


def _bwrap_maps(argv: list[str], ident: WorkloadIdentity) -> tuple[list, list]:
    """The uid and gid maps bwrap 0.11 writes as if set-uid (write_uid_gid_map):
    the namespace's root onto the overflow id when ``--dev`` asks for devpts,
    and the workload's id onto itself."""
    map_root = "--dev" in argv[bwrap_index(argv):]
    maps = []
    for inside in (ident.uid, ident.gid):
        lines = [(inside, inside, 1)]
        if map_root and inside != 0:
            lines.insert(0, (0, 65534, 1))
        maps.append(lines)
    return maps[0], maps[1]


def _kernel_accepts(lines: list) -> bool:
    """The kernel's rule (mappings_overlap): no two lines share an id, inside
    or outside."""
    for i, (first, lower, count) in enumerate(lines):
        for other_first, other_lower, other_count in lines[:i]:
            if first < other_first + other_count and other_first < first + count:
                return False
            if lower < other_lower + other_count and other_lower < lower + count:
                return False
    return True


@pytest.mark.parametrize("ident", [_NOBODY, _ALICE,
                                   WorkloadIdentity(1001, NOBODY_ID, "NAZELO_WORKLOAD_UID"),
                                   WorkloadIdentity(NOBODY_ID, 1001, "NAZELO_WORKLOAD_UID")],
                         ids=["nobody", "sudo", "gid-nogroup", "uid-nobody"])
def test_the_map_bwrap_writes_is_one_the_kernel_accepts(ident, tmp_path):
    argv = build_fs_restricted_argv(["true"], workspace_path=tmp_path, can_read_ws=True,
                                    can_write_ws=False, identity=ident)
    uid_map, gid_map = _bwrap_maps(argv, ident)
    assert _kernel_accepts(uid_map), uid_map
    assert _kernel_accepts(gid_map), gid_map


def test_the_old_dev_for_nobody_is_the_map_the_kernel_refused():
    """The model above, on the command line that failed."""
    argv = bwrap_launcher(_NOBODY) + ["--dev", "/dev", "--", "true"]
    uid_map, _ = _bwrap_maps(argv, _NOBODY)
    assert uid_map == [(0, 65534, 1), (65534, 65534, 1)]
    assert not _kernel_accepts(uid_map)


def test_nobody_gets_the_same_dev_without_devpts():
    argv = dev_mount(_NOBODY)
    assert "--dev" not in argv
    assert argv[:2] == ["--tmpfs", "/dev"]
    for node in ("null", "zero", "urandom"):
        assert ["--dev-bind", f"/dev/{node}", f"/dev/{node}"] == \
            argv[argv.index(f"/dev/{node}") - 1:argv.index(f"/dev/{node}") + 2]
    assert ["--symlink", "/proc/self/fd", "/dev/fd"] == \
        argv[argv.index("/dev/fd") - 2:argv.index("/dev/fd") + 1]
    assert argv[-2:] == ["--dir", "/dev/shm"]


@pytest.mark.parametrize("ident", [None, _ALICE], ids=["unprivileged", "sudo"])
def test_everyone_else_keeps_dev(ident):
    assert dev_mount(ident) == ["--dev", "/dev"]


# --- a launch that fails -------------------------------------------------------


def test_a_bwrap_that_never_started_the_command_is_a_launch_failure():
    status = LauncherStatus()
    status.started()              # the child held the write end, and is gone
    try:
        said = status.failure(1, "bwrap: setting up uid map: Invalid argument\n", False)
        assert said == ("The sandbox did not start, so the command never ran: "
                        "bwrap: setting up uid map: Invalid argument")
        assert "bwrap exited with status 1" in LauncherStatus().failure(1, "", False)
    finally:
        status.close()


def test_the_command_s_own_exit_status_is_not_a_launch_failure():
    status = LauncherStatus()
    os.write(status.fds()[0], b'{ "child-pid": 7 }\n{ "exit-code": 1 }\n')
    status.started()
    try:
        assert status.failure(1, "error\n", False) is None
    finally:
        status.close()


@pytest.mark.parametrize("returncode, truncated", [(-9, False), (1, True), (0, False)])
def test_a_launcher_naZelo_stopped_is_not_a_launch_failure(returncode, truncated):
    status = LauncherStatus()
    status.started()
    try:
        assert status.failure(returncode, "", truncated) is None
    finally:
        status.close()


def test_what_a_finished_launch_left_holding_its_output_is_killed():
    """A launcher that exits and leaves a child holding its pipes: the output
    ends, is returned, and the child is gone."""
    proc = subprocess.Popen(["sh", "-c", "sleep 60 & echo $! >&2; echo said >&2; exit 1"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    started = time.monotonic()
    _out, err, _ = communicate_bounded(proc, 30, reap_leftovers=True)
    assert time.monotonic() - started < 4
    left, said = err.split()
    assert said == "said"
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with open(f"/proc/{left}/stat", encoding="ascii") as f:
                if f.read().split()[2] == "Z":
                    break
        # Gone between open() and read(): procfs answers ESRCH, which is the
        # outcome this test waits for, not an error.
        except (FileNotFoundError, ProcessLookupError):
            break
        time.sleep(0.05)
    else:
        pytest.fail(f"process {left} was left running")


def test_without_reap_leftovers_nothing_is_killed():
    proc = subprocess.Popen(["sh", "-c", "sleep 3 & exit 0"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    started = time.monotonic()
    communicate_bounded(proc, 30)
    assert time.monotonic() - started >= 2.5     # waited for the holder to end
