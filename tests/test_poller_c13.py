"""Poller: don't rewrite unchanged state; don't delete a held lock (Traycer C13)."""

from __future__ import annotations

import json
import threading

import pytest

# The poller's lock is flock on POSIX and msvcrt on Windows; this file
# reaches for the POSIX one directly to hold a lock from the test side.
# Importing it at module scope would make the file uncollectable on
# Windows, which reads as a broken test suite rather than a test that
# does not apply there.
fcntl = pytest.importorskip("fcntl")

import nazelo.metrics_poller as mp  # noqa: E402 — after the skip guard, on purpose
from nazelo.metrics_poller import (  # noqa: E402 — same reason
    DEFAULT_STATE_DIR,
    SandboxMetricsPoller,
    _atomic_write_json,
)


def test_unchanged_payload_except_timestamp_is_not_rewritten(tmp_path):
    state = tmp_path / "sb.json"
    _atomic_write_json(state, {"pid": 1, "cpu": 10, "polled_at": "t0"})
    mtime0 = state.stat().st_mtime_ns
    import time
    time.sleep(0.01)
    # Only the timestamp differs → no rewrite.
    _atomic_write_json(state, {"pid": 1, "cpu": 10, "polled_at": "t1"},
                       allow_create=False, skip_if_unchanged_except="polled_at")
    assert state.stat().st_mtime_ns == mtime0, "identical payload was rewritten"
    # A real change → rewrite.
    _atomic_write_json(state, {"pid": 1, "cpu": 99, "polled_at": "t2"},
                       allow_create=False, skip_if_unchanged_except="polled_at")
    assert state.stat().st_mtime_ns != mtime0


def test_held_orphan_lock_is_not_deleted(tmp_path):
    # An orphan lock (no state file) that a writer HOLDS must survive cleanup.
    lock = tmp_path / "held.json.lock"
    lock.write_text("", encoding="utf-8")
    held = threading.Event()
    release = threading.Event()

    def hold():
        fh = open(lock, "w", encoding="utf-8")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        held.set()
        release.wait(timeout=5)
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        fh.close()

    t = threading.Thread(target=hold)
    t.start()
    held.wait(timeout=5)

    poller = SandboxMetricsPoller(tmp_path, state_dir=DEFAULT_STATE_DIR)
    poller._cleanup_stale_locks(tmp_path)
    assert lock.exists(), "cleanup deleted a lock a writer was holding"

    release.set()
    t.join(timeout=5)
    # Now that it's free, cleanup removes it.
    poller._cleanup_stale_locks(tmp_path)
    assert not lock.exists(), "an unheld orphan lock should be cleaned"


def test_poll_once_does_not_rewrite_when_only_polled_at_changes(tmp_path, monkeypatch):
    """Poller-level regression: two samples with IDENTICAL metric values must
    not rewrite the state file the second time — only the nested
    ``metrics.polled_at`` timestamp differs, and it is excluded from the
    changed-since-last-write comparison. Before the fix the comparison keyed on
    a non-existent ROOT ``polled_at`` field, so every interval churned the inode.
    """
    # Pin cgroup/proc reads to FIXED values so the two samples are identical
    # except for the timestamp, independent of the host's real cgroups.
    monkeypatch.setattr(mp, "_read_proc_alive", lambda pid: True)
    monkeypatch.setattr(mp, "_read_cgroup_cpu", lambda sid, prefix=mp.DEFAULT_CGROUP_PREFIX: 111)
    monkeypatch.setattr(mp, "_read_cgroup_memory", lambda sid, prefix=mp.DEFAULT_CGROUP_PREFIX: 222)
    monkeypatch.setattr(
        mp, "_read_cgroup_io", lambda sid, prefix=mp.DEFAULT_CGROUP_PREFIX: (333, 444)
    )

    state_dir = tmp_path / ".nazelo" / "sandboxes"
    state_dir.mkdir(parents=True)
    state_file = state_dir / "sb.json"
    state_file.write_text(json.dumps({"sandbox_id": "sb1", "pid": 4242}), encoding="utf-8")

    poller = SandboxMetricsPoller(tmp_path)

    # First sample writes the metrics block.
    poller._poll_once(state_dir)
    st0 = state_file.stat()
    ino0, mtime0 = st0.st_ino, st0.st_mtime_ns
    assert "metrics" in json.loads(state_file.read_text(encoding="utf-8"))

    import time
    time.sleep(0.01)  # ensure a later `polled_at` would be produced

    # Second sample: identical metric values → NO rewrite (inode + mtime stable).
    poller._poll_once(state_dir)
    st1 = state_file.stat()
    assert st1.st_ino == ino0, "identical metrics rewrote the state file (inode changed)"
    assert st1.st_mtime_ns == mtime0, "identical metrics rewrote the state file (mtime changed)"

    # Non-vacuity: a REAL metric change DOES rewrite.
    monkeypatch.setattr(mp, "_read_cgroup_cpu", lambda sid, prefix=mp.DEFAULT_CGROUP_PREFIX: 999)
    poller._poll_once(state_dir)
    st2 = state_file.stat()
    assert st2.st_ino != ino0, "a changed metric value must rewrite the state file"
