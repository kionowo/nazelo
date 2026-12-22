"""Teardown must not race a metrics write into resurrecting a dead sandbox.

The poller updates a sandbox's state file periodically; _remove_state deletes it
at teardown. Without serialization + an update-only write, a poll that read just
before teardown would os.replace the file back into existence — a phantom
"running" sandbox with a dead pid, which a consumer (the HUD) then shows and
never re-checks. C8 / G3.
"""

from __future__ import annotations

import threading

from nazelo.backends import _remove_state, _write_state
from nazelo.metrics_poller import _atomic_write_json, _lock_state_file


def test_poller_write_after_teardown_does_not_resurrect(tmp_path):
    sid = "sb-race"
    state = tmp_path / f"{sid}.json"
    _write_state(tmp_path, sid, {"sandbox_id": sid, "pid": 123, "status": "running"})
    assert state.exists()

    # Teardown removes it.
    _remove_state(tmp_path, sid)
    assert not state.exists()

    # A late poll (update-only) must NOT recreate it.
    _atomic_write_json(state, {"polled_at": "later", "pid": 123}, allow_create=False)
    assert not state.exists(), "a post-teardown poll resurrected a dead sandbox"


def test_teardown_blocks_on_the_poll_lock_then_removes(tmp_path):
    """Teardown cannot delete while a poll holds the companion lock.

    Serialization is what stops the interleaving; here a poll holds the lock,
    teardown blocks, then completes once the lock frees.
    """
    sid = "sb-interleave"
    state = tmp_path / f"{sid}.json"
    _write_state(tmp_path, sid, {"sandbox_id": sid, "pid": 7, "status": "running"})

    lock_held = threading.Event()
    may_release = threading.Event()
    removed_while_locked = {"value": None}

    def hold_the_lock():
        with _lock_state_file(state):
            lock_held.set()
            may_release.wait(timeout=5)
            # Observe whether teardown managed to delete while we held the lock.
            removed_while_locked["value"] = not state.exists()

    holder = threading.Thread(target=hold_the_lock)
    holder.start()
    assert lock_held.wait(timeout=5)

    td = threading.Thread(target=lambda: _remove_state(tmp_path, sid))
    td.start()
    # Teardown should be blocked on the lock: the file still exists.
    import time as _t
    _t.sleep(0.3)
    assert state.exists(), "teardown deleted while the poll held the lock"

    may_release.set()
    holder.join(timeout=5)
    td.join(timeout=5)

    assert removed_while_locked["value"] is False, "removal was not serialized"
    assert not state.exists(), "state survived teardown"


def test_normal_create_still_works(tmp_path):
    # allow_create default True: initial write creates the file.
    state = tmp_path / "sb-create.json"
    _atomic_write_json(state, {"pid": 1})
    assert state.exists()
