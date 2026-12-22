"""A run that is killed must not leave its gVisor state directory forever.

`nazelo recover` cannot take it: recovery walks the sandboxes recorded
`teardown_degraded`, and a run killed between its start and its teardown never
got to record itself. The next run is the only thing that can, so it does.

Before the directory was per sandbox there was one shared by the workspace —
leaky, but one. Per sandbox it is one per killed run, which is worse unless
somebody sweeps. These tests are that somebody.
"""

from __future__ import annotations

import json
import os
import pathlib

from nazelo.backends import _sweep_abandoned_runsc_roots

#: Passed as *pid* to mean "write no state file at all".
SENTINEL_NO_STATE = object()


def _leftover(state: pathlib.Path, sandbox_id: str, pid) -> pathlib.Path:
    """A runsc directory for *sandbox_id*, with a state file naming *pid*."""
    root = state / "runsc" / sandbox_id
    root.mkdir(parents=True)
    (root / "null-netns").touch()
    if pid is not SENTINEL_NO_STATE:
        (state / f"{sandbox_id}.json").write_text(
            json.dumps({"sandbox_id": sandbox_id, "trust_level": 3,
                        "pid": pid, "status": "running", "owner": "test"}),
            encoding="utf-8")
    return root


def test_a_directory_whose_process_is_gone_is_released(tmp_path) -> None:
    # A pid that cannot be alive: this process's own id plus a large offset is
    # not reliable, so take one the kernel refuses outright.
    dead = _leftover(tmp_path, "a" * 32, 2 ** 31 - 1)
    _sweep_abandoned_runsc_roots(tmp_path, keep="b" * 32)
    assert not dead.exists(), (
        "the directory of a run whose process is gone was kept. Nothing else "
        "ever removes it: recovery only walks degraded teardowns."
    )


def test_a_directory_with_no_state_at_all_is_released(tmp_path) -> None:
    orphan = _leftover(tmp_path, "c" * 32, SENTINEL_NO_STATE)
    _sweep_abandoned_runsc_roots(tmp_path, keep="b" * 32)
    assert not orphan.exists(), "a directory nobody owns was kept"


def test_a_live_run_is_left_alone(tmp_path) -> None:
    live = _leftover(tmp_path, "d" * 32, os.getpid())
    _sweep_abandoned_runsc_roots(tmp_path, keep="b" * 32)
    assert live.exists(), (
        "a sibling sandbox whose process is alive had its directory taken. "
        "Two runs at once is ordinary, and one must not tear down the other."
    )


def test_a_run_that_is_still_starting_is_left_alone(tmp_path) -> None:
    # Its state is written before its directory exists, so `pid: None` means
    # "starting", never "dead".
    starting = _leftover(tmp_path, "e" * 32, None)
    _sweep_abandoned_runsc_roots(tmp_path, keep="b" * 32)
    assert starting.exists(), (
        "a sandbox that had not launched yet was swept. Its state file carries "
        "no pid for a moment, and that moment is not death."
    )


def test_the_current_run_is_never_its_own_victim(tmp_path) -> None:
    mine = _leftover(tmp_path, "f" * 32, 2 ** 31 - 1)
    _sweep_abandoned_runsc_roots(tmp_path, keep="f" * 32)
    assert mine.exists(), "the sweep took the directory of the run doing the sweeping"


def test_no_runsc_parent_is_not_an_error(tmp_path) -> None:
    _sweep_abandoned_runsc_roots(tmp_path, keep="a" * 32)   # must not raise
