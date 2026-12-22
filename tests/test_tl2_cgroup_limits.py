"""TL2 runs under CPU and memory limits, or it does not run.

Its difference from TL1 is "resource-limited". The limits used to be
best-effort: a failed write to ``cpu.max`` was a warning, a created directory
was taken as proof, and the workload was started first and moved into the
cgroup after — so it, and whatever it forked at once, ran unlimited.
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from nazelo import backends
from nazelo._types import VerificationResult
from nazelo.backends import TrustLevel2Backend, setup_limited_cgroup
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

#: The real one: an unprivileged run's fixture stands it in for the others.
_REAL_KILL_CGROUP = backends.kill_cgroup
_REAL_CONTAINER_ID = backends._container_id


def _profile():
    return SandboxProfile(trust_level=TrustLevel.CONTAINED,
                          capabilities=frozenset({"exec", "fs:read:workspace"}),
                          ttl_seconds=3600, owner="test")


# --- the limits are read back, not assumed ----------------------------------


def test_limits_that_were_written_and_kept_are_verified(tmp_path):
    path, why = setup_limited_cgroup("nz", "sb", cgroup_root=tmp_path)
    assert why is None and path == tmp_path / "nz-sb"


def test_a_limit_that_cannot_be_written_is_reported(tmp_path):
    (tmp_path / "nz-sb").mkdir()
    (tmp_path / "nz-sb" / "cpu.max").mkdir()      # a write to it fails
    path, why = setup_limited_cgroup("nz", "sb", cgroup_root=tmp_path)
    assert path is not None
    assert "cpu.max could not be set" in why


def test_no_cgroup_filesystem_is_reported(tmp_path):
    path, why = setup_limited_cgroup("nz", "sb", cgroup_root=tmp_path / "absent")
    assert path is None and "no cgroup v2 filesystem" in why


# --- TL2 refuses rather than runs unlimited ---------------------------------


def test_tl2_refuses_when_its_limits_cannot_be_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(backends, "setup_limited_cgroup",
                        lambda prefix, sid, **_limits: (None, "cpu.max could not be set (denied)"))
    with patch("nazelo.backends.subprocess.Popen") as popen:
        result = TrustLevel2Backend(workspace_path=tmp_path, profile=_profile()).execute(
            ExecutionRequest(command="echo should-not-run"))
    assert result.exit_code == -1
    assert "CPU and memory limits" in result.stderr
    popen.assert_not_called()


def test_tl2_refuses_when_the_workload_cannot_join_its_cgroup(tmp_path, monkeypatch):
    # The limits are there, the join fails: launch_in_cgroup raises before
    # exec, so the command never runs a line.
    marker = tmp_path / "ran"
    missing = tmp_path / "no-such-cgroup"
    monkeypatch.setattr(backends, "setup_limited_cgroup",
                        lambda prefix, sid, **_limits: (missing, None))
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    result = TrustLevel2Backend(workspace_path=tmp_path, profile=_profile()).execute(
        ExecutionRequest(command=f"touch {marker}"))
    assert result.exit_code != 0
    assert "preexec_fn" in result.stderr
    assert not marker.exists()


def test_tl2_launches_inside_the_cgroup_not_before_it(tmp_path, monkeypatch):
    cg = tmp_path / "cg"
    cg.mkdir()
    monkeypatch.setattr(backends, "setup_limited_cgroup", lambda prefix, sid, **_limits: (cg, None))
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    launched = []
    real = backends.launch_in_cgroup

    def spy(argv, cgroup_path, **kw):
        launched.append(cgroup_path)
        return real(["true"], None, **kw)

    monkeypatch.setattr(backends, "launch_in_cgroup", spy)
    TrustLevel2Backend(workspace_path=tmp_path, profile=_profile()).execute(
        ExecutionRequest(command="echo hi"))
    assert launched == [cg]


# --- as root, in the real cgroup: the first fork is already confined ---------


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("unshare"),
                    reason="needs root: a real cgroup and TL2's namespaces")
def test_a_child_forked_at_once_is_inside_the_limited_cgroup(tmp_path):
    prefix = f"nazelo-test-{uuid.uuid4().hex[:8]}"
    backend = TrustLevel2Backend(workspace_path=tmp_path, profile=_profile(),
                                 cgroup_prefix=prefix)
    result = backend.execute(ExecutionRequest(
        command="sh -c 'sleep 2 & cat /proc/self/cgroup; cat /proc/$!/cgroup; "
                "cat /sys/fs/cgroup/memory.max 2>/dev/null; kill $!'"))
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.split()
    assert lines[0] == lines[1] and prefix in lines[0], result.stdout
    assert not list(Path("/sys/fs/cgroup").glob(f"{prefix}-*"))  # cleaned up


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root: a real cgroup")
def test_kill_cgroup_takes_what_the_agent_forked_too(tmp_path):
    import time

    from nazelo.backends import cleanup_cgroup, kill_cgroup, launch_in_cgroup

    cg, why = setup_limited_cgroup(f"nazelo-test-{uuid.uuid4().hex[:8]}", "kill")
    assert why is None, why
    try:
        # The parent exits at once; its child keeps running, under no pid we hold.
        launch_in_cgroup(["sh", "-c", "sleep 60 & exit 0"], cg).wait()
        time.sleep(0.2)
        procs = (cg / "cgroup.procs").read_text(encoding="utf-8").split()
        assert procs, "the fork should still run"
        assert kill_cgroup(cg) is True
        assert not (cg / "cgroup.procs").read_text(encoding="utf-8").split()
    finally:
        cleanup_cgroup(cg)
    assert not cg.exists()


# --- nothing of the workload outlives its filter -----------------------------


class _FakeDocker:
    """Containers that exist until removed. ``refuse`` makes ``docker rm``
    fail; ``ids`` gives a name another id, as a recreated container has."""

    def __init__(self, order):
        self.order, self.gone, self.ids, self.refuse = order, set(), {}, False

    def container_id(self, name):
        return None if name in self.gone else self.ids.get(name, f"id-of-{name}")

    def remove(self, cid):
        if self.refuse:
            self.order.append(f"container-refused:{cid}")
            return False
        self.order.append(f"container-gone:{cid}")
        self.gone.add(cid.removeprefix("id-of-"))
        return True


def _egress_run(tmp_path, monkeypatch, *, emptied, attach_fails: bool = False,
                with_backend: bool = False, anchor_stuck: bool = False):
    """One egress run. *emptied* is what kill_cgroup answers: a bool, or a
    list of answers, one per call, for a teardown retried later."""
    from unittest.mock import MagicMock

    order: list = []
    answers = list(emptied) if isinstance(emptied, list) else None

    def cgroup(prefix, sid, **_limits):
        path = tmp_path / f"{prefix}-{sid}"
        path.mkdir()
        return path, None

    monkeypatch.setattr(backends, "setup_limited_cgroup", cgroup)
    # The anchor is a stand-in, so it is a container to the records: its id
    # is what a recovery checks before removing it, and its absence what
    # proves the removal.
    docker = _FakeDocker(order)
    # Pinned filter objects live in a directory of the test's, not the host's.
    (tmp_path / "bpf").mkdir()
    monkeypatch.setattr(backends, "_BPF_ROOT", tmp_path / "bpf")
    monkeypatch.setattr(backends, "_container_id", docker.container_id)
    monkeypatch.setattr(backends, "_remove_container", docker.remove)
    monkeypatch.setattr(
        backends, "kill_cgroup",
        lambda path, timeout=3.0: order.append("kill-cgroup")
        or (answers.pop(0) if answers is not None else emptied))
    monkeypatch.setattr(backends, "cleanup_cgroup",
                        lambda path, timeout=2.0: order.append("rmdir") or True)
    # Built as a container anchor, as start_network_anchor records one.
    monkeypatch.setattr(backends, "_CONTAINER_ANCHORS", set())
    monkeypatch.setattr(backends, "start_network_anchor",
                        lambda sid, connected: backends._CONTAINER_ANCHORS.add("anchor-t")
                        or ("anchor-t", 4242))
    # anchor_stuck: the anchor's container outlives its removal, and docker
    # refuses to remove it again.
    docker.refuse = anchor_stuck
    monkeypatch.setattr(backends, "stop_network_anchor",
                        lambda name: order.append(f"anchor-gone:{name}")
                        or (None if anchor_stuck else docker.gone.add(name)))
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    proc = MagicMock(pid=11, returncode=0)
    proc.communicate.return_value = ("ok", "")
    monkeypatch.setattr(backends, "launch_in_cgroup", lambda *a, **k: proc)
    ctl = MagicMock()
    ctl.detach.side_effect = lambda *a, **k: order.append("detach")
    if attach_fails:
        ctl.attach.side_effect = RuntimeError("tc refused")
    events = []

    class _Rec:
        def record_sandbox_event(self, event, details):
            events.append((event, details))
            # A sealed entry, as the protocol answers it: anything else is an
            # unsealed event, and an unsealed sandbox.create refuses the run.
            return VerificationResult(verified=True, evidence_type=event, details=details,
                                      timestamp=datetime.now(tz=timezone.utc),
                                      persisted=True)

    profile = SandboxProfile(trust_level=TrustLevel.CONTAINED, owner="test", ttl_seconds=3600,
                             capabilities=frozenset({"exec", "fs:read:workspace", "egress"}))
    backend = TrustLevel2Backend(workspace_path=tmp_path, profile=profile,
                                 egress_controller=ctl, evidence_recorder=_Rec())
    try:
        result = backend.execute(ExecutionRequest(command="echo hi"))
    except RuntimeError as exc:
        result = exc
    names = [e for e, _d in events]
    if with_backend:
        return order, events, backend, result
    return order, names


def test_the_filter_comes_off_only_after_the_cgroup_is_empty(tmp_path, monkeypatch):
    order, events = _egress_run(tmp_path, monkeypatch, emptied=True)
    assert order == ["kill-cgroup", "detach", "anchor-gone:anchor-t", "rmdir"], order
    assert "sandbox.teardown.degraded" not in events
    assert events[-1] == "sandbox.destroy"


def test_a_surviving_descendant_keeps_its_filter_and_namespace(tmp_path, monkeypatch):
    # kill_cgroup could not empty the cgroup — a child that survived, a kill
    # that failed: the filter and the anchor stay, and the chain says so.
    order, events = _egress_run(tmp_path, monkeypatch, emptied=False)
    assert order == ["kill-cgroup"], order
    assert "sandbox.teardown.degraded" in events


# --- a degraded teardown is not a destroyed sandbox -------------------------


def test_a_degraded_teardown_is_no_success_and_no_destroy(tmp_path, monkeypatch):
    from nazelo.backends import TEARDOWN_DEGRADED, degraded_teardowns
    from nazelo.protocols import VerificationStatus

    _order, events, backend, result = _egress_run(
        tmp_path, monkeypatch, emptied=False, with_backend=True)
    names = [e for e, _d in events]
    assert "sandbox.destroy" not in names, names
    # The workload exited 0; the run did not end, so it is not a success.
    assert result.exit_code == -1
    assert result.verification_status is VerificationStatus.ERROR
    assert "teardown degraded" in result.verification_error

    (sid,) = backend.degraded()
    (state,) = degraded_teardowns(backend._state_dir)
    assert state["sandbox_id"] == sid and state["status"] == TEARDOWN_DEGRADED
    assert state["cgroup_path"] == str(tmp_path / f"nazelo-{sid}")
    assert state["anchor_name"] == "anchor-t" and state["anchor_pid"] == 4242
    assert state["filter_attached"] is True
    # What a fresh process needs, with what tells each resource from a later one.
    assert state["run_id"] == backend._run_id
    assert state["cgroup"]["inode"] == os.stat(tmp_path / f"nazelo-{sid}").st_ino
    (anchor,) = state["anchors"]
    assert anchor["name"] == "anchor-t" and anchor["container_id"] == "id-of-anchor-t"


def test_a_degraded_sandbox_still_occupied_is_left_as_it_was(tmp_path, monkeypatch):
    from nazelo.backends import degraded_teardowns

    order, events, backend, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, False], with_backend=True)
    (sid,) = backend.degraded()
    assert backend.recover_degraded(timeout=0.1) == {sid: False}
    assert order == ["kill-cgroup", "kill-cgroup"], order       # nothing removed
    assert backend.degraded() == [sid]
    assert len(degraded_teardowns(backend._state_dir)) == 1
    assert "sandbox.destroy" not in [e for e, _d in events]


def test_a_degraded_sandbox_once_empty_is_recovered(tmp_path, monkeypatch):
    from nazelo.backends import degraded_teardowns

    order, events, backend, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True], with_backend=True)
    (sid,) = backend.degraded()
    assert backend.recover_degraded(timeout=0.1) == {sid: True}
    # The filter first — this instance holds it —, then the anchor, the cgroup.
    assert order == ["kill-cgroup", "kill-cgroup", "detach",
                     "container-gone:id-of-anchor-t", "rmdir"], order
    assert backend.degraded() == []
    assert degraded_teardowns(backend._state_dir) == []
    event, details = events[-1]
    assert event == "sandbox.destroy"
    assert details["exit_code"] == -1 and details["recovered"] is True


def test_a_failed_attach_with_survivors_keeps_its_state(tmp_path, monkeypatch):
    from nazelo.backends import degraded_teardowns

    order, events, backend, result = _egress_run(
        tmp_path, monkeypatch, emptied=False, attach_fails=True, with_backend=True)
    assert isinstance(result, RuntimeError)
    names = [e for e, _d in events]
    assert "sandbox.destroy" not in names and "sandbox.teardown.degraded" in names
    assert order == ["kill-cgroup"], order
    assert len(degraded_teardowns(backend._state_dir)) == 1


def test_a_failed_attach_once_emptied_is_destroyed_after_teardown(tmp_path, monkeypatch):
    order, events, _backend, result = _egress_run(
        tmp_path, monkeypatch, emptied=True, attach_fails=True, with_backend=True)
    assert isinstance(result, RuntimeError)
    names = [e for e, _d in events]
    assert names[-1] == "sandbox.destroy", names
    assert order == ["kill-cgroup", "anchor-gone:anchor-t", "rmdir"], order


def test_no_cgroup_is_no_proof_of_an_empty_one():
    assert _REAL_KILL_CGROUP(None) is False


def test_a_cgroup_that_cannot_be_read_is_no_proof_either(tmp_path):
    assert _REAL_KILL_CGROUP(tmp_path / "gone") is False


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("unshare"),
                    reason="needs root: a real cgroup and TL2's namespaces")
def test_a_background_child_does_not_outlive_the_run(tmp_path):
    import subprocess

    marker = f"{uuid.uuid4().int % 900 + 100}.123"
    TrustLevel2Backend(workspace_path=tmp_path, profile=_profile()).execute(
        ExecutionRequest(command=f"sh -c 'sleep {marker} & exit 0'"))
    alive = subprocess.run(["pgrep", "-f", f"sleep {marker}"], capture_output=True, text=True)
    assert alive.stdout.strip() == "", "the forked sleep survived the run"


def test_a_cgroup_busy_for_a_moment_is_still_removed(monkeypatch, tmp_path):
    # Its last task just killed, a cgroup can refuse rmdir with EBUSY for a
    # moment; one attempt used to leave it behind, silently.
    import errno
    from pathlib import Path as _P

    from nazelo.backends import cleanup_cgroup

    target = tmp_path / "busy"
    target.mkdir()
    attempts = []
    real_rmdir = _P.rmdir

    def rmdir(self):
        attempts.append(1)
        if self == target and len(attempts) < 3:
            raise OSError(errno.EBUSY, "Device or resource busy")
        return real_rmdir(self)

    monkeypatch.setattr(_P, "rmdir", rmdir)
    assert cleanup_cgroup(target) is True
    assert not target.exists() and len(attempts) == 3


def test_a_cgroup_that_stays_busy_is_reported_left_behind(monkeypatch, tmp_path):
    import errno
    from pathlib import Path as _P

    from nazelo.backends import cleanup_cgroup

    def rmdir(self):
        raise OSError(errno.EBUSY, "Device or resource busy")

    monkeypatch.setattr(_P, "rmdir", rmdir)
    assert cleanup_cgroup(tmp_path / "stuck", timeout=0.1) is False


# --- a normal teardown is checked too ---------------------------------------


def test_an_anchor_that_will_not_go_after_a_clean_run_is_no_success(tmp_path, monkeypatch):
    """Nothing survived the run; its anchor would not go. The sandbox is not
    destroyed, so nothing says it is: the run is not a success, and what is
    left is recorded for `nazelo recover`."""
    from nazelo.backends import TEARDOWN_DEGRADED, degraded_teardowns
    from nazelo.protocols import VerificationStatus

    order, events, backend, result = _egress_run(
        tmp_path, monkeypatch, emptied=True, anchor_stuck=True, with_backend=True)
    names = [e for e, _d in events]
    assert "sandbox.destroy" not in names, names
    degraded = [d for e, d in events if e == "sandbox.teardown.degraded"]
    assert degraded and degraded[0]["reason"] == "resources_left"
    assert result.exit_code == -1
    assert result.verification_status is VerificationStatus.ERROR
    assert "container_not_removed" in result.verification_error
    (state,) = degraded_teardowns(backend._state_dir)
    assert state["status"] == TEARDOWN_DEGRADED
    assert state["recovery_failures"] == [
        {"resource": "anchor container anchor-t", "reason": "container_not_removed"}]
    # The filter came off once nothing ran; the cgroup is gone.
    assert order.index("detach") < order.index("anchor-gone:anchor-t"), order
    assert state["cgroup"] is None

    # Removable again: the operator command finishes it.
    _docker().refuse = False
    from click.testing import CliRunner

    from nazelo.cli import main

    done = CliRunner().invoke(main, ["recover"])
    assert done.exit_code == 0, done.output
    assert degraded_teardowns(backend._state_dir) == []


def test_a_clean_teardown_leaves_no_state(tmp_path, monkeypatch):
    from nazelo.backends import degraded_teardowns

    order, events, backend, result = _egress_run(
        tmp_path, monkeypatch, emptied=True, with_backend=True)
    assert result.exit_code == 0
    assert [e for e, _d in events][-1] == "sandbox.destroy"
    assert degraded_teardowns(backend._state_dir) == []
    assert not list(backend._state_dir.glob("*.json"))


# --- recovered by a process that did not run it -----------------------------


class _Chain:
    def __init__(self):
        self.events = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True


def _fresh_backend(tmp_path):
    return TrustLevel2Backend(workspace_path=tmp_path, profile=_profile(),
                              evidence_recorder=_Chain())


def test_a_new_backend_instance_recovers_a_degraded_run(tmp_path, monkeypatch):
    from nazelo.backends import degraded_teardowns

    order, _events, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True], with_backend=True)
    (sid,) = first.degraded()

    # The instance that ran it is gone; a new one has only the state file.
    second = _fresh_backend(tmp_path)
    assert second.degraded() == []
    assert second.recover_degraded(timeout=0.1) == {sid: True}
    assert order[-3:] == ["kill-cgroup", "container-gone:id-of-anchor-t", "rmdir"], order
    assert degraded_teardowns(second._state_dir) == []
    event, details = second._verifier._inner.events[-1]
    assert event == "sandbox.destroy" and details["recovered"] is True
    # Sealed under the run it ends, not the new instance's.
    assert details["run_id"] == first._run_id != second._run_id


def test_a_resource_that_is_no_longer_the_one_recorded_is_not_touched(tmp_path, monkeypatch):
    from nazelo.backends import recover_from_state

    order, _e, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True], with_backend=True)
    (sid,) = first.degraded()
    # Same name, another container: someone else's now.
    backends._container_id.__self__.ids["anchor-t"] = "another-id"
    done = recover_from_state(first._state_dir, sid, timeout=0.1)
    assert done["recovered"] is True
    assert not [c for c in order if c.startswith("container-gone")], order
    assert done["skipped"] == ["anchor container anchor-t: not the one recorded"]


def test_a_cgroup_replaced_under_the_same_name_is_refused(tmp_path, monkeypatch):
    import json

    from nazelo.backends import degraded_teardowns, recover_from_state

    order, _e, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True], with_backend=True)
    (sid,) = first.degraded()
    state_file = first._state_dir / f"{sid}.json"
    state = json.loads(state_file.read_text(encoding="utf-8"))
    state["cgroup"]["inode"] += 1          # the directory is not the one recorded
    state_file.write_text(json.dumps(state), encoding="utf-8")

    done = recover_from_state(first._state_dir, sid, timeout=0.1)
    assert done == {**done, "recovered": False, "reason": "cgroup_replaced"}
    assert order == ["kill-cgroup"], order       # not even killed
    assert len(degraded_teardowns(first._state_dir)) == 1


def test_an_id_that_is_not_a_sandbox_id_reaches_no_path(tmp_path):
    from nazelo.backends import recover_from_state

    done = recover_from_state(tmp_path, "../../etc/passwd")
    assert done["reason"] == "sandbox_id_invalid" and done["recovered"] is False


def test_the_operator_command_lists_and_recovers(tmp_path, monkeypatch):
    import json

    from click.testing import CliRunner

    from nazelo.cli import main

    _order, _e, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, False, True], with_backend=True)
    (sid,) = first.degraded()
    runner = CliRunner()

    listed = runner.invoke(main, ["recover", "--list", "--json"])
    assert listed.exit_code == 0, listed.output
    assert [r["sandbox_id"] for r in json.loads(listed.output)] == [sid]

    # Still occupied: left in place, said so, exit 1.
    held = runner.invoke(main, ["recover", "--timeout", "0.1"])
    assert held.exit_code == 1 and "workload_survivors" in held.output, held.output

    done = runner.invoke(main, ["recover", "--json"])
    assert done.exit_code == 0, done.output
    assert json.loads(done.output)[0]["recovered"] is True
    assert runner.invoke(main, ["recover", "--list"]).output.strip() \
        == "No sandbox left degraded."


# --- a removal that did not happen is not a recovery ------------------------


def _docker():
    return backends._container_id.__self__


def _state(backend, sid):
    import json

    return json.loads((backend._state_dir / f"{sid}.json").read_text(encoding="utf-8"))


def test_a_container_docker_would_not_remove_keeps_the_sandbox_degraded(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from nazelo.backends import TEARDOWN_DEGRADED
    from nazelo.cli import main

    order, events, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True, True], with_backend=True)
    (sid,) = first.degraded()
    _docker().refuse = True

    second = _fresh_backend(tmp_path)
    assert second.recover_degraded(timeout=0.1) == {sid: False}
    state = _state(second, sid)
    assert state["status"] == TEARDOWN_DEGRADED
    assert state["recovery_failures"] == [
        {"resource": "anchor container anchor-t", "reason": "container_not_removed"}]
    assert [a["name"] for a in state["anchors"]] == ["anchor-t"]   # kept for the retry
    assert "sandbox.destroy" not in [e for e, _d in second._verifier._inner.events]

    shown = CliRunner().invoke(main, ["recover", "--timeout", "0.1"])
    assert shown.exit_code == 1, shown.output
    assert "not removed: anchor container anchor-t  reason=container_not_removed" \
        in shown.output

    # The runtime answers again: the retry removes what was left, and only that.
    _docker().refuse = False
    assert second.recover_degraded(timeout=0.1) == {sid: True}
    assert order.count("container-gone:id-of-anchor-t") == 1, order
    assert not (second._state_dir / f"{sid}.json").exists()


def test_a_local_anchor_that_survives_its_kill_keeps_the_sandbox_degraded(tmp_path, monkeypatch):
    from nazelo.backends import TEARDOWN_DEGRADED, _write_state, recover_from_state

    sid = uuid.uuid4().hex
    process = {"pid": 424242, "start_time": 7, "netns_inode": 9}
    _write_state(tmp_path, sid, {
        "sandbox_id": sid, "status": TEARDOWN_DEGRADED, "run_id": "r-1", "cgroup": None,
        "anchors": [{"name": "nazelo_anchor_local_x", "kind": "local", "process": process,
                     "host_veth": "", "host_veth_ifindex": None, "subnet": ""}],
        "containers": [],
    })
    kills = []
    monkeypatch.setattr(backends, "_process_identity", lambda pid: dict(process))
    # The recorded process is an anchor's `sleep infinity`: recovery kills no
    # other (tests/test_state_outside_workspace.py).
    monkeypatch.setattr(backends, "_is_anchor_holder", lambda pid: True)
    monkeypatch.setattr(backends.os, "kill", lambda pid, sig: kills.append(pid))
    monkeypatch.setattr(backends, "_ANCHOR_CMD_TIMEOUT_S", 0.1)
    monkeypatch.setattr(backends, "_BPF_ROOT", tmp_path / "no-bpf")

    done = recover_from_state(tmp_path, sid, timeout=0.1)
    assert kills == [424242]                     # it was asked to die…
    assert done["recovered"] is False             # …and did not
    assert done["reason"] == "resources_left"
    assert done["failures"] == [
        {"resource": "anchor process 424242", "reason": "anchor_process_alive"}]
    state = json.loads((tmp_path / f"{sid}.json").read_text(encoding="utf-8"))
    assert state["status"] == TEARDOWN_DEGRADED and len(state["anchors"]) == 1


def test_a_cgroup_that_cannot_be_removed_keeps_the_sandbox_degraded(tmp_path, monkeypatch):
    order, _e, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True, True], with_backend=True)
    (sid,) = first.degraded()
    monkeypatch.setattr(backends, "cleanup_cgroup",
                        lambda path, timeout=2.0: order.append("rmdir-refused") and False)

    second = _fresh_backend(tmp_path)
    assert second.recover_degraded(timeout=0.1) == {sid: False}
    state = _state(second, sid)
    cg = tmp_path / f"nazelo-{sid}"
    assert state["recovery_failures"] == [
        {"resource": f"cgroup {cg}", "reason": "cgroup_not_removed"}]
    assert state["anchors"] == [] and state["cgroup"]["path"] == str(cg)

    # Removable now: the retry takes the cgroup and does not redo the anchor.
    monkeypatch.setattr(backends, "cleanup_cgroup",
                        lambda path, timeout=2.0: order.append("rmdir") or True)
    assert second.recover_degraded(timeout=0.1) == {sid: True}
    assert order.count("container-gone:id-of-anchor-t") == 1, order
    assert order[-1] == "rmdir", order


# --- an inspection that fails is not an absence ------------------------------


class _Completed:
    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def _tools(monkeypatch, answers):
    """``subprocess.run`` as the host's tools would answer: *answers* maps a
    command's first word to a ``_Completed`` or an exception to raise."""
    calls = []

    def run(argv, **kwargs):
        calls.append(list(argv))
        answer = answers.get(argv[0], _Completed())
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(backends.subprocess, "run", run)
    return calls


def test_docker_answers_three_ways(monkeypatch):
    from nazelo.backends import _Uninspectable

    _tools(monkeypatch, {"docker": _Completed(0, b"abc123\n")})
    assert _REAL_CONTAINER_ID("x") == "abc123"
    _tools(monkeypatch, {"docker": _Completed(1, stderr=b"Error: No such object: x")})
    assert _REAL_CONTAINER_ID("x") is None
    for broken in (FileNotFoundError("docker"),
                   _Completed(1, stderr=b"Cannot connect to the Docker daemon")):
        _tools(monkeypatch, {"docker": broken})
        with pytest.raises(_Uninspectable):
            _REAL_CONTAINER_ID("x")


@pytest.mark.parametrize("docker", [
    FileNotFoundError("docker"),
    _Completed(1, stderr=b"Cannot connect to the Docker daemon at unix:///var/run/docker.sock"),
], ids=["no-docker-command", "daemon-not-answering"])
def test_an_unavailable_docker_inspect_keeps_the_sandbox_degraded(tmp_path, monkeypatch, docker):
    from nazelo.backends import TEARDOWN_DEGRADED, recover_from_state

    order, _events, first, _r = _egress_run(
        tmp_path, monkeypatch, emptied=[False, True], with_backend=True)
    (sid,) = first.degraded()
    # The recovery asks the real runtime, and the runtime cannot answer.
    monkeypatch.setattr(backends, "_container_id", _REAL_CONTAINER_ID)
    calls = _tools(monkeypatch, {"docker": docker})

    done = recover_from_state(first._state_dir, sid, timeout=0.1)
    assert done["recovered"] is False and done["reason"] == "resources_left"
    assert done["failures"] == [
        {"resource": "anchor container anchor-t", "reason": "absence_unconfirmed"}]
    assert not [c for c in calls if c[:2] == ["docker", "rm"]]     # nothing removed blind
    state = _state(first, sid)
    assert state["status"] == TEARDOWN_DEGRADED
    assert [a["name"] for a in state["anchors"]] == ["anchor-t"]


def test_a_failing_iptables_inspection_keeps_the_sandbox_degraded(tmp_path, monkeypatch):
    from nazelo.backends import TEARDOWN_DEGRADED, _write_state, recover_from_state

    sid = uuid.uuid4().hex
    _write_state(tmp_path, sid, {
        "sandbox_id": sid, "status": TEARDOWN_DEGRADED, "run_id": "r-1", "cgroup": None,
        "anchors": [{"name": "nazelo_anchor_local_gone", "kind": "local", "process": None,
                     "host_veth": "", "host_veth_ifindex": None, "subnet": "10.83.0.4/30"}],
        "containers": [],
    })
    calls = _tools(monkeypatch, {
        "iptables": _Completed(4, stderr=b"iptables: Permission denied (you must be root)."),
        "ip": _Completed(0, b""),
    })

    done = recover_from_state(tmp_path, sid, timeout=0.1)
    assert done["recovered"] is False and done["reason"] == "resources_left"
    assert done["failures"] == [
        {"resource": "NAT rule for 10.83.0.4/30", "reason": "absence_unconfirmed"}]
    assert not [c for c in calls if "-D" in c]          # no rule deleted blind
    state = json.loads((tmp_path / f"{sid}.json").read_text(encoding="utf-8"))
    assert state["status"] == TEARDOWN_DEGRADED and len(state["anchors"]) == 1


def test_a_container_whose_id_was_never_read_is_not_let_go(tmp_path, monkeypatch):
    """Recorded while the runtime could not answer: the container there now
    may not be the sandbox's, so it is neither removed nor forgotten."""
    from nazelo.backends import TEARDOWN_DEGRADED, _write_state, recover_from_state

    sid = uuid.uuid4().hex
    _write_state(tmp_path, sid, {
        "sandbox_id": sid, "status": TEARDOWN_DEGRADED, "cgroup": None, "anchors": [],
        "containers": [{"name": "nazelo_plc_x", "container_id": None}],
    })
    calls = _tools(monkeypatch, {"docker": _Completed(0, b"some-id\n")})
    done = recover_from_state(tmp_path, sid, timeout=0.1)
    assert done["failures"] == [
        {"resource": "container nazelo_plc_x", "reason": "identity_unconfirmed"}]
    assert not [c for c in calls if c[:2] == ["docker", "rm"]]


def test_a_cgroup_that_cannot_be_inspected_stops_the_recovery(tmp_path, monkeypatch):
    from nazelo.backends import TEARDOWN_DEGRADED, _write_state, recover_from_state

    sid = uuid.uuid4().hex
    cg = tmp_path / f"nazelo-{sid}"
    _write_state(tmp_path, sid, {
        "sandbox_id": sid, "status": TEARDOWN_DEGRADED,
        "cgroup": {"path": str(cg), "inode": 1}, "anchors": [], "containers": [],
    })
    real_stat = os.stat

    def stat(path, *a, **k):
        if str(path) == str(cg):
            raise PermissionError(13, "Permission denied")
        return real_stat(path, *a, **k)

    monkeypatch.setattr(backends.os, "stat", stat)
    done = recover_from_state(tmp_path, sid, timeout=0.1)
    assert done["recovered"] is False and done["reason"] == "cgroup_uninspectable"
    assert (tmp_path / f"{sid}.json").exists()


@pytest.mark.skipif(os.geteuid() != 0 or not all(
    shutil.which(t) for t in ("unshare", "nsenter", "ip", "iptables")),
    reason="needs root: a real cgroup, namespace, veth and NAT rule")
def test_a_fresh_process_removes_what_a_degraded_run_left(tmp_path):
    """The real resources, and the recovery run by another process, through
    the operator command: the cgroup with a process still in it, a connected
    local anchor (namespace, veth, NAT rule)."""
    import json
    import subprocess
    import sys

    from nazelo.backends import (
        _LOCAL_ANCHORS,
        TEARDOWN_DEGRADED,
        _ifindex,
        _nat_rules,
        _start_local_anchor,
        _write_state,
        anchor_record,
        cgroup_record,
        launch_in_cgroup,
    )

    sid = uuid.uuid4().hex
    cg, why = setup_limited_cgroup("nazelo", sid)
    assert why is None, why
    survivor = launch_in_cgroup(["sleep", "300"], cg)
    name, pid = _start_local_anchor(sid, connected=True)
    local = _LOCAL_ANCHORS[name]
    veth, subnet = local.host_veth, local.subnet
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    _write_state(state_dir, sid, {
        "sandbox_id": sid, "status": TEARDOWN_DEGRADED, "run_id": "r-1",
        "cgroup": cgroup_record(cg), "anchors": [anchor_record(name, pid)],
        "containers": [],
    })
    # This process forgets it built the anchor: the recovery has only the file.
    anchor_process = _LOCAL_ANCHORS.pop(name).process
    try:
        out = subprocess.run(
            [sys.executable, "-c", "from nazelo.cli import main; main()",
             "recover", "--state-dir", str(state_dir), "--json"],
            capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stdout + out.stderr
        (result,) = json.loads(out.stdout)
        assert result["recovered"] is True and result["skipped"] == [], result
        assert survivor.wait(timeout=5) != 0          # killed with its cgroup
        assert anchor_process.wait(timeout=5) != 0    # the namespace's process
        assert not cg.exists()
        assert _ifindex(veth) is None
        assert _nat_rules(subnet) == 0
        assert not (state_dir / f"{sid}.json").exists()
    finally:
        for proc in (survivor, anchor_process):
            if proc.poll() is None:
                proc.kill()
        subprocess.run(["ip", "link", "del", veth], capture_output=True)
        while _nat_rules(subnet):
            subprocess.run(["iptables", "-t", "nat", "-D", "POSTROUTING", "-s", subnet,
                            "-j", "MASQUERADE"], capture_output=True)
        backends.cleanup_cgroup(cg)
