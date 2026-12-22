"""Sandbox state is never kept where the sandbox can write it.

The audit's reproduction: with ``dev`` or ``ci`` the workspace is mounted
read-write, and the state directory was ``<workspace>/.nazelo/sandboxes``. A
workload wrote ``<id>.json`` there with ``status: teardown_degraded`` and an
anchor whose host veth was ``eth0``; a later ``sudo nazelo recover`` then ran
``ip link del eth0`` and ``iptables -D FORWARD …`` as root on its word.

Three guarantees close it, and each is held here: the state lives on the
host, outside the workspace; recovery reads only a file this user wrote in a
directory no one else can write; and even then it touches only interfaces,
anchors and containers named the way naZelo names its own.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

import nazelo.backends as b
from nazelo.cli import main
from nazelo.metrics_poller import StateDirRefused, default_state_dir, resolve_state_dir
from nazelo.tokens import SandboxProfile, TrustLevel

SID = "a" * 32


def _forged_record(state_dir: Path, *, iface: str = "lo",
                   anchor: str = "nazelo_anchor_local_x") -> Path:
    """What the workload wrote: a degraded sandbox whose "anchor" is a host
    interface naZelo never created."""
    ifindex = int(Path(f"/sys/class/net/{iface}/ifindex").read_text(encoding="utf-8"))
    target = state_dir / f"{SID}.json"
    target.write_text(json.dumps({
        "sandbox_id": SID, "status": b.TEARDOWN_DEGRADED,
        "anchors": [{"name": anchor, "kind": "local", "host_veth": iface,
                     "host_veth_ifindex": ifindex, "subnet": "10.83.0.0/30"}],
    }), encoding="utf-8")
    return target


@pytest.fixture
def privileged_calls(monkeypatch):
    """Every `ip link del` and `iptables` recovery would have run, recorded
    instead of run."""
    calls: list[list[str]] = []
    real_run = subprocess.run

    def fake_run(argv, *args, **kwargs):
        if argv[:3] == ["ip", "link", "del"] or argv[0] == "iptables":
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(b.subprocess, "run", fake_run)
    return calls


def test_the_default_state_dir_is_not_under_the_workspace(tmp_path, monkeypatch):
    monkeypatch.delenv("NAZELO_STATE_DIR")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    expected = (tmp_path / "xdg" / "nazelo" / "sandboxes") if os.geteuid() \
        else Path("/run/nazelo/sandboxes")
    assert default_state_dir() == expected


def test_a_backend_creates_nothing_in_its_workspace(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, capabilities=frozenset({"exec"}),
                             ttl_seconds=60, owner="t")
    backend = b.TrustLevel1Backend(workspace_path=workspace, profile=profile)
    assert not (workspace / ".nazelo").exists()
    assert not backend._state_dir.is_relative_to(workspace)
    assert oct(backend._state_dir.stat().st_mode & 0o777) == "0o700"


@pytest.mark.parametrize("given", [".nazelo/sandboxes", "relative/dir"])
def test_a_relative_state_dir_is_refused(tmp_path, given):
    with pytest.raises(StateDirRefused, match="relative"):
        resolve_state_dir(tmp_path, given)


def test_a_state_dir_inside_the_workspace_is_refused(tmp_path):
    with pytest.raises(StateDirRefused, match="inside the workspace"):
        resolve_state_dir(tmp_path, tmp_path / ".nazelo" / "sandboxes")
    # …and one containing it, as when the workspace is $HOME's own subtree.
    with pytest.raises(StateDirRefused, match="inside the workspace"):
        resolve_state_dir(tmp_path / "home" / "ws", tmp_path / "home")


def test_a_state_dir_others_can_write_is_refused(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(StateDirRefused, match="writable by its group or by others"):
        resolve_state_dir(tmp_path / "ws", shared)


def test_recover_refuses_a_state_file_it_did_not_write(tmp_path, privileged_calls):
    """The repro itself: a planted, group-writable record is not read."""
    state_dir = resolve_state_dir(tmp_path / "ws", tmp_path / "state")
    forged = _forged_record(state_dir)
    forged.chmod(0o666)
    assert b.degraded_teardowns(state_dir) == []
    outcome = b.recover_from_state(state_dir, SID, timeout=0.1)
    assert outcome["reason"] == "state_untrusted"
    assert privileged_calls == []


def test_recover_refuses_a_directory_others_can_write(tmp_path, privileged_calls):
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    _forged_record(state_dir)
    state_dir.chmod(0o777)
    with pytest.raises(StateDirRefused):
        b.degraded_teardowns(state_dir)
    assert b.recover_from_state(state_dir, SID, timeout=0.1)["reason"] == "state_untrusted"
    assert privileged_calls == []


def test_recover_deletes_no_interface_naZelo_did_not_name(tmp_path, privileged_calls):
    """Even a record this user wrote cannot steer recovery to a host interface."""
    state_dir = resolve_state_dir(tmp_path / "ws", tmp_path / "state")
    _forged_record(state_dir, iface="lo")
    outcome = b.recover_from_state(state_dir, SID, timeout=0.1)
    assert not any(c[:3] == ["ip", "link", "del"] for c in privileged_calls), privileged_calls
    assert not any("-D" in c and "FORWARD" in c for c in privileged_calls), privileged_calls
    assert any("not a naZelo interface" in s for s in outcome["skipped"])


def test_recover_touches_no_anchor_naZelo_did_not_name(tmp_path, privileged_calls):
    state_dir = resolve_state_dir(tmp_path / "ws", tmp_path / "state")
    _forged_record(state_dir, iface="lo", anchor="x")
    outcome = b.recover_from_state(state_dir, SID, timeout=0.1)
    assert privileged_calls == []
    assert any("not a naZelo anchor" in s for s in outcome["skipped"])


def test_recover_cli_no_longer_reads_a_workspace(tmp_path):
    result = CliRunner().invoke(main, ["recover", "--list", "-w", str(tmp_path)])
    assert result.exit_code != 0
    assert "no longer used" in result.output


def test_recover_cli_refuses_an_open_state_dir(tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    state_dir.chmod(0o777)
    result = CliRunner().invoke(main, ["recover", "--list", "--state-dir", str(state_dir)])
    assert result.exit_code != 0
    assert "refusing the state directory" in result.output
