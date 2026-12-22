"""A host that forbids user namespaces refuses TL1 and TL2, before anything of
a run exists, and says which setting does it and how to change it.

Every TL1/TL2 workload runs in a user namespace of its own — as root too, for
its own identity (tests/test_workload_identity.py) — and there is no fallback
to uid 0. The settings are read from files here (a fake reader); the root CI
(tests/integration/test_workload_isolation_choices.py) turns
user.max_user_namespaces to 0 on a real kernel.
"""

from __future__ import annotations

import os

import pytest

from nazelo import backends
from nazelo.backends import (
    TrustLevel1Backend,
    TrustLevel2Backend,
    WorkloadIdentity,
    explain_userns_failure,
    user_namespace_refusal,
)
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

_ALICE = WorkloadIdentity(1234, 2345, "sudo")
_MAX = "/proc/sys/user/max_user_namespaces"
_CLONE = "/proc/sys/kernel/unprivileged_userns_clone"
_AA = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"


def _host(**settings):
    """A reader of the host's settings: path -> first line, None when absent."""
    values = {_MAX: settings.get("max"), _CLONE: settings.get("clone"),
              _AA: settings.get("apparmor")}
    return lambda path: values.get(path)


# --- read from the settings -----------------------------------------------------


@pytest.mark.parametrize("identity", [None, _ALICE], ids=["user", "root"])
def test_max_user_namespaces_0_refuses_everyone_root_included(identity):
    why = user_namespace_refusal(identity, read=_host(max="0"))
    assert why is not None
    # The setting, its value, where it lives, and the fix that undoes it.
    assert "user.max_user_namespaces is 0" in why
    assert "/proc/sys/user/max_user_namespaces" in why
    assert "sudo sysctl -w user.max_user_namespaces=" in why
    assert "/etc/sysctl.d/" in why
    assert "binds root too" in why
    if identity is not None:
        # Who it would have run as: never root, so nothing falls back to 0.
        assert "uid 1234 (gid 2345, from sudo), never as root" in why


def test_a_host_that_allows_them_refuses_nothing():
    assert user_namespace_refusal(None, read=_host(max="63000", clone="1",
                                                   apparmor="1")) is None
    # Absent files (another kernel, not Linux): nothing is refused on a guess.
    assert user_namespace_refusal(None, read=_host()) is None


def test_debian_s_switch_refuses_a_user_and_not_root():
    why = user_namespace_refusal(None, read=_host(max="63000", clone="0"))
    assert why is not None and "kernel.unprivileged_userns_clone = 0" in why
    assert "sudo sysctl -w kernel.unprivileged_userns_clone=1" in why
    assert "Run naZelo as root" in why
    # Root's bwrap creates the namespace holding CAP_SYS_ADMIN: let through.
    assert user_namespace_refusal(_ALICE, read=_host(max="63000", clone="0")) is None


def test_a_set_uid_bwrap_is_not_refused_by_the_switch(tmp_path, monkeypatch):
    bwrap = tmp_path / "bwrap"
    bwrap.write_text("", encoding="utf-8")
    real_stat = os.stat

    def stat(path, *a, **k):
        if str(path) == str(bwrap):
            return os.stat_result((0o104755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_stat(path, *a, **k)
    monkeypatch.setattr(backends.os, "stat", stat)
    assert user_namespace_refusal(None, bwrap=str(bwrap),
                                  read=_host(max="63000", clone="0")) is None


def test_ubuntu_s_apparmor_rule_is_not_decided_from_the_setting_alone():
    """A profile can lift it for bwrap alone: only an attempt tells."""
    assert user_namespace_refusal(None, read=_host(max="63000", apparmor="1")) is None


# --- what a bwrap that failed said ------------------------------------------------


def test_enospc_from_bwrap_names_the_limit_even_when_it_is_not_0():
    said = "bwrap: Creating new namespace failed: No space left on device"
    why = explain_userns_failure(said, _ALICE, read=_host(max="12"))
    assert why is not None
    assert "user.max_user_namespaces is 12 and none is left" in why and said in why
    assert "user.max_user_namespaces is 0 " in explain_userns_failure(
        said, None, read=_host(max="0"))


def test_apparmor_is_named_only_when_it_is_the_cause():
    said = "bwrap: setting up uid map: Permission denied"
    why = explain_userns_failure(said, None, bwrap="/usr/bin/bwrap",
                                 read=_host(max="63000", apparmor="1"))
    assert why is not None
    assert "kernel.apparmor_restrict_unprivileged_userns = 1" in why
    assert "nazelo apparmor-profile" in why and "Run naZelo as root" in why
    assert "Do not set kernel.apparmor_restrict_unprivileged_userns=0" in why
    # The restriction off, or root's bwrap, or another failure: not AppArmor.
    assert explain_userns_failure(said, None, read=_host(max="63000", apparmor="0")) is None
    assert explain_userns_failure(said, _ALICE, read=_host(max="63000", apparmor="1")) is None
    assert explain_userns_failure("bwrap: execvp x: No such file or directory", None,
                                  read=_host(max="63000", apparmor="1")) is None


def test_a_full_disk_is_not_a_user_namespace_limit():
    assert explain_userns_failure("bwrap: write: No space left on device", None,
                                  read=_host(max="63000")) is None


# --- the probe and the backends say the same, before anything exists ------------


def test_the_probe_reports_the_setting_before_its_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(backends, "workload_identity", lambda: _ALICE)
    monkeypatch.setattr(backends.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(backends.platform, "system", lambda: "Linux")
    # Measured to work earlier in this process; the setting changed since.
    monkeypatch.setattr(backends, "_FS_LAUNCHER_WORKS",
                        (backends._caller_identity(), _ALICE))
    monkeypatch.setattr(backends, "_read_first_line", _host(max="0"))
    ok, why = backends.fs_launcher_status()
    assert not ok and "user.max_user_namespaces is 0" in why
    # `nazelo backends` and `nazelo info` print the probe's reason.
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=60,
                             capabilities=frozenset({"exec"}))
    assert TrustLevel1Backend(workspace_path=tmp_path, profile=profile).probe().reason == why


def _profile(level):
    return SandboxProfile(trust_level=level, owner="t", ttl_seconds=600,
                          capabilities=frozenset({"exec", "fs:read:workspace"}))


@pytest.mark.parametrize("cls, level", [(TrustLevel1Backend, TrustLevel.LOCAL),
                                        (TrustLevel2Backend, TrustLevel.CONTAINED)],
                         ids=["TL1", "TL2"])
def test_a_backend_refuses_before_its_evidence_or_state_exist(cls, level, tmp_path,
                                                              monkeypatch):
    monkeypatch.setattr(backends, "workload_identity", lambda: _ALICE)
    monkeypatch.setattr(backends, "_read_first_line", _host(max="0"))
    monkeypatch.setattr(backends.shutil, "which", lambda name: f"/usr/bin/{name}")

    def nothing_may_start(*a, **k):
        raise AssertionError("a process was started for a refused run")
    monkeypatch.setattr(backends.subprocess, "Popen", nothing_may_start)
    monkeypatch.setattr(backends, "_spawn_and_wait", nothing_may_start)
    events: list = []

    class _Rec:
        def record_sandbox_event(self, event, details):
            events.append(event)
            return True

    state = tmp_path / "state"
    ws = tmp_path / "ws"
    ws.mkdir()
    backend = cls(workspace_path=ws, profile=_profile(level), state_dir=str(state),
                  evidence_recorder=_Rec())
    with pytest.raises(RuntimeError, match=r"user\.max_user_namespaces is 0"):
        backend.execute(ExecutionRequest(command=["id"]))
    assert events == []
    assert not (state.exists() and list(state.glob("*.json")))


@pytest.mark.parametrize("cls, level", [(TrustLevel1Backend, TrustLevel.LOCAL),
                                        (TrustLevel2Backend, TrustLevel.CONTAINED)],
                         ids=["TL1", "TL2"])
@pytest.mark.parametrize("why", [
    "Ubuntu's AppArmor restriction refused bwrap "
    "(kernel.apparmor_restrict_unprivileged_userns = 1)",
    "bwrap (bubblewrap) is not installed or not on PATH",
], ids=["apparmor", "no-bwrap"])
def test_what_only_the_measured_probe_sees_refuses_before_anything_exists(
        cls, level, why, tmp_path, monkeypatch):
    """No setting says AppArmor refuses bwrap: TL1 read the settings alone, so
    a library caller under the restriction got bwrap's raw error after a
    sealed sandbox.create and a state file. Both levels ask the probe."""
    monkeypatch.setattr(backends, "workload_identity", lambda: _ALICE)
    monkeypatch.setattr(backends, "_read_first_line", _host(max="63000", apparmor="1"))
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (False, why))

    def nothing_may_start(*a, **k):
        raise AssertionError("a process was started for a refused run")
    monkeypatch.setattr(backends.subprocess, "Popen", nothing_may_start)
    monkeypatch.setattr(backends, "_spawn_and_wait", nothing_may_start)
    events: list = []

    class _Rec:
        def record_sandbox_event(self, event, details):
            events.append(event)
            return True

    state = tmp_path / "state"
    ws = tmp_path / "ws"
    ws.mkdir()
    backend = cls(workspace_path=ws, profile=_profile(level), state_dir=str(state),
                  evidence_recorder=_Rec())
    with pytest.raises(RuntimeError) as refused:
        backend.execute(ExecutionRequest(command=["id"]))
    assert why.rstrip(".") in str(refused.value)
    assert events == []
    assert not (state.exists() and list(state.glob("*.json")))
