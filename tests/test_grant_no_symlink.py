"""A granted path holds no symbolic link, and is mounted as it was checked.

naZelo mounts where a granted path leads. A path holding a link — or one a
component of which became a link between naZelo's check and the mount —
handed the workload wherever the link points: a caller's run directories
(`fs:write:<run-dir>`) are checked by that caller, and the window between that
check and the mount was naZelo's to close. Now a granted path with a link in
it is refused, and each one is opened component by component without
following a link and mounted from that descriptor (`--bind-fd`); one absent
then is never mounted by name. runsc mounts by name: no sandbox may hold a
read-write mount on the way to such a grant, and what is left — a process of
the host swapping it — is the accepted risk, tested as such.
"""

from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

import pytest

from nazelo import backends
from nazelo.backends import (
    GVisorExecutionBackend,
    _check_fs_access,
    _GrantPins,
    build_fs_restricted_argv,
    probe_tl3,
)
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

linux_only = pytest.mark.skipif(platform.system() != "Linux", reason="O_PATH is Linux's")

#: The real one: every test's fixture stands it in for the others.
_REAL_TRIAL = backends._runsc_trial


def _req(cwd: Path) -> ExecutionRequest:
    return ExecutionRequest(command=["/bin/true"], cwd=str(cwd), timeout=30)


def _layout(tmp_path: Path) -> tuple[Path, Path, Path]:
    ws = tmp_path / "ws"
    ws.mkdir()
    granted = tmp_path / "cache" / "run"
    granted.mkdir(parents=True)
    (granted / "mine").write_text("checked", encoding="utf-8")
    evil = tmp_path / "evil" / "run"
    evil.mkdir(parents=True)
    (evil / "theirs").write_text("elsewhere", encoding="utf-8")
    return ws, granted, evil


def _swap(tmp_path: Path) -> Path:
    """`cache` moved away and replaced by a link to `evil`: the granted path
    now leads elsewhere by the same name."""
    moved = tmp_path / "moved"
    os.rename(tmp_path / "cache", moved)
    (tmp_path / "cache").symlink_to(tmp_path / "evil")
    return moved / "run"


@linux_only
@pytest.mark.parametrize("grant", ["fs:write:LINK/run", "fs:read:LINK/run", "fs:write:LINK",
                                   "fs:write:relative/run"])
def test_a_granted_path_holding_a_link_is_refused(tmp_path, grant):
    ws, granted, _ = _layout(tmp_path)
    (tmp_path / "link").symlink_to(tmp_path / "cache")
    cap = grant.replace("LINK", str(tmp_path / "link"))
    with pytest.raises(PermissionError, match="symbolic link|not absolute"):
        _check_fs_access(frozenset({"fs:read:workspace", cap}), _req(ws), ws)
    _, _, read, write = _check_fs_access(
        frozenset({"fs:read:workspace", f"fs:write:{granted}"}), _req(ws), ws)
    assert granted in write and granted in read


@linux_only
def test_a_component_swapped_for_a_link_after_the_check_is_not_followed(tmp_path):
    ws, granted, _ = _layout(tmp_path)
    pins = _GrantPins({granted}, ws)
    [fd] = pins.fds()
    source = f"/proc/self/fd/{fd}"
    checked = _swap(tmp_path)
    # The descriptor is of what was checked; the name now leads elsewhere.
    assert sorted(os.listdir(source)) == ["mine"]
    assert sorted(os.listdir(granted)) == ["theirs"]
    (Path(source) / "written").write_text("x", encoding="utf-8")
    assert (checked / "written").exists() and not (tmp_path / "evil" / "run" / "written").exists()
    pins.close()
    # Opened after the swap: refused, whichever component is the link.
    with pytest.raises(PermissionError, match="symbolic link"):
        _GrantPins({granted}, ws)


@linux_only
def test_bwrap_binds_a_grant_from_its_descriptor(tmp_path):
    ws, granted, _ = _layout(tmp_path)
    pins = _GrantPins({granted}, ws)
    argv = build_fs_restricted_argv(
        ["true"], workspace_path=ws, can_read_ws=True, can_write_ws=False,
        allowed_read={granted}, allowed_write={granted}, pins=pins)
    [fd] = pins.fds()
    i = argv.index("--bind-fd")
    assert argv[i:i + 3] == ["--bind-fd", str(fd), str(granted)]
    assert str(granted) not in argv[:i]  # never by name
    pins.close()


@linux_only
def test_a_path_another_user_could_change_is_refused(tmp_path):
    ws, granted, _ = _layout(tmp_path)
    (tmp_path / "cache").chmod(0o777)  # writable by anyone, not sticky
    try:
        with pytest.raises(PermissionError, match="another user"):
            _GrantPins({granted}, ws)
        (tmp_path / "cache").chmod(0o1777)  # sticky, like /tmp: entries are their owner's
        _GrantPins({granted}, ws).close()
    finally:
        (tmp_path / "cache").chmod(0o755)


def _owned_by(monkeypatch, path: Path, uid: int) -> None:
    """*path* seen, through its descriptor, as uid *uid*'s (fstat simulated:
    a test cannot chown to another user)."""
    target = os.stat(path, follow_symlinks=False).st_ino
    real = os.fstat

    def fstat(fd):
        st = real(fd)
        if st.st_ino != target:
            return st
        fields = list(st[:10])
        fields[4] = uid
        return os.stat_result(fields)

    monkeypatch.setattr(backends.os, "fstat", fstat)


@linux_only
@pytest.mark.parametrize("by_descriptor", [True, False])
def test_a_grant_of_another_uid_under_a_sticky_directory_is_refused(
        tmp_path, monkeypatch, by_descriptor):
    """Under `/tmp` (sticky, anyone may write), another user's entry is
    theirs to rename and to swap for a link before TL3 mounts it by name."""
    ws, granted, _ = _layout(tmp_path)
    (tmp_path / "cache").chmod(0o1777)
    try:
        _owned_by(monkeypatch, granted, os.geteuid() + 4242)
        with pytest.raises(PermissionError, match="belongs to uid"):
            _GrantPins({granted}, ws, by_descriptor=by_descriptor,
                       rw_mounts=frozenset({granted}))
        with pytest.raises(PermissionError, match="belongs to uid"):  # read-only too
            _GrantPins({granted}, ws, by_descriptor=by_descriptor)
    finally:
        (tmp_path / "cache").chmod(0o755)


@linux_only
def test_a_refusal_names_the_directory_and_the_fix(tmp_path, monkeypatch):
    """A toolchain installed under a directory others may write to (GitHub's
    /opt/hostedtoolcache): the refusal says which one, and what to type."""
    ws, granted, _ = _layout(tmp_path)
    cache = tmp_path / "cache"
    cache.chmod(0o777)
    try:
        with pytest.raises(PermissionError) as refused:
            _GrantPins({granted}, ws)
        message = str(refused.value)
        assert f"'{cache}', on the way to it" in message
        assert "its group and others" in message and "mode 777" in message
        assert f"Fix: `chmod go-w {cache}`" in message
    finally:
        cache.chmod(0o755)
    granted.chmod(0o757)
    with pytest.raises(PermissionError, match=rf"Fix: `chmod go-w {granted}`"):
        _GrantPins({granted}, ws)
    granted.chmod(0o755)
    _owned_by(monkeypatch, cache, os.geteuid() + 4242)
    with pytest.raises(PermissionError, match=rf"`sudo chown root {cache}`"):
        _GrantPins({granted}, ws)


@linux_only
def test_the_grant_itself_must_be_this_users_and_closed_to_others(tmp_path, monkeypatch):
    ws, granted, _ = _layout(tmp_path)
    granted.chmod(0o775)
    with pytest.raises(PermissionError, match="writable by its group or by others"):
        _GrantPins({granted}, ws, rw_mounts=frozenset({granted}))
    granted.chmod(0o700)
    if os.geteuid() != 0:  # run as root, root is this user: nothing to tell apart
        _owned_by(monkeypatch, granted, 0)
        # Root's: read-only it may be (an interpreter's path); written, never.
        with pytest.raises(PermissionError, match="not to this user"):
            _GrantPins({granted}, ws, rw_mounts=frozenset({granted}))
        _GrantPins({granted}, ws).close()
    _owned_by(monkeypatch, granted, os.geteuid() + 4242)
    with pytest.raises(PermissionError, match="nor to root"):
        _GrantPins({granted}, ws)


@linux_only
def test_verify_says_when_a_pinned_path_now_leads_elsewhere(tmp_path):
    ws, granted, _ = _layout(tmp_path)
    pins = _GrantPins({granted}, ws, by_descriptor=False)
    assert pins.source(granted) == str(granted)  # runsc: by name
    pins.verify()
    _swap(tmp_path)
    with pytest.raises(PermissionError, match="symbolic link|changed"):
        pins.verify()
    pins.close()


def _racing(monkeypatch, tmp_path) -> list[Path]:
    """The window itself: the path becomes a link right after naZelo pinned it,
    before the sandbox mounts it."""
    moved: list[Path] = []
    pin = _GrantPins.__init__

    def racing(self, paths, workspace, **kw):
        pin(self, paths, workspace, **kw)
        if not moved:
            moved.append(_swap(tmp_path))

    monkeypatch.setattr(_GrantPins, "__init__", racing)
    return moved


@pytest.mark.skipif(not backends.fs_launcher_available() or platform.system() != "Linux",
                    reason="really launches bwrap")
def test_with_bwrap_a_grant_swapped_mid_run_mounts_what_was_checked(tmp_path, monkeypatch):
    ws, granted, evil = _layout(tmp_path)
    moved = _racing(monkeypatch, tmp_path)
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace",
                                                     f"fs:write:{granted}"}))
    result = backends.TrustLevel1Backend(workspace_path=ws, profile=profile).execute(
        ExecutionRequest(command=["sh", "-c", f"ls {granted}; echo x > {granted}/out"],
                         cwd=str(ws), timeout=120))
    assert result.exit_code == 0, result.stderr
    assert result.stdout.split() == ["mine"]  # it saw what was checked
    assert (moved[0] / "out").exists()
    assert not (evil / "out").exists()


@pytest.mark.skipif(platform.system() != "Linux" or shutil.which("runsc") is None,
                    reason="needs gVisor's runsc")
def test_at_tl3_a_grant_swapped_before_runsc_starts_is_refused(tmp_path, monkeypatch):
    """runsc mounts by name and follows a link: a path changed after the pin
    is caught just before runsc starts, and nothing runs."""
    monkeypatch.setattr(backends, "_runsc_trial", _REAL_TRIAL)
    if not probe_tl3(refresh=True).ok:
        pytest.skip("TL3 does not start here")
    ws, granted, evil = _layout(tmp_path)
    _racing(monkeypatch, tmp_path)
    profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace",
                                                     f"fs:write:{granted}"}))
    try:
        result = GVisorExecutionBackend(workspace_path=ws, profile=profile).execute(
            ExecutionRequest(command=["/bin/sh", "-c", f"echo x > {granted}/out"],
                             cwd=str(ws), timeout=120))
    except PermissionError as exc:
        assert "changed" in str(exc) or "symbolic link" in str(exc)
    else:
        assert result.exit_code != 0, result.stdout
        assert "changed" in result.stderr or "symbolic link" in result.stderr, result.stderr
    assert not (evil / "out").exists()


@linux_only
def test_a_grant_absent_when_pinned_is_never_mounted_by_name(tmp_path):
    ws, _, evil = _layout(tmp_path)
    absent = tmp_path / "cache" / "later"
    pins = _GrantPins({absent}, ws)
    absent.symlink_to(evil)  # created meanwhile, as a link
    argv = build_fs_restricted_argv(
        ["true"], workspace_path=ws, can_read_ws=True, can_write_ws=False,
        allowed_read={absent}, allowed_write={absent}, pins=pins)
    assert str(absent) not in argv and not pins.pinned(absent)
    pins.close()
    with pytest.raises(PermissionError, match="never by name"):
        build_fs_restricted_argv(
            ["true"], workspace_path=ws, can_read_ws=True, can_write_ws=False,
            allowed_read=set(), allowed_write={evil})


@pytest.mark.skipif(not backends.fs_launcher_available() or platform.system() != "Linux",
                    reason="really launches bwrap")
def test_with_bwrap_a_grant_created_as_a_link_after_the_pin_writes_nothing_outside(
        tmp_path, monkeypatch):
    ws, _, evil = _layout(tmp_path)
    absent = tmp_path / "cache" / "later"
    pin = _GrantPins.__init__

    def racing(self, paths, workspace, **kw):
        pin(self, paths, workspace, **kw)
        if not absent.is_symlink():
            absent.symlink_to(evil)

    monkeypatch.setattr(_GrantPins, "__init__", racing)
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace",
                                                     f"fs:write:{absent}"}))
    backends.TrustLevel1Backend(workspace_path=ws, profile=profile).execute(
        ExecutionRequest(command=["sh", "-c", f"echo x > {absent}/MARKER"],
                         cwd=str(ws), timeout=120))
    assert not (evil / "MARKER").exists()


@linux_only
def test_a_by_name_grant_below_a_read_write_mount_is_refused(tmp_path):
    """TL3 mounts by name: a sandbox that can write a directory on the way
    could swap it. Its own mounts first, then another sandbox's, either
    order; once the other's run is over, it is allowed."""
    ws, granted, _ = _layout(tmp_path)
    cache = tmp_path / "cache"
    with pytest.raises(PermissionError, match="contains a directory on its way"):
        _GrantPins({granted}, ws, by_descriptor=False, rw_mounts=frozenset({cache}))
    tl3 = _GrantPins({granted}, ws, by_descriptor=False, rw_mounts=frozenset({granted}))
    with pytest.raises(PermissionError, match="mounted by name by a running TL3"):
        _GrantPins(set(), ws, rw_mounts=frozenset({cache}))
    tl3.close()
    other = _GrantPins(set(), ws, rw_mounts=frozenset({cache}))
    with pytest.raises(PermissionError, match="contains a directory on its way"):
        _GrantPins({granted}, ws, by_descriptor=False, rw_mounts=frozenset({granted}))
    other.close()
    # Beside it, not above it: two runs' own directories never conflict.
    sibling = cache / "run2"
    sibling.mkdir()
    a = _GrantPins({granted}, ws, by_descriptor=False, rw_mounts=frozenset({granted}))
    b = _GrantPins({sibling}, ws, by_descriptor=False, rw_mounts=frozenset({sibling}))
    assert id(a) in backends._LIVE and id(b) in backends._LIVE
    a.close()
    b.close()
    assert id(a) not in backends._LIVE and id(b) not in backends._LIVE


@pytest.mark.skipif(platform.system() != "Linux" or shutil.which("runsc") is None,
                    reason="needs gVisor's runsc")
def test_at_tl3_the_window_left_is_the_hosts_own(tmp_path, monkeypatch):
    """The risk accepted (docs/REFERENCE.md, "TL3 grants by name"): runsc
    mounts by name, so a process of the host — this test, the same user,
    outside every sandbox — that swaps a component between naZelo's last
    check and runsc's mount sends the write where the link leads. No sandbox
    can do it (above); this one can already write there. If runsc ever
    mounts from a descriptor, this fails: mount from it then."""
    monkeypatch.setattr(backends, "_runsc_trial", _REAL_TRIAL)
    if not probe_tl3(refresh=True).ok:
        pytest.skip("TL3 does not start here")
    ws, granted, evil = _layout(tmp_path)
    verify = _GrantPins.verify

    def then_swap(self):
        verify(self)
        _swap(tmp_path)

    monkeypatch.setattr(_GrantPins, "verify", then_swap)
    profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace",
                                                     f"fs:write:{granted}"}))
    GVisorExecutionBackend(workspace_path=ws, profile=profile).execute(
        ExecutionRequest(command=["/bin/sh", "-c", f"echo x > {granted}/MARKER"],
                         cwd=str(ws), timeout=120))
    assert (evil / "MARKER").exists()


@pytest.mark.skipif(platform.system() != "Linux" or shutil.which("runsc") is None,
                    reason="needs gVisor's runsc")
def test_at_tl3_a_plain_grant_is_written(tmp_path, monkeypatch):
    monkeypatch.setattr(backends, "_runsc_trial", _REAL_TRIAL)
    if not probe_tl3(refresh=True).ok:
        pytest.skip("TL3 does not start here")
    ws, granted, _ = _layout(tmp_path)
    profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace",
                                                     f"fs:write:{granted}"}))
    result = GVisorExecutionBackend(workspace_path=ws, profile=profile).execute(
        ExecutionRequest(command=["/bin/sh", "-c", f"echo x > {granted}/out"],
                         cwd=str(ws), timeout=120))
    assert result.exit_code == 0, result.stderr
    assert (granted / "out").read_text(encoding="utf-8") == "x\n"
