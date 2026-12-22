"""Who a TL1/TL2 workload is when naZelo runs as root, and the command line
that makes it so. Unprivileged: the command lines are built, not run; the
root CI (tests/integration/test_workload_privileges_and_raw_egress.py) runs
them against a real kernel.

uid 0 without a capability still owned every root-owned file the sandbox
could see, and wrote root's files into the user's workspace. As root the
workload now runs as the invoking user (or nobody), in a user namespace of its
own.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from nazelo import backends
from nazelo.backends import (
    NOBODY_ID,
    TrustLevel1Backend,
    TrustLevel2Backend,
    WorkloadIdentity,
    WorkloadIdentityRefused,
    _GrantPins,
    anchor_confined_argv,
    build_fs_restricted_argv,
    bwrap_index,
    bwrap_launcher,
    insert_after_bwrap,
    open_to_workload,
    workload_identity,
)
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

_IDS = ("NAZELO_WORKLOAD_UID", "NAZELO_WORKLOAD_GID", "SUDO_UID", "SUDO_GID")

_ALICE = WorkloadIdentity(1234, 2345, "sudo")
_HEAD = ["setpriv", "--ruid=1234", "--regid=2345", "--clear-groups", "--",
         "bwrap", "--unshare-user", "--add-seccomp-fd", "<fd>", "--cap-drop", "ALL"]


def _head(argv: list) -> list:
    """*argv*'s first len(_HEAD) words, the descriptor of the program that
    blocks nested user namespaces (tests/test_nested_userns.py) as ``<fd>``:
    one is made per command line. Closed here, as a launcher would."""
    head = list(argv[:len(_HEAD)])
    at = _HEAD.index("<fd>")
    if head[at - 1] == "--add-seccomp-fd" and head[at].isdigit():
        backends.release_launch_fds((int(head[at]),))
        head[at] = "<fd>"
    return head


@pytest.fixture
def as_root(monkeypatch):
    """Only workload_identity() is told it runs as root: the rest of this
    process (the state directory's owner check, say) keeps its real uid."""
    for name in _IDS:
        monkeypatch.delenv(name, raising=False)
    real = os.geteuid

    def ids(**env):
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(backends.os, "geteuid", lambda: 0)
        try:
            return workload_identity()
        finally:
            monkeypatch.setattr(backends.os, "geteuid", real)
    return ids


# --- who ------------------------------------------------------------------------


def test_not_root_there_is_no_other_identity(monkeypatch):
    monkeypatch.setattr(backends.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setenv("SUDO_GID", "1000")
    assert workload_identity() is None
    # bwrap maps the caller itself: no setpriv. --unshare-user is what it
    # does anyway, said because --disable-userns refuses to run without it.
    assert bwrap_launcher() == ["bwrap", "--unshare-user", "--disable-userns"]
    assert bwrap_launcher(nested_userns=True) == ["bwrap"]


def test_under_sudo_the_workload_is_the_invoking_user(as_root):
    assert as_root(SUDO_UID="1001", SUDO_GID="118") == WorkloadIdentity(1001, 118, "sudo")


def test_root_with_no_invoking_user_runs_the_workload_as_nobody(as_root):
    assert as_root() == WorkloadIdentity(NOBODY_ID, NOBODY_ID, "nobody")


def test_sudo_from_root_is_no_invoking_user_and_never_uid_0(as_root):
    assert as_root(SUDO_UID="0", SUDO_GID="0") == WorkloadIdentity(NOBODY_ID, NOBODY_ID,
                                                                   "nobody")


def test_an_operator_named_account_comes_first(as_root):
    ident = as_root(SUDO_UID="1001", SUDO_GID="118",
                    NAZELO_WORKLOAD_UID="200000", NAZELO_WORKLOAD_GID="200000")
    assert ident == WorkloadIdentity(200000, 200000, "NAZELO_WORKLOAD_UID")


@pytest.mark.parametrize("env", [
    {"SUDO_UID": "alice", "SUDO_GID": "1000"},
    {"SUDO_UID": "1000"},
    {"SUDO_UID": "-1", "SUDO_GID": "1000"},
    {"SUDO_UID": "4294967295", "SUDO_GID": "1000"},
    {"NAZELO_WORKLOAD_UID": "0", "NAZELO_WORKLOAD_GID": "0"},
    {"NAZELO_WORKLOAD_UID": "1500"},
    {"NAZELO_WORKLOAD_GID": "1500"},
    {"NAZELO_WORKLOAD_UID": "", "NAZELO_WORKLOAD_GID": "1500"},
])
def test_an_id_that_cannot_be_read_refuses_rather_than_falls_back(as_root, env):
    with pytest.raises(WorkloadIdentityRefused):
        as_root(**env)


# --- the command line -----------------------------------------------------------


def test_the_launcher_sets_the_real_ids_keeps_euid_0_and_unshares_the_user():
    # --ruid alone: the effective uid stays 0, which is what makes bwrap run as
    # if installed set-uid (create the namespace privileged, then drop to the
    # user). --regid: the real AND effective gid, or files would be root's
    # group. --clear-groups: root's group 0 must not follow the workload.
    assert _head(bwrap_launcher(_ALICE)) == _HEAD


def test_the_shared_launcher_starts_with_the_identity(tmp_path):
    argv = build_fs_restricted_argv(["id"], workspace_path=tmp_path, can_read_ws=True,
                                    can_write_ws=True, identity=_ALICE)
    assert _head(argv) == _HEAD
    assert argv[-2:] == ["--", "id"]
    assert argv.count("--unshare-user") == 1
    assert bwrap_index(argv) == _HEAD.index("bwrap")


def test_the_namespace_is_joined_before_the_user_namespace_exists(tmp_path):
    """nsenter (root) joins the anchor's network namespace, THEN setpriv, THEN
    bwrap creates the user namespace: the network namespace stays owned by the
    host's user namespace, where the workload holds no capability."""
    argv = anchor_confined_argv(4242, build_fs_restricted_argv(
        ["id"], workspace_path=tmp_path, can_read_ws=True, can_write_ws=False,
        identity=_ALICE))
    assert argv[:3] == ["nsenter", "--net=/proc/4242/ns/net", "--"]
    assert argv.index("nsenter") < argv.index("setpriv") < argv.index("bwrap") \
        < argv.index("--unshare-user")


def test_without_an_identity_the_launcher_is_bwrap_as_before(tmp_path):
    argv = build_fs_restricted_argv(["id"], workspace_path=tmp_path, can_read_ws=True,
                                    can_write_ws=False, identity=None)
    assert argv[0] == "bwrap" and "setpriv" not in argv and "--cap-drop" not in argv
    # The one user namespace bwrap makes without root, and no other inside it.
    assert argv[1:3] == ["--unshare-user", "--disable-userns"]


def test_options_go_right_after_bwrap_behind_the_identity():
    argv = ["nsenter", "--net=/proc/1/ns/net", "--", *_HEAD, "--", "id"]
    out = insert_after_bwrap(argv, ["--ro-bind", "/a", "/etc/hosts"])
    at = out.index("bwrap")
    assert out[at + 1:at + 4] == ["--ro-bind", "/a", "/etc/hosts"]
    assert out[-2:] == ["--", "id"]
    assert insert_after_bwrap(["sh", "-c", "true"], ["--x"]) == ["sh", "-c", "true"]


# --- what the workload is handed -------------------------------------------------


def test_a_handed_directory_is_root_s_and_readable_by_the_workload_s_group(tmp_path):
    me = WorkloadIdentity(os.getuid(), os.getgid(), "sudo")
    d = tmp_path / "gate"
    d.mkdir(mode=0o700)
    f = d / "hosts"
    f.write_text("x", encoding="utf-8")
    open_to_workload(d, me)
    open_to_workload(f, me)
    assert stat.S_IMODE(d.stat().st_mode) == 0o750      # read and search, no write
    assert stat.S_IMODE(f.stat().st_mode) == 0o640
    assert d.stat().st_gid == me.gid
    open_to_workload(d, None)                            # no identity: untouched
    assert stat.S_IMODE(d.stat().st_mode) == 0o750


def test_what_the_workload_is_handed_is_made_where_its_user_can_pass(tmp_path,
                                                                    monkeypatch):
    """Root's TMPDIR can be private: a gate made there is out of the workload's
    reach, and bwrap, opening it as that user, refuses the run."""
    private = tmp_path / "root-tmp"
    private.mkdir(mode=0o700)
    monkeypatch.setattr(backends.tempfile, "tempdir", str(private))
    assert backends.handed_base(None) is None           # not root: as before
    assert backends.handed_base(_ALICE) == "/tmp"
    private.chmod(0o711)
    tmp_path.chmod(0o711)
    if backends._searchable_by_all(str(private)):
        assert backends.handed_base(_ALICE) == str(private)


def test_a_write_grant_must_be_the_workload_s_not_root_s(tmp_path):
    """As root, "this user" for a grant is the workload's user: a write grant
    it does not own is one it could not write."""
    ws = tmp_path / "ws"
    ws.mkdir()
    granted = tmp_path / "out"
    granted.mkdir(mode=0o755)
    _GrantPins({granted}, ws, rw_mounts=frozenset({granted}), owner=os.getuid()).close()
    with pytest.raises(PermissionError, match="belongs to uid"):
        _GrantPins({granted}, ws, rw_mounts=frozenset({granted}), owner=os.getuid() + 4242)


# --- the backends, as root --------------------------------------------------------


def _proc():
    proc = MagicMock()
    proc.communicate.return_value = ("ok\n", "")
    proc.returncode = 0
    proc.pid = 7100
    return proc


@patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
@patch("nazelo.backends.subprocess.Popen")
def test_tl1_as_root_runs_the_workload_as_the_invoking_user(popen, _which, tmp_path,
                                                            monkeypatch):
    monkeypatch.setattr(backends, "workload_identity", lambda: _ALICE)
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    secret = tmp_path / "token"
    secret.write_text("s3cret", encoding="utf-8")
    popen.return_value = _proc()
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:write:workspace",
                                                     f"secret:file:{secret}"}))
    ws = tmp_path / "ws"
    ws.mkdir()
    TrustLevel1Backend(workspace_path=ws, profile=profile,
                       state_dir=str(tmp_path / "state")).execute(
        ExecutionRequest(command=["id"]))
    argv = popen.call_args[0][0]
    assert _head(argv) == _HEAD
    # Root's secret is handed over as data, not by a path the workload's user
    # cannot reach: --perms 0400 --ro-bind-data <fd> /run/secrets/token.
    at = argv.index("--ro-bind-data")
    assert argv[at - 2:at] == ["--perms", "0400"] and argv[at + 2] == "/run/secrets/token"
    assert int(argv[at + 1]) in popen.call_args[1]["pass_fds"]
    assert str(secret) not in argv


@patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
@patch("nazelo.backends.subprocess.Popen")
def test_tl2_as_root_runs_the_workload_as_the_invoking_user(popen, _which, tmp_path,
                                                            monkeypatch):
    monkeypatch.setattr(backends, "workload_identity", lambda: _ALICE)
    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))
    popen.return_value = _proc()
    ws = tmp_path / "ws"
    ws.mkdir()
    TrustLevel2Backend(
        workspace_path=ws,
        profile=SandboxProfile(trust_level=TrustLevel.CONTAINED, owner="t", ttl_seconds=600,
                               capabilities=frozenset({"exec", "fs:write:workspace"})),
        state_dir=str(tmp_path / "state"),
    ).execute(ExecutionRequest(command=["id"]))
    argv = popen.call_args[0][0]
    assert _head(argv) == _HEAD
    assert argv[-2:] == ["--", "id"]


def test_a_backend_refuses_an_unreadable_identity_before_anything_exists(tmp_path,
                                                                        monkeypatch):
    def refused():
        raise WorkloadIdentityRefused("SUDO_UID='x' is not a usable id")
    monkeypatch.setattr(backends, "workload_identity", refused)
    state = tmp_path / "state"
    ws = tmp_path / "ws"
    ws.mkdir()
    backend = TrustLevel1Backend(
        workspace_path=ws,
        profile=SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                               capabilities=frozenset({"exec", "fs:read:workspace"})),
        state_dir=str(state))
    with pytest.raises(WorkloadIdentityRefused):
        backend.execute(ExecutionRequest(command=["id"]))
    assert not list(Path(state).glob("*.json"))
