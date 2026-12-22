"""``fs:no-default-binds`` (``nazelo run --no-default-binds``): the sandbox reads
only what the permit grants.

By default every sandbox mounts the host's programs and libraries read-only
(TL1 ``/usr``, ``/lib``, ``/lib64``; TL2 ``_FS_RUNTIME_DIRS``; TL3
``_RUNSC_HOST_DIRS``), so whatever lies there — ``/usr/local/lib`` included — is
readable by the workload. With the capability none is mounted; only the links a
merged-/usr host has at its root (``/lib64`` → ``usr/lib64``) are made again,
and the caller grants the command, its loader and its libraries. Without the
capability nothing changes.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from nazelo import backends
from nazelo.backends import (
    _FS_RUNTIME_DIRS,
    NO_DEFAULT_BINDS,
    GVisorExecutionBackend,
    TrustLevel1Backend,
    TrustLevel2Backend,
    _root_links,
    _runsc_host_mounts,
    _runsc_rootfs,
    build_fs_restricted_argv,
    default_binds,
    probe_tl3,
)
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

_REAL_TRIAL = backends._runsc_trial


def test_the_capability_turns_the_default_binds_off_and_nothing_else_does():
    assert default_binds(frozenset({"exec", "fs:read:workspace"}))
    assert default_binds(None)
    assert not default_binds(frozenset({"exec", NO_DEFAULT_BINDS}))


def _ro_binds(argv: list[str]) -> list[str]:
    return [argv[i + 1] for i, a in enumerate(argv) if a == "--ro-bind"]


def test_without_it_tl2_mounts_the_runtime_dirs_as_before(tmp_path):
    argv = build_fs_restricted_argv(["x"], workspace_path=tmp_path, can_read_ws=True,
                                    can_write_ws=False)
    assert [d for d in _FS_RUNTIME_DIRS if Path(d).exists()] == [
        d for d in _ro_binds(argv) if d in _FS_RUNTIME_DIRS]
    assert "--symlink" not in argv


def test_with_it_tl2_mounts_none_of_them_and_makes_the_root_links(tmp_path):
    argv = build_fs_restricted_argv(["x"], workspace_path=tmp_path, can_read_ws=True,
                                    can_write_ws=False, system_binds=False)
    assert not set(_ro_binds(argv)) & set(_FS_RUNTIME_DIRS)
    links = [(argv[i + 2], argv[i + 1]) for i, a in enumerate(argv) if a == "--symlink"]
    assert links == _root_links()
    assert all(os.path.islink(p) and os.readlink(p) == t for p, t in links)


def test_tl3_makes_the_root_links_in_its_rootfs_and_mounts_nothing_of_the_host(tmp_path):
    rootfs = tmp_path / "rootfs"
    mounts = _runsc_rootfs(str(rootfs), system_binds=False)
    assert [m["destination"] for m in mounts] == ["/proc", "/tmp", "/dev"]
    assert _runsc_host_mounts(system_binds=False) == []
    made = sorted(p.name for p in rootfs.iterdir())
    assert made == sorted(["dev", *(p.lstrip("/") for p, _ in _root_links())])
    for path, target in _root_links():
        assert os.readlink(rootfs / path.lstrip("/")) == target
    # Without the capability: the stubs and the host mounts, as before.
    before = tmp_path / "before"
    assert _runsc_rootfs(str(before)) == mounts
    assert [m["destination"] for m in _runsc_host_mounts()] == [
        d for d in backends._RUNSC_HOST_DIRS if os.path.isdir(d)]


def test_the_cli_refuses_it_where_it_would_change_nothing():
    from nazelo.cli import main

    result = CliRunner().invoke(main, ["run", "-t", "4", "--no-default-binds", "true"])
    assert result.exit_code == 1
    assert "trust levels 1 to 3" in result.output and "Nothing ran" in result.output


# --- Measured: what a sandbox without default binds needs to start ----------


def _sh() -> Path:
    found = shutil.which("sh")
    if not found or not shutil.which("ldd"):
        pytest.skip("needs sh and ldd")
    return Path(os.path.realpath(found))


def _loader_and_libraries(binary: Path) -> set[str]:
    """The directories (no link in them) of *binary*'s loader and libraries,
    as ``ldd`` resolves them, and of where each one's link leads."""
    out = subprocess.run(["ldd", str(binary)], capture_output=True, text=True, check=True).stdout
    dirs: set[str] = set()
    for path in re.findall(r"(/\S+)\s+\(0x", out):
        dirs.add(os.path.realpath(os.path.dirname(path)))
        dirs.add(os.path.dirname(os.path.realpath(path)))
    return dirs


def _levels():
    return [
        pytest.param(TrustLevel.LOCAL, TrustLevel1Backend, id="TL1"),
        pytest.param(TrustLevel.CONTAINED, TrustLevel2Backend, id="TL2"),
        pytest.param(TrustLevel.ISOLATED, GVisorExecutionBackend, id="TL3"),
    ]


def _profile(level: TrustLevel, caps: set[str]) -> SandboxProfile:
    return SandboxProfile(trust_level=level, owner="t", ttl_seconds=600,
                          capabilities=frozenset({"exec", "fs:read:workspace", *caps}))


def _run(level, backend, ws: Path, caps: set[str], script: str, monkeypatch):
    if level is TrustLevel.ISOLATED:
        monkeypatch.setattr(backends, "_runsc_trial", _REAL_TRIAL)
        if platform.system() != "Linux" or shutil.which("runsc") is None or not probe_tl3(
                refresh=True).ok:
            pytest.skip("TL3 does not start here")
    sandbox = backend(workspace_path=ws, profile=_profile(level, caps))
    if level is TrustLevel.LOCAL and not backends.fs_launcher_available():
        pytest.skip("needs bwrap")
    if level is TrustLevel.CONTAINED and not sandbox.is_available():
        pytest.skip("TL2 does not start here (unshare as this user)")
    return sandbox.execute(ExecutionRequest(command=[str(_sh()), "-c", script], cwd=str(ws),
                                            timeout=120))


@pytest.mark.parametrize("level,backend", _levels())
def test_a_sandbox_without_default_binds_starts_with_its_loader_and_libraries_granted(
        tmp_path, monkeypatch, level, backend):
    sh = _sh()
    grants = {f"fs:read:{sh}", *(f"fs:read:{d}" for d in _loader_and_libraries(sh))}
    listing = f"echo {sh.parent}/*"
    result = _run(level, backend, tmp_path, {NO_DEFAULT_BINDS, *grants}, listing, monkeypatch)
    assert result.exit_code == 0, result.stderr
    # Of the host's programs, only the one granted.
    assert result.stdout.split() == [str(sh)]
    # The same run with the default binds sees the whole directory.
    before = _run(level, backend, tmp_path, grants, listing, monkeypatch)
    assert before.exit_code == 0, before.stderr
    assert len(before.stdout.split()) > 1


@pytest.mark.parametrize("level,backend", _levels())
def test_without_its_libraries_nothing_starts(tmp_path, monkeypatch, level, backend):
    sh = _sh()
    result = _run(level, backend, tmp_path, {NO_DEFAULT_BINDS, f"fs:read:{sh}"}, "echo ran",
                  monkeypatch)
    assert result.exit_code != 0
    assert "ran" not in result.stdout


@pytest.mark.parametrize("level,backend", _levels())
def test_usr_local_is_out_of_sight(tmp_path, monkeypatch, level, backend):
    present = sorted(str(p) for d in ("/usr/local/bin", "/usr/local/lib") if os.path.isdir(d)
                     for p in Path(d).iterdir())
    if not present:
        pytest.skip("nothing under /usr/local/{bin,lib} on this host")
    sh = _sh()
    grants = {f"fs:read:{sh}", *(f"fs:read:{d}" for d in _loader_and_libraries(sh))}
    script = ("for f in /usr/local/bin/* /usr/local/lib/*; do [ -e \"$f\" ] && echo \"$f\"; done;"
              " true")
    result = _run(level, backend, tmp_path, {NO_DEFAULT_BINDS, *grants}, script, monkeypatch)
    assert result.exit_code == 0, result.stderr
    assert result.stdout.split() == []
    before = _run(level, backend, tmp_path, grants, script, monkeypatch)
    assert before.stdout.split(), before.stderr
