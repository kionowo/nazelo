"""permit process/secrets governance in the naZelo backend (non-KVM).

Covers the projection→enforcement seam that lets the sandbox honour a signed
permit's ``process`` section without a MicroVM:

- ``build_sandbox_env(env_allow=…)`` narrows the sandbox env to the declared
  allow-list, stripping an undeclared host secret;
- ``parse_env_allow`` / ``no_spawn`` read the caps the run projected;
- the seccomp no-spawn program has the shape bwrap consumes and, when bwrap is
  present, actually blocks a fork while allowing a direct exec.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess

import pytest

from nazelo.backends import (
    _ENV_EXECUTION_FLOOR,
    build_sandbox_env,
    no_spawn,
    parse_env_allow,
)
from nazelo.protocols import ExecutionRequest
from nazelo.seccomp_filter import no_spawn_program


def _req(env=None):
    return ExecutionRequest(command=["/usr/bin/env"], env=env or {})


def test_env_allow_strips_undeclared_secret(monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN", "leaked")
    monkeypatch.setenv("GREETING", "hi")
    env = build_sandbox_env(_req(), env_allow=["GREETING"])
    assert env.get("GREETING") == "hi"
    assert "SECRET_TOKEN" not in env  # host secret, not declared → stripped


def test_env_allow_keeps_execution_floor(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    env = build_sandbox_env(_req(), env_allow=[])  # governed, nothing declared
    # the floor a binary cannot start without stays; anything else is gone
    assert "PATH" in env
    assert set(env) <= (_ENV_EXECUTION_FLOOR | {"TMPDIR"})


def test_env_allow_filters_request_env(monkeypatch):
    # even request.env cannot smuggle an undeclared name past the permit
    env = build_sandbox_env(_req({"GREETING": "ok", "SECRET_TOKEN": "x"}),
                            env_allow=["GREETING"])
    assert env.get("GREETING") == "ok"
    assert "SECRET_TOKEN" not in env


def test_none_env_allow_is_v1_behaviour(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    env = build_sandbox_env(_req(), env_allow=None)
    assert "PATH" in env  # v1 allow-list path still works


def test_parse_env_allow_marker_semantics():
    assert parse_env_allow(["egress"]) is None            # no governance
    assert parse_env_allow(["proc:governed"]) == []       # governed, empty allow
    assert sorted(parse_env_allow(
        ["proc:governed", "env:allow:A", "env:allow:B"])) == ["A", "B"]


def test_no_spawn_reads_cap():
    assert no_spawn(["proc:no-spawn"]) is True
    assert no_spawn(["proc:governed"]) is False


def test_seccomp_program_is_well_formed():
    prog = no_spawn_program()
    assert len(prog) % 8 == 0                 # array of 8-byte sock_filter
    n = len(prog) // 8
    # arch check (3), nr load (1), x32 kill (2), four spawn compares, two returns
    assert n == 12
    # last two instructions are BPF_RET (0x06): ALLOW then ERRNO(EPERM)
    ret_allow = struct.unpack("<HBBI", prog[-16:-8])
    ret_deny = struct.unpack("<HBBI", prog[-8:])
    assert ret_allow[0] == 0x06 and ret_allow[3] == 0x7FFF0000
    assert ret_deny[0] == 0x06 and ret_deny[3] == (0x00050000 | 1)


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="bwrap not installed")
def test_seccomp_blocks_fork_allows_direct_exec():
    def run(argv, seccomp):
        cmd = ["bwrap", "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib"]
        if os.path.exists("/lib64"):
            cmd += ["--ro-bind", "/lib64", "/lib64"]
        cmd += ["--tmpfs", "/tmp", "--dev", "/dev", "--unshare-net"]
        pass_fds = ()
        if seccomp:
            r, w = os.pipe()
            os.write(w, no_spawn_program())
            os.close(w)
            os.set_inheritable(r, True)
            cmd += ["--seccomp", str(r)]
            pass_fds = (r,)
        cmd += ["--die-with-parent", "--"] + argv
        p = subprocess.run(cmd, capture_output=True, text=True, pass_fds=pass_fds)
        if pass_fds:
            os.close(pass_fds[0])
        return p

    # sh forking a child is refused with EPERM ("Cannot fork")
    blocked = run(["/usr/bin/sh", "-c", "/usr/bin/echo nope"], seccomp=True)
    assert blocked.returncode != 0
    assert "fork" in (blocked.stderr + blocked.stdout).lower()
    # a direct exec (no fork) still runs
    ok = run(["/usr/bin/echo", "direct-ok"], seccomp=True)
    assert ok.returncode == 0 and "direct-ok" in ok.stdout
