"""Root without sudo: the workload runs as nobody (65534), and runs at all.

The documented default, naZelo run by root itself with no ``SUDO_UID``, makes
the workload ``nobody`` (workload_identity). Every such run failed: bwrap, as
if set-uid, mapped the namespace's root onto the overflow id 65534 for
``--dev``, and the workload onto 65534 too, and the kernel refused the map
("setting up uid map: Invalid argument"). The run then exited 1 with no
reason and no stderr, the child bwrap left behind waited forever as root, and
``nazelo backends`` said TL1 was fine. Root and a real kernel: CI's netns job.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

from nazelo import backends
from nazelo.backends import (
    NOBODY_ID,
    TrustLevel1Backend,
    TrustLevel2Backend,
    WorkloadIdentity,
    handed_base,
    workload_identity,
)
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.protocols import ExecutionRequest, RunRefusal
from nazelo.tokens import SandboxProfile, issue_token, new_execution_profile

_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip", "iptables", "bwrap", "setpriv")
_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
_WHY += [f"{t} missing" for t in _TOOLS if shutil.which(t) is None]
if _WHY and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError("nobody-workload coverage demanded here but: " + "; ".join(_WHY))
pytestmark = pytest.mark.skipif(bool(_WHY), reason="; ".join(_WHY) or "ok")

_PRESETS = [
    pytest.param(SandboxProfile.for_dev, TrustLevel1Backend, id="dev-TL1"),
    pytest.param(SandboxProfile.for_ci, TrustLevel2Backend, id="ci-TL2"),
]

_WHO = ("import os\n"
        "open('written-by-nobody', 'w').write('x')\n"
        "print(os.getuid(), os.getgid())\n")

_CLI = [sys.executable, "-c", "from nazelo.cli import main; main()"]


class _Rec:
    def record_sandbox_event(self, event, details):
        return True


@pytest.fixture
def root_alone(monkeypatch):
    """naZelo as root itself: no sudo said who ran it, no account was named."""
    for name in ("SUDO_UID", "SUDO_GID", "SUDO_USER",
                 "NAZELO_WORKLOAD_UID", "NAZELO_WORKLOAD_GID"):
        monkeypatch.delenv(name, raising=False)
    assert workload_identity() == WorkloadIdentity(NOBODY_ID, NOBODY_ID, "nobody")


@pytest.fixture
def nobody_workspace(root_alone):
    """A workspace of nobody's, where nobody can reach it (handed_base, as
    conftest.make_workspace does), named so that the processes of a run in it
    can be found from the host."""
    path = Path(tempfile.mkdtemp(prefix=f"nazelo-nobody-{uuid.uuid4().hex}-",
                                 dir=handed_base(workload_identity())))
    os.chown(path, NOBODY_ID, NOBODY_ID)
    yield path
    shutil.rmtree(path, ignore_errors=True)


def _backend(preset, backend_cls, workspace):
    profile = new_execution_profile(preset(owner="nobody-test"))
    rec = _Rec()
    return backend_cls(workspace_path=workspace, profile=profile,
                       token=issue_token(profile),
                       egress_controller=EbpfEgressController(rec),
                       evidence_recorder=rec)


def _processes_naming(marker: str) -> list[str]:
    """Every process whose command line carries *marker*, seen from the host."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                argv = f.read()
        except OSError:
            continue
        if marker.encode() in argv:
            found.append(f"{entry}: " + argv.replace(b"\0", b" ").decode(errors="replace"))
    return found


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_root_without_sudo_runs_the_workload_as_nobody(preset, backend_cls,
                                                        nobody_workspace):
    backend = _backend(preset, backend_cls, nobody_workspace)
    assert backend.probe().ok, backend.probe().reason
    result = backend.execute(ExecutionRequest(command=["python3", "-c", _WHO], timeout=60))
    assert result.exit_code == 0, (result.stderr, result.reason)
    assert result.reason is None
    assert result.stdout.split() == [str(NOBODY_ID), str(NOBODY_ID)], result.stdout
    written = (nobody_workspace / "written-by-nobody").stat()
    assert (written.st_uid, written.st_gid) == (NOBODY_ID, NOBODY_ID)
    assert _processes_naming(nobody_workspace.name) == []


def test_the_cli_runs_a_dev_workload_as_nobody_and_backends_agrees(nobody_workspace):
    env = {k: v for k, v in os.environ.items() if k not in ("SUDO_UID", "SUDO_GID")}
    # A key of its own when the job has none in its environment: the suite's
    # is set in-process, which a command line started here does not see.
    env["NAZELO_SIGNING_KEY"] = os.environ.get("NAZELO_SIGNING_KEY") or os.urandom(32).hex()
    run = subprocess.run([*_CLI, "run", "--json", "--preset", "dev", "-w",
                          str(nobody_workspace), "id -u"],
                         capture_output=True, text=True, env=env, timeout=120)
    assert run.returncode == 0, (run.stdout, run.stderr)
    assert json.loads(run.stdout)["stdout"] == f"{NOBODY_ID}\n", run.stdout
    listed = subprocess.run([*_CLI, "backends", "--json"], capture_output=True, text=True,
                            env=env, timeout=120)
    tl1 = next(r for r in json.loads(listed.stdout) if r["trust_level"] == 1)
    assert tl1["available"], tl1


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_a_launch_that_fails_says_why_and_leaves_no_process(monkeypatch, preset, backend_cls,
                                                             nobody_workspace):
    """The old ``--dev /dev`` for nobody, put back: bwrap dies writing the
    map, and its child waits for that map. The run is refused with bwrap's
    reason, and nothing of it is left running."""
    monkeypatch.setattr(backends, "dev_mount", lambda identity: ["--dev", "/dev"])
    result = _backend(preset, backend_cls, nobody_workspace).execute(
        ExecutionRequest(command=["true"], timeout=60))
    assert result.reason is RunRefusal.SPAWN_FAILED, (result.exit_code, result.stderr)
    assert result.exit_code == -1
    assert "setting up uid map" in result.stderr, result.stderr
    assert "did not start" in result.stderr, result.stderr
    assert _processes_naming(nobody_workspace.name) == []
