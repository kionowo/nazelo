"""`nazelo backends` says what TL4 lacks, as it does for the other levels.

It printed a bare ``--`` for TL4 and no reason, though the backend knows
exactly what it is missing (``missing_prerequisites``).
"""

from __future__ import annotations

from click.testing import CliRunner

from nazelo.backends import MicroVMExecutionBackend
from nazelo.cli import main
from nazelo.tokens import SandboxProfile, TrustLevel


def _tl4() -> MicroVMExecutionBackend:
    return MicroVMExecutionBackend(profile=SandboxProfile(
        trust_level=TrustLevel.HARDENED, capabilities=frozenset({"exec"}),
        ttl_seconds=60, owner="t"))


def test_tl4_says_what_it_lacks(monkeypatch):
    monkeypatch.setattr(MicroVMExecutionBackend, "missing_prerequisites",
                        lambda self: ["firecracker", "/dev/kvm"])
    probe = _tl4().probe()
    assert not probe.ok
    assert probe.reason == "TL4 (Firecracker) cannot run here; missing: firecracker; /dev/kvm"

    lines = CliRunner().invoke(main, ["backends"]).output.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("4 "))
    assert lines[at].rstrip().endswith("--")
    assert "missing: firecracker; /dev/kvm" in lines[at + 1]


def test_a_ready_tl4_says_nothing_more(monkeypatch):
    monkeypatch.setattr(MicroVMExecutionBackend, "missing_prerequisites", lambda self: [])
    probe = _tl4().probe()
    assert probe.ok and probe.reason == ""
