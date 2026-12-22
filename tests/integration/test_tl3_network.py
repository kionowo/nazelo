"""A TL3 (gVisor) sandbox with a network, on a real kernel.

``runsc --network=host`` ran in the machine's namespace and the filter was
asked to attach there; the controller refuses that, so a TL3 run with an
allowed domain never started. And the preset that builds such a run forgot
the ``egress`` capability, so the domains it was given were never reachable.
Now the sandbox joins a namespace of its own and the filter governs it.

Needs root (namespaces, eBPF), runsc, and outbound access to example.com:

    sudo env PATH="$PATH" python -m pytest tests/integration/test_tl3_network.py
"""

from __future__ import annotations

import os
import shutil
import socket

import pytest

from nazelo.backends import GVisorExecutionBackend
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.network_rules import NetworkRule
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, set_signing_key

ALLOWED = "example.com"


def _resolves(host):
    try:
        socket.gethostbyname(host)
        return True
    except OSError:
        return False


_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
if not shutil.which("runsc"):
    _WHY.append("runsc is not on PATH")
_reason = EbpfEgressController.unavailable_reason()
if _reason is not None:
    _WHY.append(f"the eBPF egress filter cannot attach here ({_reason[0]})")
if not _resolves(ALLOWED):
    _WHY.append(f"{ALLOWED} does not resolve (no outbound DNS)")

pytestmark = pytest.mark.skipif(
    bool(_WHY), reason="networked TL3 UNVERIFIED here: " + "; ".join(_WHY))


class _Null:
    def record_sandbox_event(self, *a, **k):
        return True

    def record(self, *a, **k):
        return True


_PROBE = """
import socket
def probe(host, port):
    try:
        socket.create_connection((host, port), timeout=4).close()
        return "OPEN"
    except Exception as exc:
        return "BLOCKED"
print("allowed", probe("{host}", 443))
print("other-port", probe("{host}", 80))
print("other-host", probe("1.1.1.1", 443))
"""


@pytest.fixture(scope="module")
def outcome(tmp_path_factory):
    set_signing_key(os.urandom(32))   # module scope runs before the autouse key
    profile = SandboxProfile.for_untrusted_code(
        owner="test", ttl_seconds=600,
        extra_network_rules=(NetworkRule.allow_domain(ALLOWED, ports=[443],
                                                      transport="tcp"),))
    backend = GVisorExecutionBackend(
        workspace_path=tmp_path_factory.mktemp("ws"), profile=profile,
        egress_controller=EbpfEgressController(_Null()))
    result = backend.execute(ExecutionRequest(
        command=["python3", "-c", _PROBE.format(host=ALLOWED)], timeout=120))
    lines = dict(line.split() for line in result.stdout.splitlines() if line.strip())
    return result, lines


def test_the_run_starts_and_reaches_the_allowed_destination(outcome):
    result, lines = outcome
    assert result.exit_code == 0, result.stderr
    assert lines.get("allowed") == "OPEN", (lines, result.stderr)


def test_the_same_host_on_another_port_is_dropped(outcome):
    assert outcome[1].get("other-port") == "BLOCKED", outcome


def test_another_host_is_dropped(outcome):
    assert outcome[1].get("other-host") == "BLOCKED", outcome
