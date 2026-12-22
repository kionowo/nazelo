"""The L7 stream proxy under the eBPF bypass lock, in a real network namespace.

Three guarantees that cannot be shown without CAP_SYS_ADMIN, and which were
proven once by hand (`nazelo-trust/examples/conclusive/run_l7.sh`) and never
again:

1. **The bypass lock** — the eBPF allow-list is the proxy address ALONE, so the
   workload's only egress path is the proxy. A direct connection to the real
   target IP is dropped by the kernel.
2. **L7 enforcement** — the proxy admits a host the policy allows and drops one
   it does not, reading the destination from the TLS SNI without terminating.
3. **Sealing** — every decision is sealed, which is what the attestation lifts
   into `l7.enforced`.

A one-off proof is a proof about one afternoon. This runs in the privileged
job, so the guarantee is continuous.

The three probes run once, in the fixture, and each test reads a recorded
result: a test that probed for itself would depend on the order it ran in.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import shutil
import socket
import subprocess
import threading

import pytest

from nazelo.backends import (
    _LOCAL_ANCHORS,
    start_network_anchor,
    stop_network_anchor,
)
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.l7_integration import L7ProxyManager, proxy_egress_rules
from nazelo.l7_proxy import HostPolicy

#: The host the contract allows, and one it does not. Both need to resolve: the
#: allowed one is actually reached, the forbidden one only has to be asked for.
ALLOWED_HOST = "example.com"
FORBIDDEN_HOST = "example.org"


def _can_enter_namespaces() -> bool:
    """CAP_SYS_ADMIN is required to nsenter into another netns."""
    try:
        return subprocess.run(
            ["nsenter", "--net=/proc/1/ns/net", "--", "true"],
            capture_output=True, timeout=5,
        ).returncode == 0
    except Exception:
        return False


def _resolves(host: str) -> bool:
    try:
        socket.gethostbyname(host)
        return True
    except OSError:
        return False


_WHY_SKIPPED = []
if not shutil.which("nsenter"):
    _WHY_SKIPPED.append("nsenter is not on PATH")
elif not _can_enter_namespaces():
    _WHY_SKIPPED.append("cannot enter a network namespace (CAP_SYS_ADMIN missing)")
_reason = EbpfEgressController.unavailable_reason()
if _reason is not None:
    _WHY_SKIPPED.append(f"the eBPF egress filter cannot attach here ({_reason[0]})")
if not _resolves(ALLOWED_HOST):
    # Not a detail: check 1 proves the workload REACHES the allowed host. With
    # no outbound DNS there is nothing to reach and the check would pass by
    # being unable to run.
    _WHY_SKIPPED.append(f"{ALLOWED_HOST} does not resolve (no outbound DNS)")

_UNVERIFIED = (
    "L7 in-sandbox interposition is UNVERIFIED on this machine: "
    + "; ".join(_WHY_SKIPPED)
    + ". This is absent coverage, not a pass."
)

# A skip is invisible. Where the coverage is expected — the privileged CI job,
# the privileged dev container — NAZELO_REQUIRE_NETNS_COVERAGE=1 turns a missing
# prerequisite into a collection error rather than a quiet green.
if _WHY_SKIPPED and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError(
        _UNVERIFIED + " NAZELO_REQUIRE_NETNS_COVERAGE=1 demands it run here: "
        "grant the prerequisites (root + CAP_SYS_ADMIN + outbound DNS) or unset "
        "the variable to accept the gap."
    )

pytestmark = pytest.mark.skipif(bool(_WHY_SKIPPED), reason=_UNVERIFIED)


class _NullRecorder:
    def record_sandbox_event(self, *args, **kwargs):
        return True


def _tls_probe(dst_ip: str, sni: str) -> str:
    """A TLS client that reports OPEN or BLOCKED, run inside the namespace."""
    return f"""
import socket, ssl
try:
    raw = socket.create_connection(("{dst_ip}", 443), timeout=6)
    ss = ssl.create_default_context().wrap_socket(raw, server_hostname="{sni}")
    ss.sendall(b"GET / HTTP/1.1\\r\\nHost: {sni}\\r\\nConnection: close\\r\\n\\r\\n")
    head = ss.recv(20); ss.close()
    print("OPEN", head[:15])
except Exception as exc:
    print("BLOCKED", type(exc).__name__)
"""


def _in_netns(pid: int, code: str) -> str:
    done = subprocess.run(
        ["nsenter", f"--net=/proc/{pid}/ns/net", "python3", "-c", code],
        capture_output=True, text=True, timeout=30,
    )
    return (done.stdout.strip() or done.stderr.strip()[:200])


@pytest.fixture(scope="module")
def interposed():
    """One sandbox, one proxy, one bypass lock, and the three probes run once."""
    real_ip = socket.gethostbyname(ALLOWED_HOST)
    sandbox_id = "l7-integration"
    anchor_name, pid = start_network_anchor(sandbox_id, connected=True)
    host_ip = str(list(ipaddress.ip_network(_LOCAL_ANCHORS[anchor_name].subnet).hosts())[0])

    manager = L7ProxyManager(
        policy_map={
            ALLOWED_HOST: HostPolicy(
                host=ALLOWED_HOST, allowed_methods=("GET",), protocol="tls"
            )
        },
        recorder=_NullRecorder(),
    )
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def _serve():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(manager.start(host_ip, 443))
        ready.set()
        loop.run_forever()

    threading.Thread(target=_serve, daemon=True).start()
    assert ready.wait(5), "the L7 proxy did not start on the anchor address"

    controller = EbpfEgressController(_NullRecorder())
    controller.attach(
        sandbox_id, frozenset({"egress"}), netns_pid=pid,
        network_rules=tuple(proxy_egress_rules(host_ip, 443)),
    )

    try:
        results = {
            "through_the_proxy": _in_netns(pid, _tls_probe(host_ip, ALLOWED_HOST)),
            "straight_at_the_real_ip": _in_netns(pid, _tls_probe(real_ip, ALLOWED_HOST)),
            "forbidden_host": _in_netns(pid, _tls_probe(host_ip, FORBIDDEN_HOST)),
        }
    finally:
        controller.detach(sandbox_id, pid)
        asyncio.run_coroutine_threadsafe(manager.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        stop_network_anchor(anchor_name)

    results["decisions"] = {d["host"]: d["action"] for d in manager.decisions}
    yield results


def test_the_allowed_host_is_reached_through_the_proxy(interposed):
    """The proxy is a path out, not a wall: the contract's host still works."""
    assert interposed["through_the_proxy"].startswith("OPEN"), interposed


def test_a_direct_connection_to_the_real_ip_is_dropped_by_the_kernel(interposed):
    """The bypass lock. The allow-list is the proxy address alone, so a client
    that ignores the proxy reaches nothing — the interposition is not advisory."""
    assert interposed["straight_at_the_real_ip"].startswith("BLOCKED"), interposed


def test_a_host_the_policy_forbids_is_dropped_by_the_proxy(interposed):
    """Reaching the proxy is not being allowed through it. An unlisted host gets
    the deny-all default, read from the TLS SNI without terminating."""
    assert interposed["forbidden_host"].startswith("BLOCKED"), interposed


def test_both_decisions_are_sealed_with_their_verdict(interposed):
    """What the attestation lifts into `l7.enforced`. An unsealed decision is a
    guarantee nobody outside this process can check."""
    assert interposed["decisions"].get(ALLOWED_HOST) == "allow", interposed
    assert interposed["decisions"].get(FORBIDDEN_HOST) == "block", interposed
