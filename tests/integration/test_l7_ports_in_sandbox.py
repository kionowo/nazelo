"""--l7 on the contracts' own ports, in a real sandbox.

The proxy listened on 443 alone and the bypass lock opened 443 alone, so an
HTTP contract on 80 or a Modbus contract on 502 had nowhere to go. The TL1
backend now starts a listener per signed port, points the governed names at
it, and opens exactly those ports in the lock. Real namespaces, real eBPF,
real upstreams on the host (they are reached on their approved address).

    sudo env PATH="$PATH" python -m pytest tests/integration/test_l7_ports_in_sandbox.py
"""

from __future__ import annotations

import asyncio
import os
import shutil
import threading

import pytest

from nazelo.backends import TrustLevel1Backend
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.l7_proxy import HostPolicy
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel, set_signing_key

_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
if not shutil.which("bwrap"):
    _WHY.append("bwrap is not on PATH")
_r = EbpfEgressController.unavailable_reason()
if _r is not None:
    _WHY.append(f"the eBPF egress filter cannot attach here ({_r[0]})")
pytestmark = pytest.mark.skipif(bool(_WHY), reason="UNVERIFIED here: " + "; ".join(_WHY))


class _Rec:
    def __init__(self):
        self.events = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True

    def record(self, *a, **k):
        return True


def _upstreams():
    """An HTTP service on 127.0.0.1:80 and a Modbus PLC on 127.0.0.1:502."""
    loop = asyncio.new_event_loop()
    seen = {"http": [], "modbus": []}

    async def http(r, w):
        line = await r.readline()
        seen["http"].append(line.strip().decode())
        while (await r.readline()) not in (b"\r\n", b""):
            pass
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await w.drain()
        w.close()

    async def modbus(r, w):
        try:
            while True:
                hdr = await r.readexactly(6)
                body = await r.readexactly(int.from_bytes(hdr[4:6], "big"))
                seen["modbus"].append(body[1])
                w.write(hdr + body)
                await w.drain()
        except asyncio.IncompleteReadError:
            w.close()

    async def start():
        return (await asyncio.start_server(http, "127.0.0.1", 80),
                await asyncio.start_server(modbus, "127.0.0.1", 502))

    servers = loop.run_until_complete(start())
    threading.Thread(target=loop.run_forever, daemon=True).start()
    return loop, servers, seen


_PROBE = r"""
import socket
def http(port, host):
    try:
        s = socket.create_connection(("api.test", port), timeout=5)
        s.sendall(f"GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        return "OPEN" if b"200 OK" in s.recv(200) else "BLOCKED"
    except Exception:
        return "BLOCKED"
def modbus(fc):
    try:
        s = socket.create_connection(("plc.test", 502), timeout=5)
        s.sendall(bytes([0, 1, 0, 0, 0, 6, 1, fc, 0, 0, 0, 1]))
        return "OPEN" if len(s.recv(100)) == 12 else "BLOCKED"
    except Exception:
        return "BLOCKED"
print("http-80", http(80, "api.test"))
print("http-spoofed-port", http(80, "api.test:502"))
print("modbus-read", modbus(3))
print("modbus-write", modbus(6))
"""


@pytest.fixture(scope="module")
def outcome(module_workspace):
    set_signing_key(os.urandom(32))
    loop, servers, seen = _upstreams()
    rec = _Rec()
    policy = {
        "api.test": (HostPolicy(host="api.test", protocol="http", port=80,
                                allowed_methods=("GET",), addresses=("127.0.0.1",)),),
        "plc.test": (HostPolicy(host="plc.test", protocol="modbus", port=502,
                                blocked_function_codes=(6,), addresses=("127.0.0.1",)),),
    }
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace", "egress"}))
    backend = TrustLevel1Backend(
        # The invoking user's (conftest.make_workspace): as root the workload
        # runs as that user, not as root.
        workspace_path=module_workspace, profile=profile,
        egress_controller=EbpfEgressController(rec), evidence_recorder=rec,
        l7_policy=policy)
    try:
        result = backend.execute(ExecutionRequest(
            command=["python3", "-c", _PROBE], timeout=120))
    finally:
        for s in servers:
            loop.call_soon_threadsafe(s.close)
        loop.call_soon_threadsafe(loop.stop)
    lines = dict(ln.split() for ln in result.stdout.splitlines() if ln.strip())
    return result, lines, seen


def test_http_on_port_80_goes_through(outcome):
    result, lines, seen = outcome
    assert lines.get("http-80") == "OPEN", (lines, result.stderr)
    assert "GET /x HTTP/1.1" in seen["http"]


def test_a_request_naming_another_port_is_refused(outcome):
    assert outcome[1].get("http-spoofed-port") == "BLOCKED", outcome[1]


def test_modbus_on_502_reads_and_its_forbidden_write_is_dropped(outcome):
    result, lines, seen = outcome
    assert lines.get("modbus-read") == "OPEN", (lines, result.stderr)
    assert lines.get("modbus-write") == "BLOCKED", lines
    assert seen["modbus"] == [3]
