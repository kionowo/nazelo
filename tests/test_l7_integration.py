"""Wiring the L7 proxy into a sandbox: the bypass-lock rule, the workload env,
and the lifecycle-with-sealing manager. All unit/loopback-testable; only the
in-sandbox attach needs a privileged host."""

from __future__ import annotations

import asyncio

from nazelo.l7_integration import (
    L7ProxyManager,
    proxy_egress_rules,
    proxy_env,
)
from nazelo.l7_proxy import Action, HostPolicy


def test_bypass_lock_allows_only_the_proxy_on_its_port():
    rules = proxy_egress_rules("127.0.0.1", 8888)
    assert len(rules) == 1
    r = rules[0]
    assert tuple(r.ports) == (8888,) and r.transport == "tcp"
    assert "127.0.0.1" in (r.value or "")


def test_proxy_env_points_the_client_at_the_proxy():
    env = proxy_env("127.0.0.1", 8888)
    assert env["HTTP_PROXY"] == "http://127.0.0.1:8888"
    assert env["https_proxy"] == "http://127.0.0.1:8888"


class _FakeRecorder:
    def __init__(self):
        self.events = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))


async def _echo():
    async def handle(r, w):
        await r.read(65536)
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await w.drain()
        w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _run_through_manager(method):
    echo, eport = await _echo()
    rec = _FakeRecorder()
    policy_map = {
        "127.0.0.1": HostPolicy(host="127.0.0.1", allowed_methods=("GET",),
                                 max_payload_bytes=1000),
    }
    mgr = L7ProxyManager(policy_map=policy_map, recorder=rec)
    pport = await mgr.start()
    r, w = await asyncio.open_connection("127.0.0.1", pport)
    w.write(f"{method} / HTTP/1.1\r\nHost: 127.0.0.1:{eport}\r\n\r\n".encode())
    await w.drain()
    try:
        resp = await asyncio.wait_for(r.read(65536), timeout=5)
    except asyncio.TimeoutError:
        resp = b""
    w.close()
    await mgr.stop()
    echo.close()
    await echo.wait_closed()
    return resp, rec, mgr


def test_manager_runs_the_proxy_and_seals_decisions():
    resp, rec, mgr = asyncio.run(_run_through_manager("GET"))
    assert b"200 OK" in resp
    # The decision was collected and sealed as sandbox.l7.decision.
    assert mgr.decisions and mgr.decisions[0]["action"] == "allow"
    sealed = [e for e in rec.events if e[0] == "sandbox.l7.decision"]
    assert sealed and sealed[0][1]["decisions"][0]["action"] == "allow"


def test_manager_denies_a_host_absent_from_the_policy_map():
    # 127.0.0.1 IS in the map (GET only); a DELETE is blocked by that policy.
    resp, rec, mgr = asyncio.run(_run_through_manager("DELETE"))
    assert resp == b""
    assert mgr.decisions and mgr.decisions[0]["action"] == "block"


def test_unlisted_host_is_deny_all():
    mgr = L7ProxyManager(policy_map={})
    pol = mgr._policy_for("never.seen")
    # deny-all: a real method can never be in ("__none__",)
    from nazelo.l7_proxy import enforce_http
    d = enforce_http(b"GET / HTTP/1.1\r\nHost: never.seen\r\n\r\n", pol)
    assert d.action is Action.BLOCK


# --- the signed destination: port and approved address (Traycer P0) ----------


async def _get_through(mgr_start, connect_to, host_header):
    r, w = await asyncio.open_connection(*connect_to)
    w.write(f"GET / HTTP/1.1\r\nHost: {host_header}\r\n\r\n".encode())
    await w.drain()
    try:
        resp = await asyncio.wait_for(r.read(65536), timeout=5)
    except asyncio.TimeoutError:
        resp = b""
    w.close()
    return resp


def test_a_permitted_host_on_another_port_is_denied():
    async def scenario():
        echo, eport = await _echo()
        other, oport = await _echo()          # a second service on the same host
        mgr = L7ProxyManager(policy_map={
            "127.0.0.1": HostPolicy(host="127.0.0.1", port=eport,
                                    addresses=("127.0.0.1",)),
        })
        pport = await mgr.start()
        ok = await _get_through(None, ("127.0.0.1", pport), f"127.0.0.1:{eport}")
        denied = await _get_through(None, ("127.0.0.1", pport), f"127.0.0.1:{oport}")
        await mgr.stop()
        for s in (echo, other):
            s.close()
            await s.wait_closed()
        return ok, denied, mgr.decisions

    ok, denied, decisions = asyncio.run(scenario())
    assert b"200 OK" in ok
    assert denied == b""
    assert [d["action"] for d in decisions] == ["allow", "block"]


def test_a_name_that_resolves_somewhere_new_is_not_followed():
    # The run approved "localhost" at 127.0.0.3, where nothing listens. At
    # connection time the name resolves to 127.0.0.1, where a service does.
    # The proxy keeps the approved address, so it reaches nothing.
    async def scenario():
        echo, eport = await _echo()
        mgr = L7ProxyManager(
            policy_map={"localhost": HostPolicy(host="localhost", port=eport)},
            resolve=lambda host, port: ("127.0.0.3",))
        pport = await mgr.start()
        resp = await _get_through(None, ("127.0.0.1", pport), f"localhost:{eport}")
        await mgr.stop()
        echo.close()
        await echo.wait_closed()
        return resp, mgr.decisions

    resp, decisions = asyncio.run(scenario())
    assert resp == b""
    assert decisions[-1]["reason"] == "upstream connect failed"


def test_a_signed_name_that_did_not_resolve_reaches_nothing():
    async def scenario():
        echo, eport = await _echo()
        mgr = L7ProxyManager(
            policy_map={"127.0.0.1": HostPolicy(host="127.0.0.1", port=eport)},
            resolve=lambda host, port: ())
        pport = await mgr.start()
        resp = await _get_through(None, ("127.0.0.1", pport), f"127.0.0.1:{eport}")
        await mgr.stop()
        echo.close()
        await echo.wait_closed()
        return resp

    assert asyncio.run(scenario()) == b""


# --- one listener per signed port (Traycer P1) --------------------------------


def test_the_proxy_listens_on_every_signed_port_and_reads_the_port_dialled():
    # The workload's hosts file points every governed name at the proxy, so it
    # dials the proxy on the CONTRACT's port: HTTP on its port, Modbus on its.
    # The proxy runs on 127.0.0.2 and the services on 127.0.0.1, same ports.
    async def scenario():
        http, hport = await _echo()

        async def modbus(r, w):
            hdr = await r.readexactly(6)
            body = await r.readexactly(int.from_bytes(hdr[4:6], "big"))
            w.write(hdr + body)
            await w.drain()
            w.close()
        mb = await asyncio.start_server(modbus, "127.0.0.1", 0)
        mport = mb.sockets[0].getsockname()[1]
        mgr = L7ProxyManager(policy_map={
            "api.test": HostPolicy(host="api.test", port=hport, protocol="http",
                                   allowed_methods=("GET",), addresses=("127.0.0.1",)),
            "plc.test": HostPolicy(host="plc.test", port=mport, protocol="modbus",
                                   blocked_function_codes=(6,), addresses=("127.0.0.1",)),
        })
        ports = await mgr.start_listeners("127.0.0.2")
        got_http = await _get_through(None, ("127.0.0.2", hport), "api.test")
        r, w = await asyncio.open_connection("127.0.0.2", mport)
        w.write(b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01")
        await w.drain()
        got_mb = await asyncio.wait_for(r.read(100), 5)
        w.close()
        # A Host header naming another port than the one dialled is refused.
        spoofed = await _get_through(None, ("127.0.0.2", hport), f"api.test:{mport}")
        await mgr.stop()
        for s in (http, mb):
            s.close()
            await s.wait_closed()
        return ports, got_http, got_mb, spoofed, mgr.decisions

    ports, got_http, got_mb, spoofed, decisions = asyncio.run(scenario())
    assert len(ports) == 2
    assert b"200 OK" in got_http
    assert got_mb[7] == 3
    assert spoofed == b""
    assert "dialled" in decisions[-1]["reason"]


def test_the_bypass_lock_opens_every_listener_port():
    rules = proxy_egress_rules("10.0.0.1", [502, 80, 80])
    assert tuple(rules[0].ports) == (80, 502)
