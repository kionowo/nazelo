"""The L7 proxy networking loop, on real loopback sockets. A local echo server
stands in for the upstream; the proxy enforces the engine's decision and relays
only what the contract allows. No eBPF/sandbox needed — this is the semantics
enforcement on real streams."""

from __future__ import annotations

import asyncio

import pytest

from nazelo.l7_proxy import OT_PROTOCOLS, Action, HostPolicy
from nazelo.l7_proxy_server import (
    FramingError,
    L7ProxyServer,
    _ot_frame_length,
    _Stream,
    default_dest_from_first_bytes,
)


async def _echo_server():
    async def handle(r, w):
        await r.read(65536)
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await w.drain()
        w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1]


async def _scenario(request: bytes, *, allowed=("GET", "POST"), max_payload=1000,
                    host_override=None):
    echo, eport = await _echo_server()
    decisions = []
    proxy = L7ProxyServer(
        policy_for=lambda h, p: HostPolicy(host=h, allowed_methods=allowed,
                                        max_payload_bytes=max_payload),
        on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start()

    host_hdr = host_override or f"127.0.0.1:{eport}"
    req = request.replace(b"{HOST}", host_hdr.encode())
    r, w = await asyncio.open_connection("127.0.0.1", pport)
    w.write(req)
    await w.drain()
    try:
        resp = await asyncio.wait_for(r.read(65536), timeout=5)
    except asyncio.TimeoutError:
        resp = b""
    w.close()
    await proxy.stop()
    echo.close()
    await echo.wait_closed()
    return resp, decisions


def test_allowed_get_is_relayed_end_to_end():
    resp, decisions = asyncio.run(_scenario(
        b"GET /v1 HTTP/1.1\r\nHost: {HOST}\r\n\r\n"))
    assert b"200 OK" in resp and b"ok" in resp
    assert decisions and decisions[0].action is Action.ALLOW


def test_forbidden_method_is_blocked_and_nothing_is_relayed():
    resp, decisions = asyncio.run(_scenario(
        b"DELETE /v1 HTTP/1.1\r\nHost: {HOST}\r\n\r\n"))
    assert resp == b""                     # connection dropped, no upstream reached
    assert decisions and decisions[0].action is Action.BLOCK
    assert "DELETE" in decisions[0].reason


def test_declared_oversize_payload_is_blocked():
    body = b"x" * 500
    req = b"POST /up HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 500\r\n\r\n" + body
    resp, decisions = asyncio.run(_scenario(req, max_payload=100))
    assert decisions and decisions[0].action is Action.BLOCK
    assert resp == b""


def test_unknown_protocol_is_dropped():
    resp, decisions = asyncio.run(_scenario(
        b"\x01\x02\x03 not http at all\r\nHost: {HOST}\r\n\r\n"))
    # No resolvable destination (not HTTP/TLS) -> dropped before any upstream.
    assert resp == b""
    assert decisions and decisions[0].action is Action.BLOCK


def test_no_host_header_is_unresolvable_and_dropped():
    resp, decisions = asyncio.run(_scenario(
        b"GET / HTTP/1.1\r\nX-Nope: 1\r\n\r\n", host_override="ignored"))
    assert resp == b""
    assert decisions and decisions[0].action is Action.BLOCK


def test_dest_resolver_reads_host_and_sni():
    assert default_dest_from_first_bytes(
        b"GET / HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n") == ("api.example.com", 8443)
    assert default_dest_from_first_bytes(
        b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n") == ("api.example.com", 80)
    assert default_dest_from_first_bytes(b"garbage") is None


# --- every request on a connection is decided -------


async def _recording_upstream():
    """An HTTP upstream that answers every request on a connection and keeps
    the request lines it received, so a test can say what crossed."""
    seen = []

    async def handle(r, w):
        try:
            while True:
                line = await r.readline()
                if not line:
                    break
                seen.append(line.strip().decode())
                length = 0
                while (h := await r.readline()) not in (b"\r\n", b""):
                    if h.lower().startswith(b"content-length:"):
                        length = int(h.split(b":")[1])
                await r.readexactly(length)
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                await w.drain()
        finally:
            w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], seen


async def _keepalive(requests, *, allowed=("GET",), together=False):
    up, uport, seen = await _recording_upstream()
    decisions = []
    proxy = L7ProxyServer(
        policy_for=lambda h, p: HostPolicy(host=h, allowed_methods=allowed),
        on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start()
    host = f"127.0.0.1:{uport}"
    r, w = await asyncio.open_connection("127.0.0.1", pport)
    answers = []
    if together:
        w.write(b"".join(q.replace(b"{HOST}", host.encode()) for q in requests))
        await w.drain()
    for q in requests:
        if not together:
            w.write(q.replace(b"{HOST}", host.encode()))
            await w.drain()
        try:
            answers.append(await asyncio.wait_for(r.readuntil(b"ok"), timeout=3))
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            answers.append(b"")
            break
    w.close()
    await proxy.stop()
    up.close()
    await up.wait_closed()
    return answers, decisions, seen


GET = b"GET /a HTTP/1.1\r\nHost: {HOST}\r\n\r\n"
DELETE = b"DELETE /a HTTP/1.1\r\nHost: {HOST}\r\n\r\n"


def test_a_forbidden_request_after_an_allowed_one_on_the_same_connection_is_blocked():
    answers, decisions, seen = asyncio.run(_keepalive([GET, DELETE]))
    assert b"200 OK" in answers[0]
    assert answers[1] == b""
    assert [d.action for d in decisions] == [Action.ALLOW, Action.BLOCK]
    assert "DELETE" in decisions[1].reason
    assert seen == ["GET /a HTTP/1.1"]          # the DELETE never reached upstream


def test_pipelined_requests_are_each_decided():
    answers, decisions, seen = asyncio.run(_keepalive([GET, DELETE], together=True))
    assert [d.action for d in decisions] == [Action.ALLOW, Action.BLOCK]
    assert seen == ["GET /a HTTP/1.1"]


def test_every_allowed_request_of_a_keepalive_connection_is_relayed_and_sealed():
    answers, decisions, seen = asyncio.run(_keepalive([GET, GET, GET]))
    assert all(b"200 OK" in a for a in answers)
    assert len(decisions) == 3 and all(d.allowed for d in decisions)
    assert len(seen) == 3


def test_a_body_cannot_smuggle_the_next_request():
    # Content-Length says 5; what follows the 5 bytes is the NEXT request, and
    # it is decided as one.
    smuggle = (b"POST /a HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 5\r\n\r\nhello"
               + DELETE)
    answers, decisions, seen = asyncio.run(
        _keepalive([smuggle], allowed=("POST",)))
    assert [d.action for d in decisions] == [Action.ALLOW, Action.BLOCK]
    assert seen == ["POST /a HTTP/1.1"]


def test_chunked_framing_is_refused_not_forwarded():
    chunked = (b"POST /a HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"5\r\nhello\r\n0\r\n\r\n")
    answers, decisions, seen = asyncio.run(_keepalive([chunked], allowed=("POST",)))
    assert decisions[0].action is Action.BLOCK
    assert "Transfer-Encoding" in decisions[0].reason
    assert seen == []


def test_two_content_lengths_are_refused():
    req = (b"POST /a HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 1\r\n"
           b"Content-Length: 40\r\n\r\nx")
    _a, decisions, seen = asyncio.run(_keepalive([req], allowed=("POST",)))
    assert decisions[0].action is Action.BLOCK and seen == []


def test_an_upgrade_is_refused():
    req = (b"GET /ws HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\n"
           b"Upgrade: websocket\r\n\r\n")
    _a, decisions, seen = asyncio.run(_keepalive([req]))
    assert decisions[0].action is Action.BLOCK and seen == []


def test_a_later_request_for_another_host_is_refused():
    other = b"GET /a HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n"
    _a, decisions, seen = asyncio.run(_keepalive([GET, other]))
    assert [d.action for d in decisions] == [Action.ALLOW, Action.BLOCK]
    assert "elsewhere.example" in decisions[1].reason
    assert seen == ["GET /a HTTP/1.1"]


# --- Modbus: every frame decided ----------------------------------------------


def _mbap(txn: int, fc: int) -> bytes:
    pdu = bytes([fc, 0, 0, 0, 1])
    return txn.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


async def _modbus_upstream():
    seen = []

    async def handle(r, w):
        try:
            while True:
                hdr = await r.readexactly(6)
                body = await r.readexactly(int.from_bytes(hdr[4:6], "big"))
                seen.append(body[1])
                w.write(hdr + body)
                await w.drain()
        except asyncio.IncompleteReadError:
            pass
        finally:
            w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], seen


def test_a_forbidden_modbus_write_after_an_allowed_read_is_blocked():
    async def scenario():
        up, uport, seen = await _modbus_upstream()
        decisions = []
        proxy = L7ProxyServer(
            policy_for=lambda h, p: HostPolicy(host=h, protocol="modbus",
                                               blocked_function_codes=(6,)),
            dest_resolver=lambda first, lp: ("127.0.0.1", uport),
            on_decision=lambda d, h, p: decisions.append(d))
        pport = await proxy.start()
        r, w = await asyncio.open_connection("127.0.0.1", pport)
        w.write(_mbap(1, 3))
        await w.drain()
        echoed = await asyncio.wait_for(r.readexactly(12), 3)
        w.write(_mbap(2, 6))
        await w.drain()
        tail = await asyncio.wait_for(r.read(100), 3)
        w.close()
        await proxy.stop()
        up.close()
        await up.wait_closed()
        return echoed, tail, decisions, seen

    echoed, tail, decisions, seen = asyncio.run(scenario())
    assert echoed[7] == 3 and tail == b""
    assert [d.action for d in decisions] == [Action.ALLOW, Action.BLOCK]
    assert seen == [3]                           # function 6 never reached the PLC


def test_a_read_only_contract_stops_a_write_on_the_wire():
    """The contract lists reads only; nothing blocks function 6 by code. The
    write is refused because the contract does not name it, and never reaches
    the PLC."""
    async def scenario():
        up, uport, seen = await _modbus_upstream()
        decisions = []
        proxy = L7ProxyServer(
            policy_for=lambda h, p: HostPolicy(
                host=h, protocol="modbus",
                allowed_methods=("read_holding_registers", "fc:4")),
            dest_resolver=lambda first, lp: ("127.0.0.1", uport),
            on_decision=lambda d, h, p: decisions.append(d))
        pport = await proxy.start()
        r, w = await asyncio.open_connection("127.0.0.1", pport)
        for fc in (3, 4):
            w.write(_mbap(fc, fc))
            await w.drain()
            await asyncio.wait_for(r.readexactly(12), 3)
        w.write(_mbap(9, 6))
        await w.drain()
        tail = await asyncio.wait_for(r.read(100), 3)
        w.close()
        await proxy.stop()
        up.close()
        await up.wait_closed()
        return tail, decisions, seen

    tail, decisions, seen = asyncio.run(scenario())
    assert tail == b"" and seen == [3, 4]
    assert [(d.action, d.operation) for d in decisions] == [
        (Action.ALLOW, "read_holding_registers"), (Action.ALLOW, "read_input_registers"),
        (Action.BLOCK, "write_single_register")]
    assert decisions[-1].as_dict()["operation"] == "write_single_register"


# --- the stream speaks the contract's protocol ------


def _client_hello(sni: str) -> bytes:
    """A genuine ClientHello with *sni*, from Python's own TLS stack."""
    import ssl

    ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


async def _tls_into(policy: HostPolicy, hello: bytes, *, upstream_port: int):
    decisions = []
    reached = []

    async def upstream(r, w):
        reached.append(await r.read(65536))
        w.close()
    up = await asyncio.start_server(upstream, "127.0.0.1", upstream_port)
    proxy = L7ProxyServer(
        policy_for=lambda h, p: policy,
        dest_resolver=lambda first, lp: ("127.0.0.1", upstream_port),
        on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start()
    r, w = await asyncio.open_connection("127.0.0.1", pport)
    w.write(hello)
    await w.drain()
    try:
        await asyncio.wait_for(r.read(100), 3)
    except asyncio.TimeoutError:
        pass
    w.close()
    await proxy.stop()
    up.close()
    await up.wait_closed()
    return decisions, reached


def test_tls_sent_under_an_http_contract_is_refused():
    # The contract allows GET only, and only the field "q": under TLS neither
    # could be checked, so the connection must not pass on its SNI alone.
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    policy = HostPolicy(host="127.0.0.1", protocol="http", allowed_methods=("GET",),
                        allowed_fields=("q",))
    decisions, reached = asyncio.run(_tls_into(policy, _client_hello("127.0.0.1"),
                                               upstream_port=port))
    assert decisions and decisions[0].action is Action.BLOCK
    assert "tls stream under a http contract" in decisions[0].reason
    assert reached == []


def test_http_sent_under_a_tls_contract_is_refused():
    from nazelo.l7_proxy import TlsMode, enforce

    tls_only = HostPolicy(host="api", protocol="tls", tls_mode=TlsMode.SNI)
    d = enforce(b"GET / HTTP/1.1\r\nHost: api\r\n\r\n", tls_only)
    assert d.action is Action.BLOCK and "http stream under a tls contract" in d.reason


# --- an opening split over several writes is read whole (Traycer P1) ---------


async def _split(parts, *, policy_for, delay=0.05):
    echo, eport = await _echo_server()
    decisions = []
    proxy = L7ProxyServer(policy_for=policy_for,
                          on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start()
    r, w = await asyncio.open_connection("127.0.0.1", pport)
    for part in parts:
        w.write(part.replace(b"{PORT}", str(eport).encode()))
        await w.drain()
        await asyncio.sleep(delay)
    try:
        resp = await asyncio.wait_for(r.read(65536), 3)
    except asyncio.TimeoutError:
        resp = b""
    w.close()
    await proxy.stop()
    echo.close()
    await echo.wait_closed()
    return resp, decisions


def test_a_host_header_in_a_second_write_is_still_read():
    resp, decisions = asyncio.run(_split(
        [b"GE", b"T /v1 HTTP/1.1\r\nHo", b"st: 127.0.0.1:{PORT}\r\n\r\n"],
        policy_for=lambda h, p: HostPolicy(host=h, allowed_methods=("GET",))))
    assert b"200 OK" in resp
    assert decisions and decisions[0].action is Action.ALLOW


def test_an_sni_in_a_second_write_is_still_read():
    hello = _client_hello("api.example.test")
    decisions = []

    async def scenario():
        proxy = L7ProxyServer(
            policy_for=lambda h, p: HostPolicy(host=h, protocol="tls",
                                               allowed_methods=("__none__",)),
            on_decision=lambda d, h, p: decisions.append((d, h)))
        pport = await proxy.start()
        r, w = await asyncio.open_connection("127.0.0.1", pport)
        for part in (hello[:3], hello[3:40], hello[40:]):
            w.write(part)
            await w.drain()
            await asyncio.sleep(0.05)
        try:
            await asyncio.wait_for(r.read(10), 3)
        except asyncio.TimeoutError:
            pass
        w.close()
        await proxy.stop()

    asyncio.run(scenario())
    # The SNI was read from the reassembled ClientHello: the decision names
    # the host (deny-all here, so nothing needs to be reached).
    assert decisions and decisions[0][1] == "api.example.test"


def test_an_opening_that_never_completes_is_dropped_after_the_timeout():
    async def scenario():
        decisions = []
        proxy = L7ProxyServer(policy_for=lambda h, p: HostPolicy(host=h),
                              on_decision=lambda d, h, p: decisions.append(d),
                              opening_timeout=0.2)
        pport = await proxy.start()
        r, w = await asyncio.open_connection("127.0.0.1", pport)
        w.write(b"GET / HTTP/1.1\r\nHost: never-ends")
        await w.drain()
        closed = await asyncio.wait_for(r.read(10), 3)
        w.close()
        await proxy.stop()
        return closed, decisions

    closed, decisions = asyncio.run(scenario())
    assert closed == b"" and decisions[0].action is Action.BLOCK


# --- an MQTT topic is decided whole --------------------------------------------


def _publish(topic: bytes, payload: bytes = b"1") -> bytes:
    body = len(topic).to_bytes(2, "big") + topic + payload
    rlen, enc = len(body), b""
    while True:
        byte, rlen = rlen % 128, rlen // 128
        enc += bytes([byte | (0x80 if rlen else 0)])
        if not rlen:
            break
    return b"\x30" + enc + body


async def _mqtt_upstream():
    seen = bytearray()

    async def handle(r, w):
        try:
            while True:
                chunk = await r.read(65536)
                if not chunk:
                    break
                seen.extend(chunk)
        finally:
            w.close()
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    return srv, srv.sockets[0].getsockname()[1], seen


def _mqtt_through_proxy(topic: bytes, blocked: tuple, read_cap: int = 4096):
    async def scenario():
        up, uport, seen = await _mqtt_upstream()
        decisions = []
        proxy = L7ProxyServer(
            policy_for=lambda h, p: HostPolicy(host=h, protocol="mqtt",
                                               blocked_topics=blocked),
            dest_resolver=lambda first, lp: ("127.0.0.1", uport),
            on_decision=lambda d, h, p: decisions.append(d),
            read_cap=read_cap)
        pport = await proxy.start()
        r, w = await asyncio.open_connection("127.0.0.1", pport)
        w.write(_publish(topic))
        await w.drain()
        await asyncio.sleep(0.3)
        w.close()
        await proxy.stop()
        up.close()
        await up.wait_closed()
        return decisions, bytes(seen)

    return asyncio.run(scenario())


def test_a_maximum_length_topic_forbidden_only_at_its_end_is_blocked():
    """65535 bytes of topic — the protocol's maximum — that a rule forbids
    by its last level only, far past the proxy's 4 KiB read window. It is
    read to its end, decided, and never reaches the broker; its sibling
    ending in another level goes through whole."""
    stem = b"a/" * 32766
    forbidden, sibling = stem + b"set", stem + b"get"
    assert len(forbidden) == len(sibling) == 65535
    rule = (forbidden.decode(),)

    decisions, seen = _mqtt_through_proxy(forbidden, rule)
    assert [d.action for d in decisions] == [Action.BLOCK], decisions
    assert seen == b""                            # nothing of it reached the broker

    decisions, seen = _mqtt_through_proxy(sibling, rule)
    assert [d.action for d in decisions] == [Action.ALLOW], decisions
    assert seen == _publish(sibling)              # relayed whole, byte for byte


def test_a_topic_cut_short_of_its_end_is_not_decided_on():
    from nazelo.l7_proxy import enforce_mqtt

    whole = _publish(b"plant/ok/valve/set")
    policy = HostPolicy(host="b", protocol="mqtt", blocked_topics=("plant/+/valve/set",))
    assert enforce_mqtt(whole, policy).action is Action.BLOCK
    # The same packet, cut inside its topic: refused, never read as "plant/ok/".
    cut = enforce_mqtt(whole[:12], policy)
    assert cut.action is Action.BLOCK and "not wholly inside" in cut.reason
    allowed = _publish(b"plant/ok/level")
    assert enforce_mqtt(allowed, policy).action is Action.ALLOW


# --- one list of industrial protocols -----------------------------------------


@pytest.mark.parametrize("protocol", sorted(OT_PROTOCOLS))
def test_every_industrial_protocol_has_a_framing(protocol):
    """A protocol given an enforcer but no framing would reach the proxy and
    be refused on every frame; this names it before anyone runs it."""
    async def frame():
        reader = asyncio.StreamReader()
        reader.feed_eof()
        return await _ot_frame_length(protocol, _Stream(reader, b""))

    assert asyncio.run(frame()) is None          # a clean end, not "no framing"


def test_a_protocol_without_an_enforcer_is_not_framed():
    async def frame():
        reader = asyncio.StreamReader()
        reader.feed_eof()
        return await _ot_frame_length("bacnet", _Stream(reader, b"\x81"))

    with pytest.raises(FramingError, match="no framing"):
        asyncio.run(frame())


# --- UMAS: function 90 decided on what it carries -------------------------------


def _umas_frame(txn: int, code: int) -> bytes:
    pdu = bytes([90, 0x00, code, 0x00])
    return txn.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


def test_a_umas_stop_is_stopped_on_the_wire_after_an_allowed_read():
    """The contract names one UMAS read. The session opens, the read is
    relayed, and a STOP_PLC in the same function 90 never reaches the PLC."""
    async def scenario():
        up, uport, seen = await _modbus_upstream()
        decisions = []
        proxy = L7ProxyServer(
            policy_for=lambda h, p: HostPolicy(
                host=h, protocol="modbus", allowed_methods=("umas:read_plc_info",)),
            dest_resolver=lambda first, lp: ("127.0.0.1", uport),
            on_decision=lambda d, h, p: decisions.append(d))
        pport = await proxy.start()
        r, w = await asyncio.open_connection("127.0.0.1", pport)
        for txn, code in ((1, 0x01), (2, 0x04)):
            w.write(_umas_frame(txn, code))
            await w.drain()
            await asyncio.wait_for(r.readexactly(11), 3)
        w.write(_umas_frame(3, 0x41))
        await w.drain()
        tail = await asyncio.wait_for(r.read(100), 3)
        w.close()
        await proxy.stop()
        up.close()
        await up.wait_closed()
        return tail, decisions, seen

    tail, decisions, seen = asyncio.run(scenario())
    assert tail == b"" and seen == [90, 90]
    assert [(d.action, d.operation) for d in decisions] == [
        (Action.ALLOW, "umas:init_comm"), (Action.ALLOW, "umas:read_plc_info"),
        (Action.BLOCK, "umas:stop_plc")]
