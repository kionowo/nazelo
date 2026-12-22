"""The proxy reads an HTTP request the way the upstream will, or refuses it.

The audit's reproductions: a bare LF hid ``Transfer-Encoding: chunked`` and a
second ``Content-Length`` from the proxy, so a policy allowing only ``GET``
relayed a ``DELETE /admin`` smuggled behind one; an obs-folded header, a
``Content-Length : 5``, a ``Content-Length: 1_000`` (which ``int()`` takes) and
an absolute-form target were all read one way here and another way upstream;
and a JSON body with a duplicate key passed the field and data-class rules on
its last value while a first-wins server read the other one. After the
opening, a client could also hold a connection for ever, one byte at a time.
"""

from __future__ import annotations

import asyncio

import pytest

from nazelo.l7_proxy import (
    Action,
    HostPolicy,
    enforce_http,
    parse_http_request,
)
from nazelo.l7_proxy_server import FramingError, L7ProxyServer, _frame_http_head


def _req(body: bytes) -> bytes:
    return b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n" % len(body) + body


@pytest.mark.parametrize("head", [
    # The audit's five.
    b"POST / HTTP/1.1\r\nHost: a\r\nX: y\nTransfer-Encoding: chunked\r\nContent-Length: 40\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nX: y\r\n Transfer-Encoding: chunked\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1_000\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 5\r\n\r\n",
    # Their neighbours.
    b"POST / HTTP/1.1\r\nHost: a\r\nX: y\rContent-Length: 5\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nX: a\x00b\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nX\x01Y: z\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\n\tX: y\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 5\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n",
    b"POST / HTTP/1.1\r\nHost: a\r\nContent-length: 5\r\nContent-Length: 5\r\n\r\n",
    b"GET http://other.example/ HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET other.example:443 HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET * HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /a b HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET / HTTP/2.0\r\nHost: a\r\n\r\n",
    b"G(T / HTTP/1.1\r\nHost: a\r\n\r\n",
])
def test_an_ambiguous_head_is_refused(head):
    with pytest.raises(FramingError):
        _frame_http_head(head)
    assert enforce_http(head, HostPolicy(host="a")).action is Action.BLOCK


@pytest.mark.parametrize("head", [
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /p?q=1&r=%20 HTTP/1.0\r\nHost: a\r\nX:\tv\r\nY: \r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
    b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: caf\xc3\xa9\r\n\r\n",   # obs-text
])
def test_a_plain_head_still_passes(head):
    _frame_http_head(head)
    assert enforce_http(head, HostPolicy(host="a")).action is Action.ALLOW


def test_content_length_is_read_as_digits():
    assert parse_http_request(b"POST / HTTP/1.1\r\nContent-Length:  42 \r\n\r\n")[3] == 42


@pytest.mark.parametrize("policy, body", [
    (HostPolicy(host="a", allowed_fields=("name",)),
     b'{"name":{"ssn":"123-45-6789","secret":1},"name":"bob"}'),
    (HostPolicy(host="a", blocked_data_classes=("pii",)),
     b'{"note":"123-45-6789","note":"hi"}'),
    (HostPolicy(host="a", body_schema='{"type":"object"}'),
     b'{"a":{"b":1,"b":2}}'),
])
def test_a_duplicate_json_key_is_refused(policy, body):
    decision = enforce_http(_req(body), policy)
    assert decision.action is Action.BLOCK
    assert "duplicate JSON key" in decision.reason


def test_the_single_key_body_is_still_judged_on_its_content():
    pii = HostPolicy(host="a", blocked_data_classes=("pii",))
    assert enforce_http(_req(b'{"note":"123-45-6789"}'), pii).action is Action.BLOCK
    assert enforce_http(_req(b'{"note":"hi"}'), pii).action is Action.ALLOW


async def _through_proxy(payloads, *, idle_timeout=60.0, pause=0.0):
    got = bytearray()

    async def upstream(r, w):
        while True:
            d = await r.read(65536)
            if not d:
                break
            got.extend(d)
        w.close()

    us = await asyncio.start_server(upstream, "127.0.0.1", 0)
    uport = us.sockets[0].getsockname()[1]
    pol = HostPolicy(host="api.test", allowed_methods=("GET",), port=uport,
                     addresses=("127.0.0.1",))
    decisions = []
    px = L7ProxyServer(policy_for=lambda h, p: pol, idle_timeout=idle_timeout,
                       on_decision=lambda d, h, p: decisions.append(d),
                       listener_is_destination=False)
    pport = await px.start()
    r, w = await asyncio.open_connection("127.0.0.1", pport)
    for p in payloads:
        w.write(p % uport if b"%d" in p else p)
        await w.drain()
        if pause:
            await asyncio.sleep(pause)
    try:
        w.write_eof()
    except (OSError, RuntimeError):
        pass
    await asyncio.sleep(0.5)
    w.close()
    await px.stop()
    us.close()
    await us.wait_closed()
    return bytes(got), decisions


def test_a_bare_lf_smuggle_reaches_nothing():
    """The audit's end-to-end repro: the DELETE never reaches the upstream."""
    smuggled = b"DELETE /admin HTTP/1.0\r\n\r\n"
    got, decisions = asyncio.run(_through_proxy([
        b"GET / HTTP/1.1\r\nHost: api.test:%d\r\n\nDELETE /admin HTTP/1.0\r\n\r\n",
        b"GET /x HTTP/1.1\r\nHost: api.test:%d\r\nX: a\nContent-Length: "
        + str(len(smuggled)).encode() + b"\r\n\r\n",
    ]))
    assert b"DELETE" not in got
    assert decisions and decisions[0].action is Action.BLOCK


def test_a_client_quiet_inside_a_request_is_cut_off():
    """Half a head, then silence: refused after the idle timeout, not held."""
    async def scenario():
        # One write: a whole request, then the start of the next one.
        return await asyncio.wait_for(_through_proxy(
            [b"GET / HTTP/1.1\r\nHost: api.test:%d\r\n\r\nGET /next HTTP/1.1\r\nHo"],
            idle_timeout=0.3, pause=1.0), timeout=10)

    got, decisions = asyncio.run(scenario())
    assert got.startswith(b"GET / HTTP/1.1")
    assert b"/next" not in got
    assert decisions[-1].action is Action.BLOCK
    assert "idle" in decisions[-1].reason
