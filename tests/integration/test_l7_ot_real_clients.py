"""The L7 proxy driven by REAL OT client libraries, end to end.

The unit and raw-socket tests build each frame by hand from the specification.
That catches a parser that disagrees with itself, but not a parser that
misreads the specification the same way the test does. These tests close that
gap: a genuine client library produces the frames, they cross the proxy, and
the proxy's decision is checked — an allowed operation reaches the upstream, a
forbidden one does not. If a parser's offsets or codes were wrong, the library
and the parser would disagree and the test would fail.

Each test skips when its library is absent (`pip install nazelo[ot-clients]`).
The upstream is a stub that returns a minimal valid response: the client's
request bytes are what matters, and the proxy has decided them before the stub
ever answers. OPC UA has its own real-client test in ``tests/test_l7_opcua.py``
(a full asyncua client and server).
"""

from __future__ import annotations

import asyncio
import struct
import threading

import pytest

from nazelo.l7_integration import L7ProxyManager
from nazelo.l7_proxy import HostPolicy


class _Proxy:
    """A proxy manager on an ephemeral port in its own thread, forwarding to a
    stub the test runs. ``decisions`` holds what it decided."""

    def __init__(self, protocol, allowed, upstream_host, upstream_port):
        self._pol = HostPolicy(host="plc", protocol=protocol, port=upstream_port,
                               allowed_methods=tuple(allowed),
                               addresses=(upstream_host,))
        self._mgr = L7ProxyManager(policy_map={"plc": self._pol},
                                   dest_target=("plc", upstream_port))
        self._loop = asyncio.new_event_loop()
        self.host = self.port = None

    def start(self):
        ready = threading.Event()

        def run():
            asyncio.set_event_loop(self._loop)
            self.port = self._loop.run_until_complete(self._mgr.start("127.0.0.1", 0))
            self.host = "127.0.0.1"
            ready.set()
            self._loop.run_forever()

        threading.Thread(target=run, daemon=True).start()
        assert ready.wait(5), "the proxy did not start"
        return self

    def stop(self):
        try:
            asyncio.run_coroutine_threadsafe(self._mgr.stop(), self._loop).result(5)
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)

    @property
    def decisions(self):
        return self._mgr.decisions


def _stub(handle):
    """Run *handle* (an asyncio client handler) on an ephemeral port, in its own
    loop/thread. Returns (host, port, stop)."""
    loop = asyncio.new_event_loop()
    box = {}
    ready = threading.Event()

    def run():
        asyncio.set_event_loop(loop)
        box["srv"] = loop.run_until_complete(
            asyncio.start_server(handle, "127.0.0.1", 0))
        box["port"] = box["srv"].sockets[0].getsockname()[1]
        ready.set()
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(5)

    def stop():
        loop.call_soon_threadsafe(box["srv"].close)
        loop.call_soon_threadsafe(loop.stop)

    return "127.0.0.1", box["port"], stop


def _in_thread(fn, timeout=12):
    t = threading.Thread(target=fn, daemon=True)
    t.start()
    t.join(timeout)
    assert not t.is_alive(), "the client hung"


# --- EtherNet/IP + CIP (pycomm3) -----------------------------------------------


def test_ethernet_ip_with_a_real_pycomm3_client():
    pytest.importorskip("pycomm3")
    from pycomm3 import CIPDriver
    from pycomm3.cip import Services

    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readexactly(24)
                command = int.from_bytes(head[0:2], "little")
                length = int.from_bytes(head[2:4], "little")
                data = await r.readexactly(length) if length else b""
                if command == 0x0065:                      # RegisterSession
                    w.write(head[0:4] + struct.pack("<I", 0x11223344) + head[8:] + data)
                elif command == 0x006F:                    # SendRRData
                    count = int.from_bytes(data[6:8], "little")
                    pos, cip = 8, b""
                    for _ in range(count):
                        t, ln = struct.unpack_from("<HH", data, pos)
                        if t == 0x00B2:
                            cip = data[pos + 4:pos + 4 + ln]
                        pos += 4 + ln
                    seen.append(cip[0] & 0x7F)
                    resp = bytes([(cip[0] & 0x7F) | 0x80, 0x00, 0x00, 0x00])
                    cpf = (struct.pack("<H", 2) + struct.pack("<HH", 0, 0)
                           + struct.pack("<HH", 0x00B2, len(resp)) + resp)
                    body = struct.pack("<IH", 0, 0) + cpf
                    w.write(struct.pack("<HH", command, len(body)) + head[4:24] + body)
                else:
                    w.write(head + data)
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    uhost, uport, ustop = _stub(handle)
    proxy = _Proxy("enip", ("enip:register_session", "cip:get_attribute_single"),
                   uhost, uport).start()
    out = {}

    def client():
        try:
            with CIPDriver(f"{proxy.host}:{proxy.port}") as d:
                for key, svc, data in (("read", Services.get_attribute_single, b""),
                                       ("write", Services.set_attribute_single, b"\x01")):
                    try:
                        d.generic_message(service=svc, class_code=1, instance=1,
                                          attribute=1, request_data=data,
                                          connected=False, unconnected_send=False,
                                          route_path=False)
                        out[key] = "crossed"
                    except Exception as exc:  # noqa: BLE001
                        out[key] = type(exc).__name__
        except Exception as exc:  # noqa: BLE001
            out["err"] = f"{type(exc).__name__}: {exc}"

    _in_thread(client)
    proxy.stop()
    ustop()

    assert 0x0E in seen and 0x10 not in seen, (seen, out)   # read crossed, write did not
    verdicts = [(d["operation"], d["action"]) for d in proxy.decisions]
    assert ("cip:get_attribute_single", "allow") in verdicts
    assert ("cip:set_attribute_single", "block") in verdicts


# --- SLMP (pymcprotocol) --------------------------------------------------------


def test_slmp_with_a_real_pymcprotocol_client():
    pytest.importorskip("pymcprotocol")
    import pymcprotocol

    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readexactly(9)
                length = int.from_bytes(head[7:9], "little")
                data = await r.readexactly(length)
                seen.append(int.from_bytes(data[2:4], "little"))
                w.write(struct.pack("<H", 0xD000) + bytes([0x00, 0xFF])
                        + struct.pack("<H", 0x03FF) + bytes([0x00])
                        + struct.pack("<H", 2) + struct.pack("<H", 0))
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    uhost, uport, ustop = _stub(handle)
    proxy = _Proxy("slmp", ("slmp:batch_read",), uhost, uport).start()
    out = {}

    def client():
        c = pymcprotocol.Type3E()
        try:
            c.connect(proxy.host, proxy.port)
            for key, fn in (("read", lambda: c.batchread_wordunits("D0", 1)),
                            ("stop", c.remote_stop)):
                try:
                    fn()
                    out[key] = "ok"
                except Exception as exc:  # noqa: BLE001
                    out[key] = type(exc).__name__
        except Exception as exc:  # noqa: BLE001
            out["err"] = f"{type(exc).__name__}: {exc}"

    _in_thread(client)
    proxy.stop()
    ustop()

    assert 0x0401 in seen and 0x1002 not in seen, (seen, out)
    verdicts = [(d["operation"], d["action"]) for d in proxy.decisions]
    assert ("slmp:batch_read", "allow") in verdicts
    assert ("slmp:remote_stop", "block") in verdicts


# --- FINS (fins) ---------------------------------------------------------------


def test_fins_with_a_real_fins_client():
    pytest.importorskip("fins")
    from fins.tcp import TCPFinsConnection

    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readexactly(8)
                length = int.from_bytes(head[4:8], "big")
                rest = await r.readexactly(length)
                command = int.from_bytes(rest[0:4], "big")
                if command == 0:                           # node-address handshake
                    body = struct.pack(">II", 1, 2)
                    w.write(b"FINS" + struct.pack(">III", 8 + len(body), 1, 0) + body)
                elif command == 2:                         # FINS frame send
                    frame = rest[8:]
                    seen.append(int.from_bytes(frame[10:12], "big"))
                    resp = frame[:12] + b"\x00\x00\x00\x00"
                    w.write(b"FINS" + struct.pack(">III", 8 + len(resp), 2, 0) + resp)
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    uhost, uport, ustop = _stub(handle)
    proxy = _Proxy("fins", ("fins:memory_area_read",), uhost, uport).start()
    out = {}

    def client():
        c = TCPFinsConnection()
        try:
            c.connect(proxy.host, proxy.port, bind_port=0)
            try:
                c.memory_area_read(b"\x82", b"\x00\x00\x00", 1)
                out["read"] = "ok"
            except Exception as exc:  # noqa: BLE001
                out["read"] = type(exc).__name__
            try:
                c.change_to_program_mode()
                out["stop"] = "crossed"
            except Exception as exc:  # noqa: BLE001
                out["stop"] = type(exc).__name__
        except Exception as exc:  # noqa: BLE001
            out["err"] = f"{type(exc).__name__}: {exc}"

    _in_thread(client)
    proxy.stop()
    ustop()

    assert 0x0101 in seen and 0x0402 not in seen, (seen, out)
    verdicts = [(d["operation"], d["action"]) for d in proxy.decisions]
    assert ("fins:memory_area_read", "allow") in verdicts
    assert ("fins:stop", "block") in verdicts


# --- ADS/AMS (pyads + its own test server, both real) ---------------------------


def test_ads_with_a_real_pyads_client_and_server():
    pytest.importorskip("pyads")
    import pyads
    from pyads.testserver import AdsTestServer, AdvancedHandler, PLCVariable

    # pyads always speaks AMS/TCP on 48898, so the server runs on another IP and
    # the proxy forwards to it; the client connects to the proxy on 48898.
    handler = AdvancedHandler()
    handler.add_variable(PLCVariable(
        "MAIN.level", 42, ads_type=pyads.constants.ADST_INT32, symbol_type="DINT"))
    server = AdsTestServer(handler=handler, ip_address="127.0.0.2", port=48898,
                           logging=False)
    server.start()

    # The robust read-only contract: allow reads, not ads:write. A read-by-name
    # resolves and releases a handle (get_handle/release_handle, addressing the
    # proxy treats as implicit plumbing), so the read succeeds; a write-by-name
    # is a data Write the contract omits, so it is blocked.
    pol = HostPolicy(host="plc", protocol="ads", port=48898,
                     allowed_methods=("ads:read", "ads:read_state",
                                      "ads:read_device_info"),
                     addresses=("127.0.0.2",))
    mgr = L7ProxyManager(policy_map={"plc": pol}, dest_target=("plc", 48898))
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(mgr.start("127.0.0.1", 48898))
        ready.set()
        loop.run_forever()

    threading.Thread(target=run, daemon=True).start()
    assert ready.wait(5)

    out = {}

    def client():
        plc = pyads.Connection("127.0.0.2.1.1", 851, "127.0.0.1")
        try:
            plc.open()
            try:
                out["read"] = plc.read_by_name("MAIN.level", pyads.PLCTYPE_DINT)
            except Exception as exc:  # noqa: BLE001
                out["read"] = type(exc).__name__
            try:
                plc.write_by_name("MAIN.level", 7, pyads.PLCTYPE_DINT)
                out["write"] = "crossed"
            except Exception as exc:  # noqa: BLE001
                out["write"] = type(exc).__name__
        finally:
            try:
                plc.close()
            except Exception:  # noqa: BLE001
                pass

    try:
        _in_thread(client, timeout=20)
    finally:
        asyncio.run_coroutine_threadsafe(mgr.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        server.stop()

    # A read-by-name works under a contract with NO ads:write — its handle
    # resolve/release are implicit plumbing; the write-by-name's data Write is
    # blocked. This is the robust read-only policy a command-id-only filter
    # could not express (its handle release is also a Write).
    verdicts = [(d["operation"], d["action"]) for d in mgr.decisions]
    assert out.get("read") == 42, (out, verdicts)
    assert ("ads:get_handle", "allow") in verdicts, verdicts
    assert ("ads:release_handle", "allow") in verdicts, verdicts
    assert ("ads:write", "block") in verdicts, verdicts
    assert out.get("write") != "crossed"
