"""FINS over TCP (Omron) at the L7 proxy: the node-address handshake is
implicit, a FINS-frame-send is decided on its MRC/SRC command.

Frames are built field by field from the FINS/TCP and FINS command references.
The last test runs a real socket through the proxy with a stub device.
"""

from __future__ import annotations

import asyncio
import struct

from nazelo.l7_proxy import (
    OT_PROTOCOLS,
    Action,
    HostPolicy,
    enforce_fins,
    protocol_for_scheme,
)
from nazelo.ot_operations import unknown_operations

MEM_READ, MEM_WRITE, RUN, STOP = 0x0101, 0x0102, 0x0401, 0x0402


def _tcp(command: int, body: bytes = b"") -> bytes:
    # "FINS" + length(after length field, BE) + command(BE) + error(BE) + body
    length = 8 + len(body)
    return b"FINS" + struct.pack(">III", length, command, 0) + body


def _fins_frame(command16: int) -> bytes:
    header = bytes([0x80, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00])
    return header + struct.pack(">H", command16)


def _send(command16: int) -> bytes:
    return _tcp(0x00000002, _fins_frame(command16))


def _policy(*allowed) -> HostPolicy:
    return HostPolicy(host="plc", protocol="fins", allowed_methods=allowed)


def test_the_scheme_and_the_protocol_list():
    assert protocol_for_scheme("fins") == "fins"
    assert "fins" in OT_PROTOCOLS


def test_a_contract_names_fins_commands_by_name_or_code():
    assert unknown_operations("fins", ["fins:memory_area_read", "fins:0x0401",
                                       "fins:stop"]) == []
    assert unknown_operations("fins", ["fins:melt"]) == ["fins:melt"]


def test_the_node_address_handshake_is_implicit():
    for cmd in (0x00000000, 0x00000001):
        d = enforce_fins(_tcp(cmd), _policy("fins:memory_area_read"))
        assert d.action is Action.ALLOW and d.operation == "fins:node_address"


def test_a_read_is_allowed_and_a_stop_the_contract_omits_is_refused():
    read = enforce_fins(_send(MEM_READ), _policy("fins:memory_area_read"))
    assert read.action is Action.ALLOW and read.operation == "fins:memory_area_read"
    stop = enforce_fins(_send(STOP), _policy("fins:memory_area_read"))
    assert stop.action is Action.BLOCK and stop.operation == "fins:stop"


def test_run_and_write_are_named():
    assert enforce_fins(_send(RUN), _policy()).operation == "fins:run"
    assert enforce_fins(_send(MEM_WRITE), _policy()).operation == "fins:memory_area_write"


def test_an_empty_contract_allows_every_command():
    assert enforce_fins(_send(STOP), _policy()).allowed


def test_the_mrc_and_src_are_sealed():
    d = enforce_fins(_send(RUN), _policy("fins:run"))
    assert "mrc=0x04" in d.method and "src=0x01" in d.method


def test_a_bad_magic_is_refused():
    assert enforce_fins(b"XXXX" + b"\x00" * 12, _policy()).action is Action.BLOCK


def test_a_tcp_command_that_carries_no_frame_is_refused():
    # 0x00000003 is an error/other FINS/TCP command, not a frame send.
    d = enforce_fins(_tcp(0x00000003), _policy())
    assert d.action is Action.BLOCK and "carries no FINS frame" in d.reason


def test_a_frame_too_short_for_its_command_is_refused():
    short = _tcp(0x00000002, b"\x80\x00\x02\x00")      # FINS header cut before MRC
    assert enforce_fins(short, _policy()).action is Action.BLOCK


async def _run(frames, allowed):
    from nazelo.l7_proxy_server import L7ProxyServer

    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readexactly(8)
                length = int.from_bytes(head[4:8], "big")   # counts after this field
                rest = await r.readexactly(length)
                command = int.from_bytes(rest[0:4], "big")
                frame = rest[8:]                            # after command + error
                if command == 0x00000002 and len(frame) >= 12:
                    seen.append(int.from_bytes(frame[10:12], "big"))
                w.write(_tcp(0x00000001))
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    policy = HostPolicy(host="plc", protocol="fins", port=port,
                        allowed_methods=allowed, addresses=("127.0.0.1",))
    decisions = []
    proxy = L7ProxyServer(policy_for=lambda h, p: policy,
                          dest_resolver=lambda first, lp: ("plc", port),
                          on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start("127.0.0.1", 0)
    reader, writer = await asyncio.open_connection("127.0.0.1", pport)
    try:
        for frame in frames:
            writer.write(frame)
            await writer.drain()
            try:
                await asyncio.wait_for(reader.read(64), timeout=2)
            except asyncio.TimeoutError:
                pass
    finally:
        writer.close()
        await proxy.stop()
        server.close()
        await server.wait_closed()
    return seen, decisions


def test_a_stop_is_stopped_on_the_wire_after_an_allowed_read():
    seen, decisions = asyncio.run(
        _run([_send(MEM_READ), _send(STOP)], ("fins:memory_area_read",)))
    assert MEM_READ in seen and STOP not in seen
    verdicts = [(d.operation, d.action) for d in decisions]
    assert ("fins:memory_area_read", Action.ALLOW) in verdicts
    assert ("fins:stop", Action.BLOCK) in verdicts
