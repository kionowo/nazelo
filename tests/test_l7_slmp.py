"""SLMP (Mitsubishi MELSEC) at the L7 proxy: the 2-byte command of a 3E/4E
binary request, decided against the contract. The ASCII form is refused.

Frames are built field by field from the SLMP Reference Manual. The last test
runs a real socket through the proxy with a stub device, as the Modbus tests
do."""

from __future__ import annotations

import asyncio
import struct

from nazelo.l7_proxy import (
    OT_PROTOCOLS,
    Action,
    HostPolicy,
    enforce_slmp,
    protocol_for_scheme,
)
from nazelo.ot_operations import unknown_operations

BATCH_READ, BATCH_WRITE, REMOTE_STOP = 0x0401, 0x1401, 0x1002


def _3e(command: int, sub: int = 0x0000, payload: bytes = b"") -> bytes:
    region = struct.pack("<HH", command, sub) + payload       # timer omitted below
    timer = struct.pack("<H", 0)
    data = timer + region
    return (struct.pack("<H", 0x0050)                          # request subheader
            + bytes([0x00, 0xFF]) + struct.pack("<H", 0x03FF) + bytes([0x00])
            + struct.pack("<H", len(data)) + data)


def _4e(command: int, sub: int = 0x0000, payload: bytes = b"") -> bytes:
    data = struct.pack("<H", 0) + struct.pack("<HH", command, sub) + payload
    return (struct.pack("<H", 0x0054) + struct.pack("<H", 1) + struct.pack("<H", 0)
            + bytes([0x00, 0xFF]) + struct.pack("<H", 0x03FF) + bytes([0x00])
            + struct.pack("<H", len(data)) + data)


def _policy(*allowed) -> HostPolicy:
    return HostPolicy(host="plc", protocol="slmp", allowed_methods=allowed)


def test_the_scheme_and_the_protocol_list():
    assert protocol_for_scheme("slmp") == "slmp"
    assert "slmp" in OT_PROTOCOLS


def test_a_contract_names_slmp_commands_by_name_or_code():
    assert unknown_operations("slmp", ["slmp:batch_read", "slmp:0x1401",
                                       "slmp:remote_stop"]) == []
    assert unknown_operations("slmp", ["slmp:melt"]) == ["slmp:melt"]


def test_a_3e_read_is_allowed_and_a_write_the_contract_omits_is_refused():
    read = enforce_slmp(_3e(BATCH_READ), _policy("slmp:batch_read"))
    assert read.action is Action.ALLOW and read.operation == "slmp:batch_read"
    write = enforce_slmp(_3e(BATCH_WRITE), _policy("slmp:batch_read"))
    assert write.action is Action.BLOCK and write.operation == "slmp:batch_write"


def test_a_4e_frame_is_read_past_its_serial_block():
    allow = enforce_slmp(_4e(BATCH_READ), _policy("slmp:batch_read"))
    assert allow.action is Action.ALLOW and allow.operation == "slmp:batch_read"
    stop = enforce_slmp(_4e(REMOTE_STOP), _policy("slmp:batch_read"))
    assert stop.action is Action.BLOCK and stop.operation == "slmp:remote_stop"


def test_the_subcommand_is_sealed_but_does_not_change_the_operation():
    word = enforce_slmp(_3e(BATCH_READ, sub=0x0000), _policy("slmp:batch_read"))
    bit = enforce_slmp(_3e(BATCH_READ, sub=0x0001), _policy("slmp:batch_read"))
    assert word.allowed and bit.allowed
    assert "sub=0x0000" in word.method and "sub=0x0001" in bit.method


def test_an_empty_contract_allows_every_command():
    assert enforce_slmp(_3e(REMOTE_STOP), _policy()).allowed


def test_the_ascii_form_is_refused_with_its_own_reason():
    ascii_frame = b"5000" + b"00FF03FF00" + b"000C" + b"00001401"
    d = enforce_slmp(ascii_frame, _policy())
    assert d.action is Action.BLOCK and "ASCII" in d.reason


def test_a_response_subheader_is_not_a_request():
    # 0xD000 is a 3E response; a client does not send it.
    resp = struct.pack("<H", 0x00D0) + b"\x00" * 13
    assert enforce_slmp(resp, _policy()).action is Action.BLOCK


def test_a_frame_too_short_for_its_command_is_refused():
    assert enforce_slmp(struct.pack("<H", 0x0050) + b"\x00\xff", _policy()).action \
        is Action.BLOCK


# --- a real socket through the proxy --------------------------------------------


async def _run(frames, allowed):
    from nazelo.l7_proxy_server import L7ProxyServer

    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readexactly(9)
                length = int.from_bytes(head[7:9], "little")
                data = await r.readexactly(length)
                seen.append(int.from_bytes(data[2:4], "little"))   # command
                w.write(struct.pack("<H", 0x00D0) + b"\x00\x00\x00\x00")
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    policy = HostPolicy(host="plc", protocol="slmp", port=port,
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


def test_a_remote_stop_is_stopped_on_the_wire_after_an_allowed_read():
    seen, decisions = asyncio.run(
        _run([_3e(BATCH_READ), _3e(REMOTE_STOP)], ("slmp:batch_read",)))
    assert BATCH_READ in seen and REMOTE_STOP not in seen
    verdicts = [(d.operation, d.action) for d in decisions]
    assert ("slmp:batch_read", Action.ALLOW) in verdicts
    assert ("slmp:remote_stop", Action.BLOCK) in verdicts
