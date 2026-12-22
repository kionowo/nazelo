"""ADS/AMS (Beckhoff) at the L7 proxy: the ADS command id of the AMS header.
A router command (the AMS/TCP reserved field set) is refused.

Frames are built field by field from the ADS/AMS specification. The last test
runs a real socket through the proxy with a stub device.
"""

from __future__ import annotations

import asyncio
import struct

from nazelo.l7_proxy import (
    OT_PROTOCOLS,
    Action,
    HostPolicy,
    enforce_ads,
    protocol_for_scheme,
)
from nazelo.ot_operations import unknown_operations

READ, WRITE, WRITE_CONTROL = 0x0002, 0x0003, 0x0005


def _ams(command: int, reserved: int = 0, payload: bytes = b"") -> bytes:
    # AMS header: target NetId(6) + port(2), source NetId(6) + port(2),
    # command id(2), state flags(2), length(4), error(4), invoke id(4) = 32.
    ams = (b"\x00" * 8 + b"\x00" * 8 + struct.pack("<H", command)
           + struct.pack("<H", 4) + struct.pack("<I", len(payload))
           + struct.pack("<I", 0) + struct.pack("<I", 1) + payload)
    return struct.pack("<HI", reserved, len(ams)) + ams


def _policy(*allowed) -> HostPolicy:
    return HostPolicy(host="plc", protocol="ads", allowed_methods=allowed)


def test_the_scheme_and_the_protocol_list():
    assert protocol_for_scheme("ads") == "ads"
    assert "ads" in OT_PROTOCOLS


def test_a_contract_names_ads_commands_by_name_or_code():
    assert unknown_operations("ads", ["ads:read", "ads:0x0003", "ads:write_control"]) == []
    assert unknown_operations("ads", ["ads:melt"]) == ["ads:melt"]


def test_a_read_is_allowed_and_a_write_the_contract_omits_is_refused():
    read = enforce_ads(_ams(READ), _policy("ads:read"))
    assert read.action is Action.ALLOW and read.operation == "ads:read"
    write = enforce_ads(_ams(WRITE), _policy("ads:read"))
    assert write.action is Action.BLOCK and write.operation == "ads:write"


def test_write_control_is_named():
    assert enforce_ads(_ams(WRITE_CONTROL), _policy()).operation == "ads:write_control"


def _ams_group(command, index_group, index_offset=0):
    """An ADS Read/Write/ReadWrite whose data opens with an index group."""
    payload = struct.pack("<II", index_group, index_offset) + struct.pack("<I", 0)
    return _ams(command, payload=payload)


SYM_HNDBYNAME, SYM_VALBYHND, SYM_RELEASEHND = 0xF003, 0xF005, 0xF006


def test_handle_resolve_and_release_are_implicit_plumbing():
    # A read-by-name resolves a handle (ReadWrite SYM_HNDBYNAME) and releases it
    # (Write SYM_RELEASEHND). Both are addressing, not data access, so a
    # contract that allows only reads still lets them through.
    read_only = _policy("ads:read")
    get = enforce_ads(_ams_group(0x0009, SYM_HNDBYNAME), read_only)
    assert get.action is Action.ALLOW and get.operation == "ads:get_handle"
    rel = enforce_ads(_ams_group(0x0003, SYM_RELEASEHND), read_only)
    assert rel.action is Action.ALLOW and rel.operation == "ads:release_handle"


def test_a_data_write_is_blocked_while_handle_release_is_not():
    # The robust property: blocking ads:write stops a real write (to a value
    # group) without breaking a read-by-name's handle release.
    read_only = _policy("ads:read")
    data_write = enforce_ads(_ams_group(0x0003, SYM_VALBYHND), read_only)
    assert data_write.action is Action.BLOCK and data_write.operation == "ads:write"
    assert enforce_ads(_ams_group(0x0003, SYM_RELEASEHND), read_only).allowed


def test_an_empty_contract_allows_every_command():
    assert enforce_ads(_ams(WRITE), _policy()).allowed


def test_a_router_command_is_refused():
    # A non-zero AMS/TCP reserved field marks a router command (port open),
    # not an ADS command.
    d = enforce_ads(_ams(READ, reserved=1), _policy())
    assert d.action is Action.BLOCK and "router command" in d.reason


def test_a_frame_too_short_for_its_command_is_refused():
    assert enforce_ads(struct.pack("<HI", 0, 4) + b"\x00\x00\x00\x00",
                       _policy()).action is Action.BLOCK


def test_the_command_id_is_sealed():
    assert "cmd=0x0002" in enforce_ads(_ams(READ), _policy("ads:read")).method


async def _run(frames, allowed):
    from nazelo.l7_proxy_server import L7ProxyServer

    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readexactly(6)
                length = int.from_bytes(head[2:6], "little")
                ams = await r.readexactly(length)
                if len(ams) >= 18:
                    seen.append(int.from_bytes(ams[16:18], "little"))
                w.write(_ams(0x0002))
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    policy = HostPolicy(host="plc", protocol="ads", port=port,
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


def test_a_write_is_stopped_on_the_wire_after_an_allowed_read():
    seen, decisions = asyncio.run(_run([_ams(READ), _ams(WRITE)], ("ads:read",)))
    assert READ in seen and WRITE not in seen
    verdicts = [(d.operation, d.action) for d in decisions]
    assert ("ads:read", Action.ALLOW) in verdicts
    assert ("ads:write", Action.BLOCK) in verdicts
