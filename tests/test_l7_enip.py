"""EtherNet/IP + CIP at the L7 proxy: the encapsulation command, then the CIP
service it carries, decided on its target class.

Frames are built field by field from the CIP specification (Vol.1 and Vol.2).
The last test runs a real socket through the proxy with a stub PLC, as the
Modbus socket tests do — no EtherNet/IP client library is needed to prove the
proxy reads the wire and stops a forbidden service before the PLC.
"""

from __future__ import annotations

import asyncio
import struct

from nazelo.l7_proxy import (
    OT_PROTOCOLS,
    Action,
    HostPolicy,
    enforce_enip,
    protocol_for_scheme,
)
from nazelo.ot_operations import unknown_operations

REGISTER_SESSION, SEND_RR_DATA, SEND_UNIT_DATA = 0x0065, 0x006F, 0x0070


def _encap(command: int, data: bytes = b"") -> bytes:
    return (struct.pack("<HH", command, len(data))
            + struct.pack("<II", 1, 0) + b"\x00" * 8 + struct.pack("<I", 0) + data)


def _cip(service: int, path: bytes, body: bytes = b"") -> bytes:
    assert len(path) % 2 == 0
    return bytes([service, len(path) // 2]) + path + body


def _class_path(cip_class: int, instance: int = 1) -> bytes:
    return bytes([0x20, cip_class, 0x24, instance])


def _symbolic_path(tag: bytes = b"Level") -> bytes:
    pad = b"\x00" if len(tag) % 2 else b""
    return bytes([0x91, len(tag)]) + tag + pad


def _rr_data(cip_msg: bytes) -> bytes:
    """A SendRRData carrying *cip_msg* in an unconnected data item (0x00B2)."""
    cpf = (struct.pack("<H", 2)
           + struct.pack("<HH", 0x0000, 0)                 # null address item
           + struct.pack("<HH", 0x00B2, len(cip_msg)) + cip_msg)
    return _encap(SEND_RR_DATA, struct.pack("<IH", 0, 0) + cpf)


def _unit_data(cip_msg: bytes, seq: int = 1) -> bytes:
    """A SendUnitData carrying *cip_msg* in a connected data item (0x00B1),
    after its 2-byte sequence count."""
    body = struct.pack("<H", seq) + cip_msg
    cpf = (struct.pack("<H", 2)
           + struct.pack("<HHI", 0x00A1, 4, 7)             # connected address item
           + struct.pack("<HH", 0x00B1, len(body)) + body)
    return _encap(SEND_UNIT_DATA, struct.pack("<IH", 0, 0) + cpf)


def _policy(*allowed) -> HostPolicy:
    return HostPolicy(host="plc", protocol="enip", allowed_methods=allowed)


# --- the vocabulary -------------------------------------------------------------


def test_the_scheme_and_the_protocol_list():
    # "ethernet_ip" has an underscore, which is not a valid URL scheme, so a
    # target names the protocol "enip".
    assert protocol_for_scheme("enip") == "enip"
    assert "enip" in OT_PROTOCOLS


def test_a_contract_names_enip_and_cip_tokens_and_a_bad_one_is_caught():
    assert unknown_operations("enip", [
        "enip:register_session", "cip:read_tag", "cip:unconnected_send",
        "cip:0x4c", "cip:get_attribute_single"]) == []
    assert unknown_operations("enip", ["cip:fly", "enip:teleport"]) == [
        "cip:fly", "enip:teleport"]


# --- the encapsulation layer ----------------------------------------------------


def test_session_commands_are_implicit():
    assert enforce_enip(_encap(REGISTER_SESSION), _policy("cip:read_tag")).allowed


def test_an_unknown_command_the_contract_omits_is_refused():
    # Every named encapsulation command is either a session command (implicit)
    # or a carrier. A command code the standard does not define, under a
    # contract that lists only CIP, is refused.
    unknown = enforce_enip(_encap(0x00AA), _policy("cip:read_tag"))
    assert unknown.action is Action.BLOCK and unknown.operation == "enip:0xaa"


def test_too_short_for_a_header_is_refused():
    assert enforce_enip(b"\x6f\x00\x00", _policy()).action is Action.BLOCK


def test_an_encapsulation_length_past_the_frame_is_refused():
    frame = bytearray(_encap(SEND_RR_DATA, b"xx"))
    frame[2:4] = struct.pack("<H", 500)
    assert enforce_enip(bytes(frame), _policy()).action is Action.BLOCK


# --- the CIP service, unconnected and connected ---------------------------------


def test_a_read_is_allowed_and_a_write_the_contract_omits_is_refused():
    read = enforce_enip(_rr_data(_cip(0x4C, _symbolic_path())), _policy("cip:read_tag"))
    assert read.action is Action.ALLOW and read.operation == "cip:read_tag"
    write = enforce_enip(_rr_data(_cip(0x4D, _symbolic_path())), _policy("cip:read_tag"))
    assert write.action is Action.BLOCK and write.operation == "cip:write_tag"


def test_the_service_is_read_with_its_class():
    # 0x0E on any object is Get_Attribute_Single; via a class path.
    msg = _cip(0x0E, _class_path(0x01))
    assert enforce_enip(_rr_data(msg), _policy("cip:get_attribute_single")).allowed


def test_a_connected_send_unit_data_is_read_past_its_sequence_count():
    msg = _cip(0x4C, _symbolic_path())
    allow = enforce_enip(_unit_data(msg), _policy("cip:read_tag"))
    assert allow.allowed and allow.operation == "cip:read_tag"
    assert enforce_enip(_unit_data(_cip(0x4D, _symbolic_path())),
                        _policy("cip:read_tag")).action is Action.BLOCK


def test_an_empty_contract_allows_every_service():
    assert enforce_enip(_rr_data(_cip(0x4D, _symbolic_path())), _policy()).allowed


# --- the collision: a code reads by its class -----------------------------------


def test_0x52_is_unconnected_send_on_the_connection_manager_and_a_frag_read_elsewhere():
    # On class 6, 0x52 is Unconnected_Send (a carrier). Its embedded message is
    # what gets decided; here it carries a read the contract allows.
    inner = _cip(0x4C, _symbolic_path())
    unconn = _cip(0x52, _class_path(0x06),
                  bytes([0x07, 0xF0]) + struct.pack("<H", len(inner)) + inner
                  + bytes([0x01, 0x00, 0x01, 0x00]))      # route path
    assert enforce_enip(_rr_data(unconn), _policy("cip:unconnected_send",
                                                  "cip:read_tag")).allowed
    # On a symbolic path, 0x52 is a fragmented tag read.
    frag = _cip(0x52, _symbolic_path())
    d = enforce_enip(_rr_data(frag), _policy("cip:read_tag"))
    assert d.action is Action.BLOCK and d.operation == "cip:read_tag_fragmented"


# --- carriers: the embedded message is decided ----------------------------------


def test_an_unconnected_send_carrying_a_forbidden_service_is_refused():
    inner = _cip(0x4D, _symbolic_path())                  # a write
    unconn = _cip(0x52, _class_path(0x06),
                  bytes([0x07, 0xF0]) + struct.pack("<H", len(inner)) + inner
                  + bytes([0x01, 0x00, 0x01, 0x00]))
    d = enforce_enip(_rr_data(unconn), _policy("cip:unconnected_send", "cip:read_tag"))
    assert d.action is Action.BLOCK and d.operation == "cip:write_tag"


def test_unconnected_send_itself_must_be_named():
    inner = _cip(0x4C, _symbolic_path())
    unconn = _cip(0x52, _class_path(0x06),
                  bytes([0x07, 0xF0]) + struct.pack("<H", len(inner)) + inner
                  + bytes([0x01, 0x00, 0x01, 0x00]))
    d = enforce_enip(_rr_data(unconn), _policy("cip:read_tag"))
    assert d.action is Action.BLOCK and d.operation == "cip:unconnected_send"


def test_a_multiple_service_packet_passes_only_when_every_message_passes():
    r1 = _cip(0x4C, _symbolic_path(b"A"))
    r2 = _cip(0x4C, _symbolic_path(b"B"))
    w = _cip(0x4D, _symbolic_path(b"C"))

    def packet(messages):
        count = len(messages)
        offsets, blob, pos = [], b"", 2 + count * 2
        for m in messages:
            offsets.append(pos)
            blob += m
            pos += len(m)
        header = struct.pack("<H", count) + b"".join(struct.pack("<H", o) for o in offsets)
        return _cip(0x0A, _class_path(0x02), header + blob)

    allow = enforce_enip(_rr_data(packet([r1, r2])),
                         _policy("cip:multiple_service_packet", "cip:read_tag"))
    assert allow.allowed
    refuse = enforce_enip(_rr_data(packet([r1, w])),
                          _policy("cip:multiple_service_packet", "cip:read_tag"))
    assert refuse.action is Action.BLOCK and refuse.operation == "cip:write_tag"


def test_a_nested_carrier_past_the_depth_cap_is_refused():
    # Multiple -> Multiple -> ... : a packet that only ever carries packets
    # cannot recurse for ever.
    def wrap(inner):
        header = struct.pack("<HH", 1, 4)
        return _cip(0x0A, _class_path(0x02), header + inner)

    msg = _cip(0x4C, _symbolic_path())
    for _ in range(8):
        msg = wrap(msg)
    d = enforce_enip(_rr_data(msg), _policy("cip:multiple_service_packet", "cip:read_tag"))
    assert d.action is Action.BLOCK and "nested" in d.reason


# --- truncation is fail-closed --------------------------------------------------


def test_a_cip_message_whose_path_runs_past_the_frame_is_refused():
    bad = bytes([0x4C, 0x7F]) + b"\x91\x02ab"             # path_size 0x7f words
    assert enforce_enip(_rr_data(bad), _policy()).action is Action.BLOCK


def test_send_data_with_no_cip_item_is_refused():
    cpf = struct.pack("<H", 1) + struct.pack("<HH", 0x0000, 0)
    frame = _encap(SEND_RR_DATA, struct.pack("<IH", 0, 0) + cpf)
    assert enforce_enip(frame, _policy()).action is Action.BLOCK


# --- a real socket through the proxy with a stub PLC ----------------------------


async def _start_stub_plc(seen):
    """A PLC that echoes whatever reaches it, recording the CIP service of each
    request. Started on the caller's running loop."""
    async def handle(r, w):
        try:
            while True:
                header = await r.readexactly(24)
                length = int.from_bytes(header[2:4], "little")
                data = await r.readexactly(length) if length else b""
                # The CIP service is the first byte of the unconnected data item;
                # find item type 0x00B2.
                if len(data) >= 8:
                    pos, count = 8, int.from_bytes(data[6:8], "little")
                    for _ in range(count):
                        t, ln = struct.unpack_from("<HH", data, pos)
                        if t == 0x00B2 and ln:
                            seen.append(data[pos + 4] & 0x7F)
                        pos += 4 + ln
                w.write(header + data)
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _run(frames, allowed):
    from nazelo.l7_proxy_server import L7ProxyServer

    seen = []
    server, port = await _start_stub_plc(seen)
    policy = HostPolicy(host="plc", protocol="enip", port=port,
                        allowed_methods=allowed, addresses=("127.0.0.1",))
    decisions = []
    proxy = L7ProxyServer(policy_for=lambda h, p: policy,
                          dest_resolver=lambda first, lp: ("plc", port),
                          on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start("127.0.0.1", 0)
    reader, writer = await asyncio.open_connection("127.0.0.1", pport)
    got = b""
    try:
        for frame in frames:
            writer.write(frame)
            await writer.drain()
            try:
                got += await asyncio.wait_for(reader.read(4096), timeout=2)
            except asyncio.TimeoutError:
                pass
    finally:
        writer.close()
        await proxy.stop()
        server.close()
        await server.wait_closed()
    return seen, decisions, got


def test_a_write_is_stopped_on_the_wire_after_an_allowed_read():
    read = _rr_data(_cip(0x4C, _symbolic_path()))
    write = _rr_data(_cip(0x4D, _symbolic_path()))
    seen, decisions, _ = asyncio.run(_run([read, write], ("cip:read_tag",)))
    assert 0x4C in seen and 0x4D not in seen          # the write never reached the PLC
    verdicts = [(d.operation, d.action) for d in decisions]
    assert ("cip:read_tag", Action.ALLOW) in verdicts
    assert ("cip:write_tag", Action.BLOCK) in verdicts
