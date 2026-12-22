"""Operation names for the industrial protocols the L7 proxy governs.

A contract's ``allowed_methods`` lists, for an OT target, the operations the
workload may use. Each may be written as a name (``read_holding_registers``)
or as its code (``fc:3``); both mean the same operation. The proxy reads the
code off the wire, decides on it, and seals the name.

Some operations keep the protocol itself running — an MQTT ``connect``, an S7
connection setup. A client cannot work without them, so they are *implicit*:
allowed whatever the contract lists. An empty ``allowed_methods`` allows every
operation.

A protocol may carry another inside one of its operations: Schneider's UMAS
rides in Modbus function 90. Its operations are written ``umas:<name>`` or
``umas:0x<code>`` in the same list, and the carrying function alone allows
none of them.

Pure data and lookups: a contract is checked here before anything runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional


@dataclass(frozen=True)
class Vocabulary:
    """The operations of one protocol: ``name -> code``, the prefix of the
    code form (``fc`` in ``fc:3``), the operations that are implicit, and
    those named with no code of their own (an S7 ``userdata`` request).
    ``carried`` is a vocabulary that travels inside this one's operation
    ``carrier``; a contract lists its tokens beside this one's."""

    protocol: str
    prefix: str
    operations: Dict[str, int]
    implicit: FrozenSet[str] = field(default_factory=frozenset)
    uncoded: FrozenSet[str] = field(default_factory=frozenset)
    carried: Optional["Vocabulary"] = None
    carrier: str = ""
    #: Unnamed codes are written in hex (``umas:0x7f``), the way the
    #: protocol's own documentation writes them.
    hex_codes: bool = False

    def name_of(self, code: int) -> str:
        """The name of *code*, or its code form when it has none."""
        for name, value in self.operations.items():
            if value == code:
                return name
        return f"{self.prefix}:{code:#04x}" if self.hex_codes else f"{self.prefix}:{code}"

    def resolve(self, token: str) -> Optional[str]:
        """The canonical name a contract's *token* designates, or ``None``
        when it designates nothing this protocol has."""
        text = str(token).strip()
        lowered = text.lower()
        if self.carried is not None and lowered.startswith(f"{self.carried.prefix}:"):
            return self.carried.resolve(text)
        for name in self.operations:
            if name.lower() == lowered:
                return name
        for name in (*self.implicit, *self.uncoded):
            if name.lower() == lowered:
                return name
        prefix = f"{self.prefix}:"
        if lowered.startswith(prefix):
            try:
                code = int(lowered[len(prefix):], 0)
            except ValueError:
                return None
            return self.name_of(code)
        return None

    def permits(self, allowed: Iterable[str], name: str) -> bool:
        """Whether an operation called *name* is allowed by *allowed* (a
        contract's ``allowed_methods``)."""
        allowed = tuple(allowed)
        if not allowed or name in self.implicit:
            return True
        return name in {self.resolve(token) for token in allowed}

    def permits_carried(self, allowed: Iterable[str], name: str) -> bool:
        """Whether the carried operation *name* is allowed by *allowed*.

        The carrier opens the channel and grants nothing in it. A contract
        that names the carrier, or any carried operation, gets the carried
        protocol's implicit ones (a UMAS session and its keep-alive); every
        other carried operation is named itself. A contract that names
        neither opens nothing: a Modbus read-only contract does not open UMAS."""
        allowed = tuple(allowed)
        if not allowed:
            return True
        resolved = {self.resolve(token) for token in allowed}
        if name in resolved:
            return True
        carried = self.carried
        if carried is None or name not in carried.implicit:
            return False
        return self.carrier in resolved or any(r in carried.operations for r in resolved)


# UMAS functions, by the byte after the session byte of a Modbus function 90
# request. Schneider does not publish the protocol; the table follows the
# public analyses of it (Kaspersky ICS CERT's, and the parsers of the community
# Wireshark dissector, NetworkMiner and Sandia's PEAT, which agree on every code
# here). A code missing here is sealed as ``umas:0x..`` and is allowed only by
# that code form.
#
# Upload is PC to PLC and download PLC to PC, as those parsers name them.
# Kaspersky's report words the two the other way round; the codes are the same.
#
# Opening the session and keeping it alive are implicit. A reservation is not:
# it takes control of the PLC, and it is what a client does before it starts,
# stops, transfers a program or writes variables — so a contract names it, like
# the act it precedes. Not every write needs one on the PLC's side (a memory
# block write does not), which changes nothing here: each write is named.
UMAS = Vocabulary("umas", "umas", {
    "umas:init_comm": 0x01,
    "umas:read_id": 0x02,
    "umas:read_project_info": 0x03,
    "umas:read_plc_info": 0x04,
    "umas:read_card_info": 0x06,
    "umas:get_block_info": 0x07,
    "umas:repeat": 0x0A,
    "umas:take_plc_reservation": 0x10,
    "umas:release_plc_reservation": 0x11,
    "umas:keep_alive": 0x12,
    "umas:read_memory_block": 0x20,
    "umas:write_memory_block": 0x21,
    "umas:read_variables": 0x22,
    "umas:write_variables": 0x23,
    "umas:read_coils_registers": 0x24,
    "umas:write_coils_registers": 0x25,
    "umas:read_data_dictionary": 0x26,
    "umas:data_dictionary_preload": 0x27,
    "umas:read_physical_address": 0x28,
    "umas:write_physical_address": 0x29,
    "umas:browse_events": 0x2A,
    "umas:initialize_upload": 0x30,
    "umas:upload_block": 0x31,
    "umas:end_strategy_upload": 0x32,
    "umas:initialize_download": 0x33,
    "umas:download_block": 0x34,
    "umas:end_strategy_download": 0x35,
    "umas:backup_restore": 0x36,
    "umas:preload_blocks": 0x37,
    "umas:read_eth_master_data": 0x39,
    "umas:start_plc": 0x40,
    "umas:stop_plc": 0x41,
    "umas:monitor_plc": 0x50,
    "umas:check_plc": 0x58,
    "umas:set_breakpoint": 0x60,
    "umas:private_message": 0x6D,
    "umas:enhanced_reservation": 0x6E,
    "umas:read_io_object": 0x70,
    "umas:write_io_object": 0x71,
    "umas:get_status_module": 0x73,
}, implicit=frozenset({"umas:init_comm", "umas:keep_alive"}), hex_codes=True)

#: The Modbus function that carries UMAS.
MODBUS_UMAS_FC = 90

MODBUS = Vocabulary("modbus", "fc", {
    "read_coils": 1,
    "read_discrete_inputs": 2,
    "read_holding_registers": 3,
    "read_input_registers": 4,
    "write_single_coil": 5,
    "write_single_register": 6,
    "read_exception_status": 7,
    "diagnostics": 8,
    "get_comm_event_counter": 11,
    "get_comm_event_log": 12,
    "write_multiple_coils": 15,
    "write_multiple_registers": 16,
    "report_server_id": 17,
    "read_file_record": 20,
    "write_file_record": 21,
    "mask_write_register": 22,
    "read_write_multiple_registers": 23,
    "read_fifo_queue": 24,
    "encapsulated_interface_transport": 43,
    "umas": MODBUS_UMAS_FC,
}, carried=UMAS, carrier="umas")

# S7comm job functions, by the function byte of the parameter block.
S7 = Vocabulary("s7", "fc", {
    "read_var": 0x04,
    "write_var": 0x05,
    "request_download": 0x1A,
    "download_block": 0x1B,
    "download_ended": 0x1C,
    "start_upload": 0x1D,
    "upload": 0x1E,
    "end_upload": 0x1F,
    "plc_control": 0x28,
    "plc_stop": 0x29,
    "setup_communication": 0xF0,
}, implicit=frozenset({"cotp_connect", "setup_communication"}),
   uncoded=frozenset({"userdata"}))

# MQTT control packets, by their type nibble.
MQTT = Vocabulary("mqtt", "type", {
    "connect": 1,
    "publish": 3,
    "puback": 4,
    "pubrec": 5,
    "pubrel": 6,
    "pubcomp": 7,
    "subscribe": 8,
    "unsubscribe": 10,
    "pingreq": 12,
    "disconnect": 14,
    "auth": 15,
}, implicit=frozenset({"connect", "puback", "pubrec", "pubrel", "pubcomp",
                       "pingreq", "disconnect", "auth"}))

# OPC UA services, by the numeric id of the request's binary encoding — the
# NodeId that opens the body of a request's first chunk (OPC 10000-6 §5.2.2.9,
# ids from the standard's NodeIds.csv). A secure channel and a session must
# open and close for a client to do anything, so those services are implicit,
# as is the `hello` that starts a connection. Discovery and every service that
# reads or changes the address space are named.
OPCUA = Vocabulary("opcua", "service", {
    "find_servers": 422,
    "get_endpoints": 428,
    "register_server": 437,
    "open_secure_channel": 446,
    "close_secure_channel": 452,
    "create_session": 461,
    "activate_session": 467,
    "close_session": 473,
    "cancel": 479,
    "add_nodes": 488,
    "add_references": 494,
    "delete_nodes": 500,
    "delete_references": 506,
    "browse": 527,
    "browse_next": 533,
    "translate_browse_paths_to_node_ids": 554,
    "register_nodes": 560,
    "unregister_nodes": 566,
    "query_first": 615,
    "query_next": 621,
    "read": 631,
    "history_read": 664,
    "write": 673,
    "history_update": 700,
    "call": 712,
    "create_monitored_items": 751,
    "modify_monitored_items": 763,
    "set_monitoring_mode": 769,
    "set_triggering": 775,
    "delete_monitored_items": 781,
    "create_subscription": 787,
    "modify_subscription": 793,
    "set_publishing_mode": 799,
    "publish": 826,
    "republish": 832,
    "transfer_subscriptions": 841,
    "delete_subscriptions": 847,
    "find_servers_on_network": 12208,
    "register_server2": 12211,
}, implicit=frozenset({"hello", "open_secure_channel", "close_secure_channel",
                       "get_endpoints", "create_session", "activate_session",
                       "close_session"}))

# CIP services whose meaning is specific to an object class, by (class, service)
# — a 0x52 on the Connection Manager (class 6) is Unconnected_Send, the same
# code elsewhere is a fragmented tag read (CIP Vol.1 Appendix A).
CIP_BY_CLASS = {
    (0x06, 0x4E): "cip:forward_close",
    (0x06, 0x52): "cip:unconnected_send",
    (0x06, 0x54): "cip:forward_open",
    (0x06, 0x5B): "cip:forward_open_ex",
}
#: Logix tag services (symbolic path, no class segment), by service code.
CIP_TAG = {
    0x4C: "cip:read_tag",
    0x4D: "cip:write_tag",
    0x4E: "cip:read_modify_write_tag",
    0x52: "cip:read_tag_fragmented",
    0x53: "cip:write_tag_fragmented",
}

# CIP generic common services (CIP Vol.1 Appendix A) — the same meaning on every
# object. The class-specific and tag names above have no single code, so they
# are carried as ``uncoded`` names a contract may still list.
CIP = Vocabulary("cip", "cip", {
    "cip:get_attributes_all": 0x01,
    "cip:set_attributes_all": 0x02,
    "cip:get_attribute_list": 0x03,
    "cip:set_attribute_list": 0x04,
    "cip:reset": 0x05,
    "cip:start": 0x06,
    "cip:stop": 0x07,
    "cip:create": 0x08,
    "cip:delete": 0x09,
    "cip:multiple_service_packet": 0x0A,
    "cip:apply_attributes": 0x0D,
    "cip:get_attribute_single": 0x0E,
    "cip:set_attribute_single": 0x10,
    "cip:find_next_object_instance": 0x11,
    "cip:restore": 0x15,
    "cip:save": 0x16,
    "cip:get_member": 0x18,
    "cip:set_member": 0x19,
}, uncoded=frozenset(set(CIP_BY_CLASS.values()) | set(CIP_TAG.values())),
   hex_codes=True)


def cip_service_name(service: int, cip_class: Optional[int]) -> str:
    """The name of a CIP service on an object of *cip_class*: the class-specific
    name where one is defined, else the Logix tag name for a symbolic request
    (no class), else the generic common-service name, else ``cip:0x<code>``."""
    if cip_class is not None and (cip_class, service) in CIP_BY_CLASS:
        return CIP_BY_CLASS[(cip_class, service)]
    if cip_class is None and service in CIP_TAG:
        return CIP_TAG[service]
    return CIP.name_of(service)


def cip_known_names() -> FrozenSet[str]:
    """Every CIP operation name a contract may list — the generic services, the
    class-specific ones, and the Logix tag services."""
    return frozenset(set(CIP.operations) | set(CIP_BY_CLASS.values())
                     | set(CIP_TAG.values()))


# EtherNet/IP encapsulation commands, by the command word of the 24-byte header
# (CIP Vol.2 Table 2-3.1). The commands that open, list or close a session are
# implicit — a client cannot work without them, and none carries a CIP request.
# ``send_rr_data`` (unconnected) and ``send_unit_data`` (connected) carry a CIP
# message, decided on what they carry; ENIP ``carries`` CIP so a contract lists
# its ``cip:`` tokens beside the ``enip:`` ones.
ENIP = Vocabulary("enip", "enip", {
    "enip:nop": 0x0000,
    "enip:list_services": 0x0004,
    "enip:list_identity": 0x0063,
    "enip:list_interfaces": 0x0064,
    "enip:register_session": 0x0065,
    "enip:unregister_session": 0x0066,
    "enip:send_rr_data": 0x006F,
    "enip:send_unit_data": 0x0070,
    "enip:indicate_status": 0x0072,
    "enip:cancel": 0x0073,
}, implicit=frozenset({"enip:nop", "enip:list_services", "enip:list_identity",
                       "enip:list_interfaces", "enip:register_session",
                       "enip:unregister_session", "enip:indicate_status",
                       "enip:cancel"}),
   carried=CIP, carrier="enip:send_rr_data", hex_codes=True)


# SLMP (Mitsubishi MELSEC), by the 2-byte command of a request (SLMP Reference
# Manual; the codes match the public pymcprotocol mapping). Binary 3E/4E only —
# the ASCII form is refused. The subcommand (bit/word, addressing width) is
# sealed in ``method`` but does not change the operation.
SLMP = Vocabulary("slmp", "slmp", {
    "slmp:batch_read": 0x0401,
    "slmp:batch_write": 0x1401,
    "slmp:random_read": 0x0403,
    "slmp:random_write": 0x1402,
    "slmp:read_cpu_model": 0x0101,
    "slmp:loopback_test": 0x0619,
    "slmp:remote_run": 0x1001,
    "slmp:remote_stop": 0x1002,
    "slmp:remote_pause": 0x1003,
    "slmp:remote_latch_clear": 0x1005,
    "slmp:remote_reset": 0x1006,
}, hex_codes=True)


# FINS (Omron), by the 16-bit command (MRC high byte, SRC low byte) of a FINS
# frame carried over FINS/TCP (FINS command Reference). The node-address
# handshake carries no FINS command and is implicit.
FINS = Vocabulary("fins", "fins", {
    "fins:memory_area_read": 0x0101,
    "fins:memory_area_write": 0x0102,
    "fins:memory_area_fill": 0x0103,
    "fins:multiple_memory_area_read": 0x0104,
    "fins:memory_area_transfer": 0x0105,
    "fins:parameter_area_read": 0x0201,
    "fins:parameter_area_write": 0x0202,
    "fins:program_area_read": 0x0306,
    "fins:program_area_write": 0x0307,
    "fins:run": 0x0401,
    "fins:stop": 0x0402,
    "fins:cpu_unit_data_read": 0x0501,
    "fins:cpu_unit_status_read": 0x0601,
    "fins:clock_read": 0x0701,
    "fins:clock_write": 0x0702,
    "fins:error_clear": 0x2102,
    "fins:force_set_reset": 0x2301,
    "fins:force_set_reset_cancel": 0x2302,
}, implicit=frozenset({"fins:node_address"}), hex_codes=True)


# ADS/AMS (Beckhoff), by the 2-byte ADS command id of the AMS header (ADS spec,
# "Command IDs"). The transport opens with a 6-byte AMS/TCP header (2 reserved +
# 4 length); a non-zero reserved field marks an AMS router command, refused.
ADS = Vocabulary("ads", "ads", {
    "ads:read_device_info": 0x0001,
    "ads:read": 0x0002,
    "ads:write": 0x0003,
    "ads:read_state": 0x0004,
    "ads:write_control": 0x0005,
    "ads:add_device_notification": 0x0006,
    "ads:delete_device_notification": 0x0007,
    "ads:device_notification": 0x0008,
    "ads:read_write": 0x0009,
}, implicit=frozenset({"ads:get_handle", "ads:release_handle"}), hex_codes=True)

#: ADS symbol index groups that are variable ADDRESSING, not data access: a
#: client resolves a variable's name to a handle and releases it around every
#: read or write by name (Beckhoff ADS spec). They are plumbing, named and
#: implicit, so blocking ``ads:write`` stops a data write without also breaking
#: a read-by-name (whose handle release is a Write to SYM_RELEASEHND).
ADS_HANDLE_GROUPS = {
    (0x0009, 0xF003): "ads:get_handle",       # ReadWrite SYM_HNDBYNAME: name -> handle
    (0x0003, 0xF006): "ads:release_handle",   # Write SYM_RELEASEHND: free the handle
}


_VOCABULARIES: Dict[str, Vocabulary] = {
    v.protocol: v for v in (MODBUS, S7, MQTT, OPCUA, ENIP, SLMP, FINS, ADS)}



def register_vocabulary(vocabulary: Vocabulary) -> None:
    """Add the operations of a protocol a vertical governs."""
    _VOCABULARIES[vocabulary.protocol] = vocabulary


def vocabulary_for(protocol: str) -> Optional[Vocabulary]:
    return _VOCABULARIES.get(protocol)


def unknown_operations(protocol: str, allowed: Iterable[str]) -> List[str]:
    """The tokens of a contract's ``allowed_methods`` that name no operation of
    *protocol* — a rule that would never match. Empty for a protocol with no
    vocabulary (HTTP methods are not checked here)."""
    vocabulary = _VOCABULARIES.get(protocol)
    if vocabulary is None:
        return []
    return [str(token) for token in allowed if vocabulary.resolve(token) is None]
