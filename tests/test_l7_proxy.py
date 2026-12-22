"""The L7 enforcement engine — the stream proxy's decision core.

Pure over bytes, so it is tested without a socket. The TLS SNI parser is checked
against a REAL ClientHello driven through Python's ssl, not a hand-built fixture.
"""

from __future__ import annotations

import ssl

from nazelo.l7_proxy import (
    Action,
    HostPolicy,
    Observation,
    TlsMode,
    _mqtt_topic_matches,
    enforce,
    enforce_http,
    enforce_modbus,
    enforce_mqtt,
    enforce_s7,
    enforce_tls,
    parse_tls_sni,
    sniff,
)


def _real_client_hello(server_hostname: str) -> bytes:
    """A genuine TLS ClientHello (with SNI) captured from Python's ssl stack."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    sslobj = ctx.wrap_bio(inb, outb, server_hostname=server_hostname)
    try:
        sslobj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outb.read()


# --- sniff --------------------------------------------------------------------


def test_sniff_classifies_http_tls_and_unknown():
    assert sniff(b"GET / HTTP/1.1\r\n") == "http"
    assert sniff(b"POST /x HTTP/1.1\r\n") == "http"
    assert sniff(_real_client_hello("example.com")) == "tls"
    assert sniff(b"\x00\x01\x02 garbage") == "unknown"
    assert sniff(b"") == "unknown"


# --- HTTP enforcement ---------------------------------------------------------


_HTTP_POLICY = HostPolicy(host="api.example.com", allowed_methods=("GET", "POST"),
                          max_payload_bytes=1024)


def test_http_allows_a_contract_method_within_size():
    d = enforce_http(b"GET /v1/data HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                     _HTTP_POLICY)
    assert d.action is Action.ALLOW and d.method == "GET"
    assert d.observation is Observation.COMPLETE


def test_http_blocks_a_method_outside_the_contract():
    d = enforce_http(b"DELETE /v1/data HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
                     _HTTP_POLICY)
    assert d.action is Action.BLOCK and "DELETE" in d.reason


def test_http_blocks_an_oversized_payload():
    body = b"POST /up HTTP/1.1\r\nContent-Length: 2048\r\n\r\n"
    d = enforce_http(body, _HTTP_POLICY)
    assert d.action is Action.BLOCK and d.payload_bytes == 2048


def test_http_unparseable_is_blocked_fail_closed():
    d = enforce_http(b"not a real http request at all", _HTTP_POLICY)
    assert d.action is Action.BLOCK and "unparseable" in d.reason


def test_http_non_integer_content_length_is_blocked():
    d = enforce_http(b"POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n", _HTTP_POLICY)
    assert d.action is Action.BLOCK


def test_http_empty_allowed_methods_permits_any_method():
    open_policy = HostPolicy(host="h", allowed_methods=(), max_payload_bytes=None)
    d = enforce_http(b"PATCH / HTTP/1.1\r\n\r\n", open_policy)
    assert d.action is Action.ALLOW


# --- TLS SNI + modes ----------------------------------------------------------


def test_parse_tls_sni_extracts_the_real_hostname():
    assert parse_tls_sni(_real_client_hello("service.internal.example")) \
        == "service.internal.example"


def test_parse_tls_sni_on_truncated_bytes_returns_none_not_raises():
    hello = _real_client_hello("example.com")
    assert parse_tls_sni(hello[:20]) is None
    assert parse_tls_sni(b"\x16\x03\x01") is None


def test_tls_sni_mode_allows_host_but_seals_semantics_unavailable():
    pol = HostPolicy(host="example.com", allowed_methods=("GET",), tls_mode=TlsMode.SNI)
    d = enforce_tls(_real_client_hello("example.com"), pol)
    assert d.action is Action.ALLOW
    assert d.observation is Observation.UNAVAILABLE   # never green on unseen method
    assert d.host == "example.com"


def test_tls_deny_all_host_is_blocked_not_allowed():
    # A deny-all policy (no method permitted — an unlisted host under the
    # bypass lock) must NOT ride through under TLS: the proxy is the host
    # enforcement point, it cannot lean on L4 having filtered the host.
    pol = HostPolicy(host="example.org", allowed_methods=("__none__",),
                     tls_mode=TlsMode.SNI)
    d = enforce_tls(_real_client_hello("example.org"), pol)
    assert d.action is Action.BLOCK and "allow-list" in d.reason


def test_tls_terminate_mode_over_ciphertext_is_blocked_not_passed():
    pol = HostPolicy(host="example.com", tls_mode=TlsMode.TERMINATE)
    d = enforce_tls(_real_client_hello("example.com"), pol)
    assert d.action is Action.BLOCK and "termination" in d.reason


def test_tls_sdk_mode_denies_every_connection_today():
    """SDK mode is fail-closed because its token path is not dispatched.

    `l7_action_sdk.enforce_sdk_http` verifies the gate's per-request token, and
    nothing calls it: neither `enforce_http` (which never reads a header) nor
    this branch. So a host set to SDK mode is denied whatever the workload
    sends — the safe direction, and not what "admits only a validly-tokened
    request" describes. The old name for this test said "without a token",
    which reads as though a tokened request would pass. None can.
    """
    pol = HostPolicy(host="example.com", tls_mode=TlsMode.SDK)
    d = enforce_tls(_real_client_hello("example.com"), pol)
    assert d.action is Action.BLOCK and "token" in d.reason


def test_the_cleartext_path_reads_no_action_token_either():
    """The other half of the same fact, so wiring one without the other shows."""
    import inspect

    from nazelo import l7_proxy
    from nazelo.l7_action_sdk import TOKEN_HEADER

    source = inspect.getsource(l7_proxy.enforce_http)

    assert TOKEN_HEADER not in source


# --- the dispatcher -----------------------------------------------------------


def test_enforce_dispatches_and_denies_unknown_protocols():
    assert enforce(b"GET / HTTP/1.1\r\n\r\n", _HTTP_POLICY).protocol == "http"
    assert enforce(_real_client_hello("example.com"),
                   HostPolicy(host="example.com", tls_mode=TlsMode.SNI)).protocol == "tls"
    # An opaque stream on an allowed port is refused, not passed.
    d = enforce(b"\x01\x02\x03\x04\x05 opaque", _HTTP_POLICY)
    assert d.action is Action.BLOCK and d.protocol == "unknown"


# --- OT protocols (moved onto the proxy) -------------------------------------


def _modbus(fc: int) -> bytes:
    # MBAP: txn(2) proto(2)=0 len(2) unit(1) fc(1)
    return bytes([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, fc]) + b"\x00\x00\x00\x01"


_MODBUS_POLICY = HostPolicy(host="plc", protocol="modbus",
                            blocked_function_codes=(5, 6))  # write coil/register


def test_modbus_blocks_a_forbidden_function_code():
    d = enforce_modbus(_modbus(5), _MODBUS_POLICY)
    assert d.action is Action.BLOCK and d.method == "fc=5"


def test_modbus_allows_a_read_function_code():
    d = enforce_modbus(_modbus(3), _MODBUS_POLICY)  # read holding registers
    assert d.action is Action.ALLOW


def test_modbus_fail_closed_on_a_non_pdu_boundary():
    assert enforce_modbus(b"\x00\x01", _MODBUS_POLICY).action is Action.BLOCK  # too short
    bad = bytearray(_modbus(3))
    bad[2] = 0x01  # protocol id != 0
    assert enforce_modbus(bytes(bad), _MODBUS_POLICY).action is Action.BLOCK


def test_mqtt_blocks_a_publish_to_a_forbidden_topic():
    topic = b"secret/telemetry"
    pkt = bytes([0x30, 2 + len(topic)]) + len(topic).to_bytes(2, "big") + topic
    pol = HostPolicy(host="broker", protocol="mqtt", blocked_topics=("secret/#",))
    d = enforce_mqtt(pkt, pol)
    assert d.action is Action.BLOCK and d.method == "secret/telemetry"


def test_mqtt_allows_an_unlisted_topic_and_non_publish():
    topic = b"public/data"
    pub = bytes([0x30, 2 + len(topic)]) + len(topic).to_bytes(2, "big") + topic
    pol = HostPolicy(host="broker", protocol="mqtt", blocked_topics=("secret/#",))
    assert enforce_mqtt(pub, pol).action is Action.ALLOW
    assert enforce_mqtt(bytes([0x10, 0x00]), pol).action is Action.ALLOW  # CONNECT


def test_mqtt_topic_wildcards():
    assert _mqtt_topic_matches("secret/#", "secret/a/b")
    assert _mqtt_topic_matches("a/+/c", "a/b/c")
    assert not _mqtt_topic_matches("a/+/c", "a/b/d")
    assert not _mqtt_topic_matches("secret/x", "public/x")


def test_s7_blocks_a_forbidden_function():
    pdu = bytearray(20)
    pdu[0] = 0x03
    pdu[17] = 0x04
    pol = HostPolicy(host="s7plc", protocol="s7", blocked_function_codes=(4,))
    assert enforce_s7(bytes(pdu), pol).action is Action.BLOCK


def test_ot_dispatch_routes_by_protocol():
    assert enforce(_modbus(5), _MODBUS_POLICY).protocol == "modbus"
    assert enforce(_modbus(5), _MODBUS_POLICY).action is Action.BLOCK



# --- the contract's operations, by name or by code ----------------------------


def test_modbus_refuses_an_operation_the_contract_does_not_name():
    pol = HostPolicy(host="plc", protocol="modbus", allowed_methods=("read_holding_registers",))
    assert enforce_modbus(_modbus(3), pol).action is Action.ALLOW
    write = enforce_modbus(_modbus(6), pol)
    assert write.action is Action.BLOCK and write.operation == "write_single_register"
    assert "not in the contract" in write.reason


def test_a_code_and_a_name_designate_the_same_modbus_operation():
    by_code = HostPolicy(host="plc", protocol="modbus", allowed_methods=("fc:0x03",))
    assert enforce_modbus(_modbus(3), by_code).operation == "read_holding_registers"
    assert enforce_modbus(_modbus(3), by_code).action is Action.ALLOW
    assert enforce_modbus(_modbus(16), by_code).action is Action.BLOCK


def test_a_blocked_code_wins_over_an_allowed_name():
    pol = HostPolicy(host="plc", protocol="modbus", allowed_methods=("write_single_coil",),
                     blocked_function_codes=(5,))
    assert enforce_modbus(_modbus(5), pol).action is Action.BLOCK


def _s7_job(fc: int) -> bytes:
    body = b"\x02\xf0\x80" + b"\x32\x01\x00\x00\x00\x00\x00\x02\x00\x00" + bytes([fc, 0])
    return b"\x03\x00" + (4 + len(body)).to_bytes(2, "big") + body


def test_s7_refuses_a_write_under_a_read_only_contract():
    pol = HostPolicy(host="s7plc", protocol="s7", allowed_methods=("read_var",))
    assert enforce_s7(_s7_job(0x04), pol).action is Action.ALLOW
    write = enforce_s7(_s7_job(0x05), pol)
    assert write.action is Action.BLOCK and write.operation == "write_var"


def test_s7_reads_the_function_at_the_cotp_declared_offset():
    # A non-standard COTP data header (LI=3, one byte of options) shifts the S7
    # PDU by one. The function code must still be found, not read at a fixed 17.
    cotp = b"\x03\xf0\x80\x00"                       # LI=3: pdu-type, flag, +1
    s7 = b"\x32\x01\x00\x00\x00\x00\x00\x02\x00\x00" + bytes([0x05, 0])
    body = cotp + s7
    frame = b"\x03\x00" + (4 + len(body)).to_bytes(2, "big") + body
    pol = HostPolicy(host="s7plc", protocol="s7", allowed_methods=("read_var",))
    d = enforce_s7(frame, pol)
    assert d.action is Action.BLOCK and d.operation == "write_var"


def test_s7_connection_setup_is_implicit():
    pol = HostPolicy(host="s7plc", protocol="s7", allowed_methods=("read_var",))
    cotp_cr = bytes([0x03, 0x00, 0x00, 0x0B, 0x06, 0xE0, 0, 0, 0, 1, 0])
    assert enforce_s7(cotp_cr, pol).action is Action.ALLOW
    assert enforce_s7(_s7_job(0xF0), pol).action is Action.ALLOW   # setup communication


def test_s7_refuses_a_data_transfer_without_an_s7_header():
    pdu = bytearray(_s7_job(0x04))
    pdu[7] = 0x00
    assert enforce_s7(bytes(pdu), HostPolicy(host="s7plc", protocol="s7")).action is Action.BLOCK


def test_mqtt_refuses_a_packet_type_the_contract_does_not_name():
    pol = HostPolicy(host="broker", protocol="mqtt", allowed_methods=("publish",))
    topic = b"plant/level"
    pub = bytes([0x30, 2 + len(topic)]) + len(topic).to_bytes(2, "big") + topic
    assert enforce_mqtt(pub, pol).action is Action.ALLOW
    assert enforce_mqtt(bytes([0x10, 0x00]), pol).action is Action.ALLOW   # connect, implicit
    subscribe = enforce_mqtt(bytes([0x82, 0x00]), pol)
    assert subscribe.action is Action.BLOCK and subscribe.operation == "subscribe"


def test_unknown_operations_are_named_for_the_contract():
    from nazelo.ot_operations import unknown_operations
    assert unknown_operations("modbus", ["read_coils", "fc:16", "GET", "fc:x"]) == ["GET", "fc:x"]
    assert unknown_operations("http", ["GET"]) == []


# --- UMAS, inside Modbus function 90 -------------------------------------------


def _umas(code: int, session: int = 0x00) -> bytes:
    pdu = bytes([90, session, code, 0x00])
    return b"\x00\x01\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


def test_function_90_is_decided_on_its_umas_function():
    pol = HostPolicy(host="m580", protocol="modbus", allowed_methods=("umas:read_plc_info",))
    read = enforce_modbus(_umas(0x04), pol)
    assert read.action is Action.ALLOW and read.operation == "umas:read_plc_info"
    stop = enforce_modbus(_umas(0x41), pol)
    assert stop.action is Action.BLOCK and stop.operation == "umas:stop_plc"


def test_allowing_function_90_allows_no_umas_function():
    for carrier in ("fc:90", "umas"):
        pol = HostPolicy(host="m580", protocol="modbus", allowed_methods=(carrier,))
        assert enforce_modbus(_umas(0x41), pol).action is Action.BLOCK
        assert enforce_modbus(_umas(0x34), pol).action is Action.BLOCK
        # The session itself is opened and kept alive.
        assert enforce_modbus(_umas(0x01), pol).action is Action.ALLOW
        assert enforce_modbus(_umas(0x12), pol).action is Action.ALLOW


def test_a_modbus_contract_that_names_no_umas_opens_no_umas_session():
    pol = HostPolicy(host="m580", protocol="modbus", allowed_methods=("read_holding_registers",))
    assert enforce_modbus(_umas(0x01), pol).action is Action.BLOCK
    assert enforce_modbus(_umas(0x12), pol).action is Action.BLOCK


def test_a_umas_code_and_its_name_designate_the_same_function():
    pol = HostPolicy(host="m580", protocol="modbus", allowed_methods=("UMAS:0x23",))
    write = enforce_modbus(_umas(0x23), pol)
    assert write.action is Action.ALLOW and write.operation == "umas:write_variables"
    unnamed = HostPolicy(host="m580", protocol="modbus", allowed_methods=("umas:0x7e",))
    decision = enforce_modbus(_umas(0x7E), unnamed)
    assert decision.action is Action.ALLOW and decision.operation == "umas:0x7e"


def test_the_writes_and_the_reservation_bypass_are_named_and_refused_unless_listed():
    # A memory write, a breakpoint that halts the PLC, and the two functions of
    # the published reservation bypass: named, so a contract can list them and a
    # sealed refusal says what was attempted.
    pol = HostPolicy(host="m580", protocol="modbus",
                     allowed_methods=("umas:read_memory_block",))
    for code, name in ((0x21, "umas:write_memory_block"), (0x60, "umas:set_breakpoint"),
                       (0x6D, "umas:private_message"), (0x6E, "umas:enhanced_reservation")):
        decision = enforce_modbus(_umas(code), pol)
        assert decision.action is Action.BLOCK and decision.operation == name


def test_function_90_too_short_for_a_umas_function_is_refused():
    pdu = bytes([90, 0x00])
    short = b"\x00\x01\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu
    decision = enforce_modbus(short, HostPolicy(host="m580", protocol="modbus"))
    assert decision.action is Action.BLOCK and "UMAS" in decision.reason


def test_an_empty_contract_allows_every_umas_function():
    assert enforce_modbus(_umas(0x41), HostPolicy(host="m580", protocol="modbus")).allowed


def test_blocking_function_90_blocks_every_umas_function():
    pol = HostPolicy(host="m580", protocol="modbus", allowed_methods=("umas:read_id",),
                     blocked_function_codes=(90,))
    assert enforce_modbus(_umas(0x02), pol).action is Action.BLOCK


def test_unknown_umas_operations_are_named_for_the_contract():
    from nazelo.ot_operations import unknown_operations
    assert unknown_operations(
        "modbus", ["umas:stop_plc", "umas:0x41", "fc:90", "umas", "umas:halt", "umas:x"],
    ) == ["umas:halt", "umas:x"]
