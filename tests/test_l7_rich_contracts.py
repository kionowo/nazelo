"""L7 rich contracts beyond method+size: JSON-Schema body + per-host rate."""
from nazelo.l7_integration import L7ProxyManager
from nazelo.l7_proxy import Action, HostPolicy, enforce

_SCHEMA = ('{"type":"object","required":["amount"],'
           '"properties":{"amount":{"type":"number"}}}')


def _post(body: bytes) -> bytes:
    return b"POST / HTTP/1.1\r\nHost: api\r\nContent-Length: %d\r\n\r\n%s" % (
        len(body), body)


def test_body_schema_allows_conforming_body():
    pol = HostPolicy(host="api", allowed_methods=("POST",), body_schema=_SCHEMA)
    d = enforce(_post(b'{"amount": 5}'), pol)
    assert d.action is Action.ALLOW


def test_body_schema_blocks_a_violation():
    pol = HostPolicy(host="api", allowed_methods=("POST",), body_schema=_SCHEMA)
    d = enforce(_post(b'{"other": 1}'), pol)
    assert d.action is Action.BLOCK and "schema" in d.reason


def test_body_schema_blocks_non_json_failclosed():
    pol = HostPolicy(host="api", allowed_methods=("POST",), body_schema=_SCHEMA)
    assert enforce(_post(b"not json"), pol).action is Action.BLOCK


def test_body_schema_blocks_when_body_truncated():
    # Content-Length says 50 but the read window holds less -> cannot verify -> deny
    pol = HostPolicy(host="api", allowed_methods=("POST",), body_schema=_SCHEMA)
    req = b"POST / HTTP/1.1\r\nHost: api\r\nContent-Length: 50\r\n\r\n{\"amount\":1}"
    assert enforce(req, pol).action is Action.BLOCK


def test_no_schema_leaves_the_body_alone():
    pol = HostPolicy(host="api", allowed_methods=("POST",))
    assert enforce(_post(b"anything at all"), pol).action is Action.ALLOW


def test_rate_gate_denies_past_the_ceiling():
    mgr = L7ProxyManager(policy_map={})
    got = [mgr._rate_gate("api", 3) for _ in range(5)]
    assert got == [True, True, True, False, False]


def test_rate_gate_is_per_host():
    mgr = L7ProxyManager(policy_map={})
    assert mgr._rate_gate("a", 1) is True
    assert mgr._rate_gate("a", 1) is False      # a exhausted
    assert mgr._rate_gate("b", 1) is True        # b independent


def test_field_allowlist_permits_declared_fields():
    pol = HostPolicy(host="api", allowed_methods=("POST",),
                     allowed_fields=("amount", "patient"))
    d = enforce(_post(b'{"amount":5,"patient":{"name":"x"}}'), pol)
    assert d.action is Action.ALLOW


def test_field_allowlist_blocks_an_undeclared_field():
    pol = HostPolicy(host="api", allowed_methods=("POST",),
                     allowed_fields=("amount",))
    d = enforce(_post(b'{"amount":5,"ssn":"123"}'), pol)
    assert d.action is Action.BLOCK and "ssn" in d.reason


def test_field_allowlist_is_granular_on_nested_paths():
    pol = HostPolicy(host="api", allowed_methods=("POST",),
                     allowed_fields=("patient.name",))
    assert enforce(_post(b'{"patient":{"name":"x"}}'), pol).action is Action.ALLOW
    d = enforce(_post(b'{"patient":{"name":"x","ssn":"9"}}'), pol)
    assert d.action is Action.BLOCK and "patient.ssn" in d.reason


def test_field_allowlist_failcloses_on_non_json():
    pol = HostPolicy(host="api", allowed_methods=("POST",), allowed_fields=("a",))
    assert enforce(_post(b"not json"), pol).action is Action.BLOCK


def test_protocol_for_scheme_maps_ot_and_web():
    from nazelo.l7_proxy import protocol_for_scheme, register_scheme_protocol
    assert protocol_for_scheme("https") == "tls"
    assert protocol_for_scheme("http") == "http"
    assert protocol_for_scheme("modbus") == "modbus"
    assert protocol_for_scheme("s7") == "s7"
    assert protocol_for_scheme("mqtts") == "mqtt"
    assert protocol_for_scheme("opc.tcp") == "opcua"
    # an unknown scheme maps to itself -> the proxy fails closed (no parser)
    assert protocol_for_scheme("weird") == "weird"
    register_scheme_protocol("myproto", "modbus")
    assert protocol_for_scheme("myproto") == "modbus"
