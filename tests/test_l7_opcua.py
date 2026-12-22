"""OPC UA at the L7 proxy, SecurityPolicy None: decided chunk by chunk.

The unit tests build the chunks by hand, field by field from OPC 10000-6. The
last ones run a real OPC UA client and server (asyncua) through the proxy: an
allowed read crosses, a write the contract does not name is refused before it
reaches the server.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from nazelo.l7_proxy import (
    OPCUA_POLICY_NONE,
    OT_PROTOCOLS,
    Action,
    HostPolicy,
    OpcUaSession,
    protocol_for_scheme,
)
from nazelo.ot_operations import OPCUA, unknown_operations

READ, WRITE, CALL = 631, 673, 712


def _chunk(kind: bytes, body: bytes, chunk: bytes = b"F") -> bytes:
    return kind + chunk + struct.pack("<I", 8 + len(body)) + body


def _hello() -> bytes:
    url = b"opc.tcp://plc:4840"
    return _chunk(b"HEL", struct.pack("<IIIII", 0, 65536, 65536, 0, 0)
                  + struct.pack("<i", len(url)) + url)


def _ua_bytes(value) -> bytes:
    return struct.pack("<i", -1) if value is None else struct.pack("<i", len(value)) + value


def _open(policy: bytes = OPCUA_POLICY_NONE.encode(), cert: bytes = None,
          thumb: bytes = None) -> bytes:
    body = (struct.pack("<I", 0) + _ua_bytes(policy)
            + _ua_bytes(cert) + _ua_bytes(thumb)
            + struct.pack("<II", 1, 1)                          # sequence, request id
            + bytes([0x01, 0x00]) + struct.pack("<H", 446))     # OpenSecureChannelRequest
    return _chunk(b"OPN", body)


def _msg(service: int, request_id: int = 2, chunk: bytes = b"F",
         node_id: bytes = None) -> bytes:
    node = node_id if node_id is not None else bytes([0x01, 0x00]) + struct.pack("<H", service)
    body = struct.pack("<IIII", 7, 1, request_id + 10, request_id) + node + b"\x00" * 8
    return _chunk(b"MSG", body, chunk)


def _continuation(request_id: int, chunk: bytes) -> bytes:
    return _chunk(b"MSG", struct.pack("<IIII", 7, 1, request_id + 20, request_id)
                  + b"\xff" * 16, chunk)


def _session(*allowed: str) -> OpcUaSession:
    session = OpcUaSession(HostPolicy(host="plc", protocol="opcua", allowed_methods=allowed))
    assert session.decide(_hello()).allowed
    assert session.decide(_open()).allowed
    return session


# --- the vocabulary -------------------------------------------------------------


def test_opc_tcp_is_an_industrial_protocol_with_its_services_named():
    assert protocol_for_scheme("opc.tcp") == "opcua"
    assert "opcua" in OT_PROTOCOLS
    assert OPCUA.resolve("read") == "read" and OPCUA.resolve("service:673") == "write"
    assert unknown_operations("opcua", ["read", "service:631", "reed"]) == ["reed"]


def test_the_service_ids_are_the_standards():
    asyncua = pytest.importorskip("asyncua")
    ids = asyncua.ua.ObjectIds
    for name, code in OPCUA.operations.items():
        camel = "".join(part.capitalize() for part in name.split("_"))
        expected = getattr(ids, f"{camel}Request_Encoding_DefaultBinary", None)
        assert expected == code, (name, code, expected)


# --- the order a connection must follow ----------------------------------------


def test_a_read_is_relayed_and_a_write_the_contract_does_not_name_is_refused():
    session = _session("read")
    read = session.decide(_msg(READ))
    assert read.action is Action.ALLOW and read.operation == "read"
    write = session.decide(_msg(WRITE, request_id=3))
    assert write.action is Action.BLOCK and write.operation == "write"
    assert "not in the contract" in write.reason


def test_the_session_services_are_implicit():
    session = _session("read")
    for service in (428, 461, 467, 473):       # endpoints, create/activate/close session
        assert session.decide(_msg(service)).allowed, service


def test_nothing_before_the_hello_and_no_second_hello():
    fresh = OpcUaSession(HostPolicy(host="plc", protocol="opcua"))
    assert fresh.decide(_open()).action is Action.BLOCK
    session = _session()
    second = session.decide(_hello())
    assert second.action is Action.BLOCK and "second hello" in second.reason


def test_no_request_before_a_secure_channel():
    session = OpcUaSession(HostPolicy(host="plc", protocol="opcua"))
    assert session.decide(_hello()).allowed
    refused = session.decide(_msg(READ))
    assert refused.action is Action.BLOCK and "before a secure channel" in refused.reason


SHA256 = b"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"


def _der_cert(name: str = "client") -> bytes:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def _opened(policy_kwargs, open_chunk):
    session = OpcUaSession(HostPolicy(host="plc", protocol="opcua", **policy_kwargs))
    assert session.decide(_hello()).allowed
    return session, session.decide(open_chunk)


def test_an_encrypted_channel_opens_and_its_requests_are_relayed_unseen():
    session, opened = _opened({"allowed_methods": ("read",)}, _open(SHA256, _der_cert()))
    assert opened.allowed and "Basic256Sha256" in opened.method
    request = session.decide(_msg(WRITE))
    assert request.allowed and request.observation.value == "unavailable"
    assert request.operation is None              # nothing named that was not seen


def test_a_deprecated_policy_is_refused_unless_the_contract_names_it():
    basic256 = b"http://opcfoundation.org/UA/SecurityPolicy#Basic256"
    _, refused = _opened({}, _open(basic256, _der_cert()))
    assert refused.action is Action.BLOCK and "deprecated" in refused.reason
    _, named = _opened({"security_policies": ("Basic256",)}, _open(basic256, _der_cert()))
    assert named.allowed


def test_a_contract_listing_policies_refuses_the_other_secure_ones():
    only = {"security_policies": ("Basic256Sha256",)}
    rsapss = b"http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
    _, other = _opened(only, _open(rsapss, _der_cert()))
    assert other.action is Action.BLOCK


def test_a_clear_channel_the_contract_did_not_name_is_open_for_discovery_alone():
    """A client that holds no certificate of the server's reads it off the
    server's endpoints, and it can only ask for them in clear — so refusing
    that channel outright refuses every client that configures itself the way
    the standard says. It is open, and open for nothing else."""
    only = {"security_policies": ("Basic256Sha256",), "allowed_methods": ("read",)}
    session, opened = _opened(only, _open())
    assert opened.allowed and "discovery only" in opened.reason

    endpoints = session.decide(_msg(OPCUA.operations["get_endpoints"]))
    assert endpoints.allowed and endpoints.operation == "get_endpoints"
    # The channel gate and `allowed_methods` are two gates, both of which hold:
    # `find_servers` is a discovery service the channel permits and a service
    # this contract does not name, so it is still refused — for that reason.
    servers = session.decide(_msg(OPCUA.operations["find_servers"], request_id=3))
    assert servers.action is Action.BLOCK
    assert "find_servers is not in the contract" in servers.reason

    # `read` IS in the contract — and the contract also said which policy its
    # requests travel under, so it is not readable here.
    read = session.decide(_msg(READ, request_id=4))
    assert read.action is Action.BLOCK
    assert "clear channel is open for discovery alone" in read.reason
    # Nor may a session be opened on it, which is how a read would arrive.
    created = session.decide(_msg(OPCUA.operations["create_session"], request_id=5))
    assert created.action is Action.BLOCK


def test_a_clear_channel_a_contract_names_carries_everything_it_allows():
    both = {"security_policies": ("None", "Basic256Sha256"),
            "allowed_methods": ("read",)}
    session, opened = _opened(both, _open())
    assert opened.allowed and "discovery only" not in opened.reason
    assert session.decide(_msg(READ)).allowed


def test_client_and_server_certificates_are_checked_by_thumbprint():
    import hashlib

    cert, server = _der_cert(), _der_cert("server")
    client_tp = hashlib.sha1(cert).hexdigest()
    server_tp = hashlib.sha1(server).digest()
    pinned = {"client_thumbprints": (client_tp.upper(),),
              "server_thumbprints": (server_tp.hex(),)}
    _, ok = _opened(pinned, _open(SHA256, cert, server_tp))
    assert ok.allowed
    _, stranger = _opened(pinned, _open(SHA256, _der_cert(), server_tp))
    assert stranger.action is Action.BLOCK and "client certificate" in stranger.reason
    _, wrong_server = _opened(pinned, _open(SHA256, cert, hashlib.sha1(b"x").digest()))
    assert wrong_server.action is Action.BLOCK and "server certificate" in wrong_server.reason
    # A chain after the leaf does not change whose certificate it is.
    _, chained = _opened(pinned, _open(SHA256, cert + _der_cert("ca"), server_tp))
    assert chained.allowed
    # Pinned clients and no certificate at all — None — is refused.
    _, anonymous = _opened({"client_thumbprints": (client_tp,)}, _open())
    assert anonymous.action is Action.BLOCK and "presents none" in anonymous.reason


def test_a_renewal_may_not_change_the_policy_or_the_client():
    cert = _der_cert()
    session, _ = _opened({}, _open(SHA256, cert))
    assert session.decide(_open(SHA256, cert)).allowed            # a renewal
    rsapss = b"http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
    changed = session.decide(_open(rsapss, cert))
    assert changed.action is Action.BLOCK and "renewal" in changed.reason
    session, _ = _opened({}, _open(SHA256, cert))
    assert session.decide(_open(SHA256, _der_cert("other"))).action is Action.BLOCK


def test_a_server_message_from_the_client_is_refused():
    session = _session()
    for kind in (b"ACK", b"ERR", b"RHE"):
        assert session.decide(_chunk(kind, b"\x00" * 8)).action is Action.BLOCK


def test_the_chunks_of_a_request_follow_its_first():
    session = _session("call")
    first = session.decide(_msg(CALL, request_id=5, chunk=b"C"))
    assert first.allowed and first.operation == "call"
    middle = session.decide(_continuation(5, b"C"))
    assert middle.allowed and middle.operation == "call"
    assert session.decide(_continuation(5, b"F")).allowed
    # Once final, the request id is spent: its next chunk is a new request,
    # read as one, and these bytes open with no NodeId.
    assert session.decide(_continuation(5, b"F")).action is Action.BLOCK


def test_a_request_whose_type_is_not_a_standard_numeric_node_id_is_refused():
    session = _session()
    string_node = bytes([0x03, 0x00, 0x00]) + struct.pack("<i", 4) + b"Read"
    assert session.decide(_msg(0, node_id=string_node)).action is Action.BLOCK
    other_namespace = bytes([0x01, 0x02]) + struct.pack("<H", READ)
    assert session.decide(_msg(0, node_id=other_namespace)).action is Action.BLOCK


def test_every_node_id_encoding_names_the_same_service():
    session = _session("read")
    numeric = bytes([0x02]) + struct.pack("<HI", 0, READ)
    assert session.decide(_msg(0, node_id=numeric)).operation == "read"
    two_byte = bytes([0x00, 200])
    assert session.decide(_msg(0, node_id=two_byte)).operation == "service:200"


def test_an_abort_for_a_request_never_seen_is_refused():
    session = _session()
    assert session.decide(_continuation(9, b"A")).action is Action.BLOCK


# --- a real client and server, through the proxy --------------------------------


async def _server():
    from asyncua import Server, ua

    server = Server()
    await server.init()
    server.set_endpoint("opc.tcp://127.0.0.1:0/plc")
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
    idx = await server.register_namespace("urn:nazelo:test")
    level = await server.nodes.objects.add_variable(idx, "level", 42.0)
    await level.set_writable()
    await server.start()
    port = server.bserver._server.sockets[0].getsockname()[1]
    return server, port, level


async def _through_the_proxy(allowed):
    from asyncua import Client

    from nazelo.l7_proxy_server import L7ProxyServer

    server, port, level = await _server()
    decisions = []
    policy = HostPolicy(host="127.0.0.1", protocol="opcua", port=port,
                        allowed_methods=allowed, addresses=("127.0.0.1",))
    proxy = L7ProxyServer(policy_for=lambda h, p: policy,
                          dest_resolver=lambda first, lp: ("127.0.0.1", port),
                          on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start()
    client = Client(f"opc.tcp://127.0.0.1:{pport}/plc", timeout=4)
    outcome = {}
    try:
        await client.connect()
        node = client.get_node(level.nodeid)
        outcome["read"] = await node.read_value()
        try:
            await node.write_value(7.0)
            outcome["write"] = "crossed"
        except Exception as exc:  # noqa: BLE001 — any failure means refused
            outcome["write"] = type(exc).__name__
    finally:
        try:
            await client.disconnect()
        except Exception:  # noqa: BLE001 — the proxy may have cut it
            pass
        await proxy.stop()
        outcome["value_at_server"] = await level.read_value()
        await server.stop()
    return outcome, decisions


def test_a_real_client_reads_through_the_proxy_and_its_write_is_stopped():
    pytest.importorskip("asyncua")
    outcome, decisions = asyncio.run(_through_the_proxy(("read", "browse")))
    assert outcome["read"] == 42.0
    assert outcome["write"] != "crossed"
    assert outcome["value_at_server"] == 42.0          # the write never arrived
    refused = [d for d in decisions if d.action is Action.BLOCK]
    assert refused and refused[0].operation == "write", decisions
    assert any(d.operation == "read" and d.allowed for d in decisions)


# --- a real encrypted channel, through the proxy ---------------------------------


async def _encrypted_run(tmp, pin_client):
    """A Basic256Sha256 SignAndEncrypt channel between a real client and server.
    Returns what the client got and every decision the proxy took."""
    import hashlib

    from asyncua import Client, Server, ua
    from asyncua.crypto.cert_gen import setup_self_signed_certificate
    from asyncua.crypto.security_policies import SecurityPolicyBasic256Sha256
    from cryptography.x509.oid import ExtendedKeyUsageOID

    from nazelo.l7_proxy_server import L7ProxyServer

    files = {}
    for side, use in (("server", ExtendedKeyUsageOID.SERVER_AUTH),
                      ("client", ExtendedKeyUsageOID.CLIENT_AUTH)):
        key, cert = tmp / f"{side}.pem", tmp / f"{side}.der"
        await setup_self_signed_certificate(
            key, cert, f"urn:nazelo:test:{side}", "127.0.0.1", [use],
            {"countryName": "FR", "organizationName": "nazelo", "commonName": side})
        files[side] = (key, cert)

    server = Server()
    await server.init()
    server.set_endpoint("opc.tcp://127.0.0.1:0/plc")
    server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
    await server.load_certificate(str(files["server"][1]))
    await server.load_private_key(str(files["server"][0]))
    idx = await server.register_namespace("urn:nazelo:test")
    level = await server.nodes.objects.add_variable(idx, "level", 42.0)
    await server.start()
    port = server.bserver._server.sockets[0].getsockname()[1]

    client_der = files["client"][1].read_bytes()
    pinned = hashlib.sha1(client_der).hexdigest() if pin_client else "00" * 20
    decisions = []
    policy = HostPolicy(host="127.0.0.1", protocol="opcua", port=port,
                        allowed_methods=("read",), addresses=("127.0.0.1",),
                        security_policies=("Basic256Sha256",),
                        client_thumbprints=(pinned,))
    proxy = L7ProxyServer(policy_for=lambda h, p: policy,
                          dest_resolver=lambda first, lp: ("127.0.0.1", port),
                          on_decision=lambda d, h, p: decisions.append(d))
    pport = await proxy.start()
    client = Client(f"opc.tcp://127.0.0.1:{pport}/plc", timeout=4)
    client.application_uri = "urn:nazelo:test:client"
    await client.set_security(
        SecurityPolicyBasic256Sha256, str(files["client"][1]), str(files["client"][0]),
        server_certificate=str(files["server"][1]),
        mode=ua.MessageSecurityMode.SignAndEncrypt)
    got = None
    try:
        await client.connect()
        got = await client.get_node(level.nodeid).read_value()
    except Exception as exc:  # noqa: BLE001 — a refused channel is any failure
        got = type(exc).__name__
    finally:
        try:
            await client.disconnect()
        except Exception:  # noqa: BLE001
            pass
        await proxy.stop()
        await server.stop()
    return got, decisions


def test_a_real_encrypted_channel_crosses_with_its_requests_unseen(tmp_path):
    pytest.importorskip("asyncua")
    got, decisions = asyncio.run(_encrypted_run(tmp_path, pin_client=True))
    assert got == 42.0, decisions
    opened = [d for d in decisions if d.operation == "open_secure_channel"]
    assert opened and opened[0].allowed and "Basic256Sha256" in opened[0].method
    unseen = [d for d in decisions if d.method == "MSG encrypted"]
    assert unseen and all(d.observation.value == "unavailable" for d in unseen)


def test_a_real_client_whose_certificate_is_not_pinned_is_refused(tmp_path):
    pytest.importorskip("asyncua")
    got, decisions = asyncio.run(_encrypted_run(tmp_path, pin_client=False))
    assert got != 42.0
    refused = [d for d in decisions if d.action is Action.BLOCK]
    assert refused and "client certificate" in refused[0].reason, decisions
