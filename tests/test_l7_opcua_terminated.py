"""The proxy terminating an OPC UA secure channel, against the reference stack.

A relayed encrypted channel hides what the workload asks: the request is sealed
``observation: unavailable``. Terminated, the proxy holds the keys of both sides
and decides each request on its service. These tests drive a REAL asyncua client
against a REAL asyncua server through the proxy, over an encrypted channel, and
check the two things that matter: an allowed service crosses and comes back, and
a forbidden one is refused with the service named and the body seen.
"""

from __future__ import annotations

import asyncio
import hashlib

import pytest

from nazelo.l7_proxy import Action, HostPolicy, Observation

pytest.importorskip("asyncua")

#: The password the test server expects, so a wrongly re-encrypted one is caught.
_PASSWORD = "s3cret"  # noqa: S105 — a fixture, not a credential


async def _certificates(tmp):
    from asyncua.crypto.cert_gen import setup_self_signed_certificate
    from cryptography.x509.oid import ExtendedKeyUsageOID

    out = {}
    for side, use in (("server", ExtendedKeyUsageOID.SERVER_AUTH),
                      ("client", ExtendedKeyUsageOID.CLIENT_AUTH)):
        key, cert = tmp / f"{side}.pem", tmp / f"{side}.der"
        await setup_self_signed_certificate(
            key, cert, f"urn:nazelo:test:{side}", "127.0.0.1", [use],
            {"countryName": "FR", "organizationName": "nazelo", "commonName": side})
        out[side] = (key, cert)
    return out


class _OnePassword:
    """A server that actually checks the password, so a password the proxy
    re-encrypted wrongly fails the activation instead of being ignored."""

    def get_user(self, iserver, username=None, password=None, certificate=None):
        from asyncua.crypto.permission_rules import User, UserRole

        return User(role=UserRole.User) if password == _PASSWORD else None


async def _run(tmp, allowed, *, provision_server=True, pin_client=True,
               pin_server=None, mode="SignAndEncrypt", username=None,
               client_trusts="proxy", extra=None, patch=None,
               channel_policy="Basic256Sha256"):
    """A terminated Basic256Sha256 channel between a real client and server.

    Returns what the client saw, the value left at the server, and every
    decision the proxy sealed."""
    from asyncua import Client, Server, ua
    from asyncua.crypto import security_policies

    from nazelo.l7_proxy_server import L7ProxyServer
    from nazelo.opcua_terminator import OpcUaIdentity, OpcUaTerminator

    files = await _certificates(tmp)
    if patch is not None:
        # One method of the terminator replaced for this run, so a test can
        # check what the real one buys: `(object, name, replacement)`.
        target, name, replacement = patch
        original = getattr(target, name)
        setattr(target, name, replacement)
    server = Server(user_manager=_OnePassword() if username else None)
    await server.init()
    server.set_endpoint("opc.tcp://127.0.0.1:0/plc")
    policies = [getattr(ua.SecurityPolicyType, f"{channel_policy}_{mode}")]
    if client_trusts == "discover":
        # A client with no certificate reads the server's off its endpoints,
        # which it can only do on a clear channel — so the server has to offer
        # one, as a real server does.
        policies.insert(0, ua.SecurityPolicyType.NoSecurity)
    server.set_security_policy(policies)
    if username:
        server.set_security_IDs(["Anonymous", "Username"])
    await server.load_certificate(str(files["server"][1]))
    await server.load_private_key(str(files["server"][0]))
    idx = await server.register_namespace("urn:nazelo:test")
    level = await server.nodes.objects.add_variable(idx, "level", 42.0)
    await level.set_writable()
    text = await server.nodes.objects.add_variable(idx, "text", "short")
    await text.set_writable()
    await server.start()
    port = server.bserver._server.sockets[0].getsockname()[1]

    server_der = files["server"][1].read_bytes()
    client_der = files["client"][1].read_bytes()
    identity = OpcUaIdentity(application_uri="urn:nazelo:l7-proxy",
                             hostnames=("127.0.0.1",))
    proxy_cert = tmp / "proxy.der"
    proxy_cert.write_bytes(identity.certificate_der)
    terminator = OpcUaTerminator(
        identity, {"127.0.0.1": server_der} if provision_server else {})

    decisions = []
    policy = HostPolicy(
        host="127.0.0.1", protocol="opcua", port=port, addresses=("127.0.0.1",),
        opcua_terminate=True, allowed_methods=allowed,
        security_policies=(channel_policy,),
        client_thumbprints=(hashlib.sha1(client_der).hexdigest() if pin_client
                            else "00" * 20,),
        server_thumbprints=() if pin_server is None else (
            hashlib.sha1(server_der).hexdigest() if pin_server == "real"
            else "11" * 20,))
    proxy = L7ProxyServer(policy_for=lambda h, p: policy,
                          dest_resolver=lambda first, lp: ("127.0.0.1", port),
                          on_decision=lambda d, h, p: decisions.append(d),
                          opcua_terminator=terminator)
    pport = await proxy.start()

    client = Client(f"opc.tcp://127.0.0.1:{pport}/plc", timeout=5)
    client.application_uri = "urn:nazelo:test:client"
    outcome = {}
    try:
        # Inside the try: with ``client_trusts="discover"`` this itself talks to
        # the proxy — it reads the certificate off the server's endpoints.
        await client.set_security(
            getattr(security_policies, f"SecurityPolicy{channel_policy}"),
            str(files["client"][1]),
            str(files["client"][0]),
            server_certificate=(
                None if client_trusts == "discover"
                else str(proxy_cert if client_trusts == "proxy"
                         else files["server"][1])),
            mode=getattr(ua.MessageSecurityMode, mode))
        if username:
            client.set_user(username)
            client.set_password(_PASSWORD)
        await client.connect()
        node = client.get_node(level.nodeid)
        if extra is not None:
            try:
                await extra(client, {"level": node,
                                     "text": client.get_node(text.nodeid)},
                            outcome)
            except Exception as exc:                    # noqa: BLE001
                outcome["extra"] = type(exc).__name__
        try:
            outcome["read"] = await node.read_value()
        except Exception as exc:                        # noqa: BLE001
            outcome["read"] = type(exc).__name__
        try:
            await node.write_value(7.0)
            outcome["write"] = "crossed"
        except Exception as exc:                        # noqa: BLE001
            outcome["write"] = getattr(exc, "code", None) or type(exc).__name__
    except Exception as exc:                            # noqa: BLE001
        outcome["connect"] = type(exc).__name__
    finally:
        try:
            await client.disconnect()
        except Exception:                               # noqa: BLE001
            pass
        await proxy.stop()
        outcome["value_at_server"] = await level.read_value()
        # Whether the proxy ended up holding the server's real certificate —
        # provisioned, or read off the server and kept against the contract's pin.
        outcome["pinned_the_real_server"] = (
            terminator.server_certificate("127.0.0.1", port) == server_der)
        if patch is not None:
            setattr(target, name, original)
        await server.stop()
    return outcome, decisions


def _ops(decisions, action=Action.ALLOW):
    return [d.operation for d in decisions if d.action is action]


# -- the channel, terminated ---------------------------------------------------


def test_a_read_crosses_a_terminated_channel_and_its_service_is_seen(tmp_path):
    outcome, decisions = asyncio.run(_run(tmp_path, ("read",)))
    assert outcome.get("read") == 42.0, (outcome, decisions)
    read = [d for d in decisions if d.operation == "read"]
    assert read and all(d.allowed for d in read)
    # The point of terminating: nothing is sealed "the semantics were unseen".
    assert all(d.observation is Observation.COMPLETE for d in decisions), decisions


def test_a_write_on_a_terminated_channel_is_refused_and_the_session_survives(tmp_path):
    outcome, decisions = asyncio.run(_run(tmp_path, ("read", "browse")))
    assert outcome["write"] != "crossed"
    assert outcome["value_at_server"] == 42.0           # it never reached the server
    refused = [d for d in decisions if d.action is Action.BLOCK]
    assert [d.operation for d in refused] == ["write"], decisions
    # The read came first and the client stayed connected to make the write:
    # a refusal answers the one request, it does not drop the channel.
    assert outcome["read"] == 42.0


def test_the_channel_services_are_decided_in_order(tmp_path):
    _outcome, decisions = asyncio.run(_run(tmp_path, ("read",)))
    allowed = _ops(decisions)
    assert allowed[:4] == ["hello", "open_secure_channel", "create_session",
                           "activate_session"], allowed


def test_a_sign_only_channel_is_terminated_too(tmp_path):
    outcome, decisions = asyncio.run(_run(tmp_path, ("read",), mode="Sign"))
    assert outcome.get("read") == 42.0, (outcome, decisions)
    assert "read" in _ops(decisions)


def test_a_username_password_is_re_encrypted_to_the_server(tmp_path):
    # A password travels encrypted to the certificate the client believes is the
    # server's — the proxy's — so the proxy has to open it and seal it to the
    # real server's. On a Sign channel the reference client encrypts it, and
    # this server refuses any password but the right one: the session activates
    # only if the one the server decrypted is the one the client typed.
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), username="operator", mode="Sign"))
    assert outcome.get("read") == 42.0, (outcome, decisions)
    assert "activate_session" in _ops(decisions)


# -- what is refused instead of relayed ----------------------------------------


def test_without_the_server_certificate_or_a_pin_nothing_is_relayed(tmp_path):
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), provision_server=False))
    assert outcome.get("read") != 42.0
    assert decisions and decisions[0].action is Action.BLOCK
    assert "names no server certificate" in decisions[0].reason


# -- the server's certificate read off the server ------------------------------


def test_the_certificate_is_read_off_the_server_when_the_contract_pins_it(tmp_path):
    # Nothing provisioned: the proxy asks the server for its endpoints on a
    # clear channel, keeps the certificate the contract pinned, and terminates.
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), provision_server=False, pin_server="real"))
    assert outcome.get("read") == 42.0, (outcome, decisions)
    assert outcome["pinned_the_real_server"]
    assert "read" in _ops(decisions)


def test_a_discovered_certificate_the_contract_does_not_pin_is_refused(tmp_path):
    # The server answers with its real certificate and the contract pins
    # another: what discovery hands over is only as good as the pin it meets.
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), provision_server=False, pin_server="wrong"))
    assert outcome.get("read") != 42.0
    assert not outcome["pinned_the_real_server"]
    assert decisions and decisions[0].action is Action.BLOCK
    assert "presents a certificate this contract pins" in decisions[0].reason


def test_a_provisioned_certificate_the_contract_does_not_pin_is_refused(tmp_path):
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), pin_server="wrong"))
    assert outcome.get("read") != 42.0
    assert decisions and decisions[0].action is Action.BLOCK
    assert "is not in the contract" in decisions[0].reason


def test_a_client_certificate_the_contract_does_not_name_is_refused(tmp_path):
    outcome, decisions = asyncio.run(_run(tmp_path, ("read",), pin_client=False))
    assert outcome.get("read") != 42.0
    refused = [d for d in decisions if d.action is Action.BLOCK]
    assert refused and "client certificate" in refused[0].reason, decisions


def test_a_contract_that_asks_for_termination_with_no_terminator_is_refused():
    from nazelo.l7_proxy_server import L7ProxyServer

    async def go():
        policy = HostPolicy(host="127.0.0.1", protocol="opcua", port=4840,
                            addresses=("127.0.0.1",), opcua_terminate=True)
        decisions = []
        proxy = L7ProxyServer(policy_for=lambda h, p: policy,
                              dest_resolver=lambda first, lp: ("127.0.0.1", 4840),
                              on_decision=lambda d, h, p: decisions.append(d))
        pport = await proxy.start()
        reader, writer = await asyncio.open_connection("127.0.0.1", pport)
        writer.write(b"HELF" + (32).to_bytes(4, "little") + b"\x00" * 24)
        await writer.drain()
        await reader.read(100)
        writer.close()
        await proxy.stop()
        return decisions

    decisions = asyncio.run(go())
    assert decisions and decisions[0].action is Action.BLOCK
    assert "no terminator is configured" in decisions[0].reason


# -- the signature the test server does not check ------------------------------


def test_the_activation_signature_is_the_proxys_over_the_real_certificate(
        tmp_path, monkeypatch):
    """A compliant server verifies the client's activation signature over ITS
    own certificate and nonce, by the key of the certificate the channel
    carries — the proxy's. The reference server does not check it, so it is
    checked here, with the reference crypto: nothing else in the suite would
    notice a signature made over the wrong bytes.
    """
    from asyncua.crypto import uacrypto

    import nazelo.opcua_terminator as terminator
    from nazelo import opcua_binary as uab

    seen = {}
    original = terminator._Termination._splice_activate_session

    def spy(self, body):
        spliced = original(self, body)
        seen.update(body=spliced, server=self._server_der,
                    nonce=self._server_nonce or b"",
                    proxy=self._identity.certificate_der)
        return spliced

    monkeypatch.setattr(terminator._Termination, "_splice_activate_session", spy)
    outcome, _decisions = asyncio.run(_run(tmp_path, ("read",)))
    assert outcome.get("read") == 42.0
    body = seen["body"]
    at = uab.skip_request_header(body, uab.skip_node_id(body, 0))
    _algorithm, signature, _end = uab.signature_data(body, at)
    challenge = seen["server"] + seen["nonce"]
    uacrypto.verify_sha256(uacrypto.x509_from_der(seen["proxy"]), challenge,
                           signature)
    with pytest.raises(Exception):
        uacrypto.verify_sha256(uacrypto.x509_from_der(seen["proxy"]),
                               challenge + b"!", signature)


def test_the_spliced_services_are_the_ones_the_standard_numbers():
    """The ids the terminator keys its splices on, against the reference's own
    table: a wrong one would splice the wrong message, or none."""
    from asyncua.ua import ObjectIds

    from nazelo import opcua_terminator as t

    assert (t._OPEN_REQUEST, t._OPEN_RESPONSE) == (
        ObjectIds.OpenSecureChannelRequest_Encoding_DefaultBinary,
        ObjectIds.OpenSecureChannelResponse_Encoding_DefaultBinary)
    assert (t._CREATE_SESSION_REQUEST, t._CREATE_SESSION_RESPONSE) == (
        ObjectIds.CreateSessionRequest_Encoding_DefaultBinary,
        ObjectIds.CreateSessionResponse_Encoding_DefaultBinary)
    assert (t._ACTIVATE_SESSION_REQUEST, t._ACTIVATE_SESSION_RESPONSE) == (
        ObjectIds.ActivateSessionRequest_Encoding_DefaultBinary,
        ObjectIds.ActivateSessionResponse_Encoding_DefaultBinary)
    assert (t._GET_ENDPOINTS_REQUEST, t._GET_ENDPOINTS_RESPONSE) == (
        ObjectIds.GetEndpointsRequest_Encoding_DefaultBinary,
        ObjectIds.GetEndpointsResponse_Encoding_DefaultBinary)
    assert t._CLOSE_REQUEST == \
        ObjectIds.CloseSecureChannelRequest_Encoding_DefaultBinary
    assert t._SERVICE_FAULT == ObjectIds.ServiceFault_Encoding_DefaultBinary
    assert (t._ANONYMOUS_TOKEN, t._USERNAME_TOKEN, t._X509_TOKEN,
            t._ISSUED_TOKEN) == (
        ObjectIds.AnonymousIdentityToken_Encoding_DefaultBinary,
        ObjectIds.UserNameIdentityToken_Encoding_DefaultBinary,
        ObjectIds.X509IdentityToken_Encoding_DefaultBinary,
        ObjectIds.IssuedIdentityToken_Encoding_DefaultBinary)


def test_the_proxys_certificate_is_an_application_instance_certificate():
    """The reference checks a server certificate for the application URI and
    refuses a channel without it, so the proxy's carries one."""
    from asyncua.crypto import uacrypto

    from nazelo.opcua_terminator import OpcUaIdentity

    identity = OpcUaIdentity(application_uri="urn:nazelo:l7-proxy",
                             hostnames=("plc.example", "127.0.0.1"))
    cert = uacrypto.x509_from_der(identity.certificate_der)
    # The reference returns True for "something is wrong with it".
    assert not uacrypto.check_certificate(cert, "urn:nazelo:l7-proxy",
                                          "plc.example")
    assert uacrypto.check_certificate(cert, "urn:somebody:else")


def test_the_manager_hands_out_the_certificate_the_workload_must_trust(tmp_path):
    """A run provisions that certificate into the sandbox, the way it
    provisions the TLS mode's CA. Without a contract asking for a terminated
    channel there is none, and nothing is generated."""
    from nazelo.l7_integration import L7ProxyManager

    plain = L7ProxyManager(policy_map={
        "plc.example": HostPolicy(host="plc.example", protocol="opcua", port=4840)})
    assert plain.opcua_certificate_der is None

    terminating = L7ProxyManager(policy_map={
        "plc.example": HostPolicy(host="plc.example", protocol="opcua", port=4840,
                                  opcua_terminate=True)},
        opcua_server_certificates={"plc.example": b"\x30\x82der"})
    der = terminating.opcua_certificate_der
    assert der and der.startswith(b"\x30")


def test_a_client_that_still_trusts_the_real_server_is_refused(tmp_path):
    """The run has to provision the proxy's certificate where the client reads
    the server's. If it did not, the client seals its open request to the
    server's key — which the proxy cannot open, and must not forward."""
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), client_trusts="server"))
    assert outcome.get("read") != 42.0
    refused = [d for d in decisions if d.action is Action.BLOCK]
    assert refused and "sealed to another certificate" in refused[0].reason, decisions


def test_an_x509_user_token_is_refused_by_name(tmp_path):
    """Its signature is the user's, over a certificate the proxy replaced, so
    no one but the user could redo it. Refused with that said, rather than
    failing somewhere inside the server."""
    from asyncua import ua
    from asyncua.ua.ua_binary import extensionobject_to_binary

    from nazelo import opcua_binary as uab
    from nazelo.opcua_terminator import _Termination

    token = extensionobject_to_binary(
        ua.X509IdentityToken(PolicyId="certificate", CertificateData=b"\x30der"))
    with pytest.raises(uab.BodyError, match="x509 or issued user token"):
        _Termination._splice_user_token(None, token, 0, len(token))


def test_a_request_too_large_for_one_chunk_crosses_chunk_by_chunk(tmp_path):
    """A message larger than the negotiated buffer travels in several chunks:
    the first carries the service and the decision, the rest follow it. The
    proxy opens and reseals each one, so the body has to come out whole at the
    other end."""
    long_value = "x" * 300_000

    async def write_and_read_back(client, nodes, outcome):
        await nodes["text"].write_value(long_value)
        outcome["round_trip"] = await nodes["text"].read_value()

    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read", "write"), extra=write_and_read_back))
    assert outcome.get("round_trip") == long_value, (outcome, decisions)
    assert "write" in _ops(decisions)


def test_a_renewal_rekeys_both_channels(tmp_path):
    """A channel is renewed with a new nonce on each side — so the proxy has to
    renew its own upstream channel and derive four new keys, while the chunks
    already in flight under the old ones still open."""

    async def renew_then_read(client, nodes, outcome):
        await client.open_secure_channel(renew=True)
        outcome["after_renewal"] = await nodes["level"].read_value()

    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), extra=renew_then_read))
    assert outcome.get("after_renewal") == 42.0, (outcome, decisions)
    opened = [d for d in decisions if d.operation == "open_secure_channel"]
    assert len(opened) == 2 and all(d.allowed for d in opened), decisions


def test_a_deprecated_policy_is_relayed_unseen_and_never_terminated(tmp_path):
    """The proxy terminates the three policies the standard still endorses. A
    contract that needs `Basic256` gets the channel it asked for and its
    requests sealed `observation: unavailable` — the proxy does not pretend to
    have read them, and does not try to read a service out of ciphertext it
    cannot open. The client here holds the real server's certificate, because
    this channel is the server's own and the proxy never stands in it."""
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), channel_policy="Basic256",
             client_trusts="server"))
    assert outcome.get("read") == 42.0, (outcome, decisions)
    unseen = [d for d in decisions if d.observation is Observation.UNAVAILABLE]
    assert unseen and all(d.allowed for d in unseen), decisions
    assert "read" not in _ops(decisions)


def test_a_clear_channel_on_a_terminating_target_is_still_decided(tmp_path):
    """A client discovers a server's endpoints on a SecurityPolicy None channel
    before it opens a secure one. There is nothing to terminate there, and
    nothing to relay unseen either: the requests are in clear, so they are
    decided on their service exactly as they were before termination existed.
    """
    from asyncua import Client, Server, ua

    from nazelo.l7_proxy_server import L7ProxyServer
    from nazelo.opcua_terminator import OpcUaIdentity, OpcUaTerminator

    async def go():
        server = Server()
        await server.init()
        server.set_endpoint("opc.tcp://127.0.0.1:0/plc")
        server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        idx = await server.register_namespace("urn:nazelo:test")
        level = await server.nodes.objects.add_variable(idx, "level", 42.0)
        await level.set_writable()
        await server.start()
        port = server.bserver._server.sockets[0].getsockname()[1]

        decisions = []
        policy = HostPolicy(host="127.0.0.1", protocol="opcua", port=port,
                            addresses=("127.0.0.1",), opcua_terminate=True,
                            allowed_methods=("read",))
        terminator = OpcUaTerminator(
            OpcUaIdentity(hostnames=("127.0.0.1",)),
            {"127.0.0.1": b"\x30\x82not-used-on-a-clear-channel"})
        proxy = L7ProxyServer(
            policy_for=lambda h, p: policy,
            dest_resolver=lambda first, lp: ("127.0.0.1", port),
            on_decision=lambda d, h, p: decisions.append(d),
            opcua_terminator=terminator)
        pport = await proxy.start()
        client = Client(f"opc.tcp://127.0.0.1:{pport}/plc", timeout=5)
        outcome = {}
        try:
            await client.connect()
            node = client.get_node(level.nodeid)
            outcome["read"] = await node.read_value()
            try:
                await node.write_value(7.0)
                outcome["write"] = "crossed"
            except Exception as exc:                    # noqa: BLE001
                outcome["write"] = type(exc).__name__
        finally:
            try:
                await client.disconnect()
            except Exception:                           # noqa: BLE001
                pass
            await proxy.stop()
            outcome["value_at_server"] = await level.read_value()
            await server.stop()
        return outcome, decisions

    outcome, decisions = asyncio.run(go())
    assert outcome["read"] == 42.0, (outcome, decisions)
    assert outcome["write"] != "crossed"
    assert outcome["value_at_server"] == 42.0
    assert all(d.observation is Observation.COMPLETE for d in decisions)
    assert [d.operation for d in decisions if d.action is Action.BLOCK] == ["write"]


# -- what a run has to put in the sandbox --------------------------------------


def test_the_sandbox_is_given_the_proxys_certificate_and_told_where_it_is(tmp_path):
    """A terminated channel only works if the workload's client trusts the
    proxy, so the run writes the certificate and names the file. OPC UA has no
    SSL_CERT_FILE, so naming it is all a run can do."""
    from cryptography.x509 import (
        DNSName,
        SubjectAlternativeName,
        load_der_x509_certificate,
        load_pem_x509_certificate,
    )

    from nazelo.backends import (
        _OPCUA_CERT_ENV,
        l7_terminates_opcua,
        opcua_terminated_hosts,
        write_run_opcua_certificate,
    )
    from nazelo.opcua_terminator import OpcUaIdentity

    terminated = HostPolicy(host="plc.example", protocol="opcua", port=4840,
                            opcua_terminate=True)
    relayed = HostPolicy(host="hmi.example", protocol="opcua", port=4840)
    assert l7_terminates_opcua({"plc.example": (terminated,)})
    assert not l7_terminates_opcua({"hmi.example": (relayed,)})
    assert not l7_terminates_opcua(None)
    hosts = opcua_terminated_hosts({"plc.example": (terminated,),
                                    "hmi.example": (relayed,)})
    assert hosts == ("plc.example",)

    identity = OpcUaIdentity(hostnames=hosts)
    der, pem = tmp_path / "proxy.der", tmp_path / "proxy.pem"
    write_run_opcua_certificate(der, pem, identity)
    assert der.read_bytes() == identity.certificate_der
    assert load_pem_x509_certificate(pem.read_bytes()) == \
        load_der_x509_certificate(der.read_bytes())
    # The private key stays with the proxy: a workload holding it could speak
    # as the proxy to the server.
    assert b"PRIVATE KEY" not in pem.read_bytes()
    # The name the workload dials is the contract's, and the certificate
    # carries it, so a client that checks the name finds it.
    extensions = load_der_x509_certificate(identity.certificate_der).extensions
    names = extensions.get_extension_for_class(SubjectAlternativeName).value
    assert "plc.example" in names.get_values_for_type(DNSName)
    assert set(_OPCUA_CERT_ENV) == {"NAZELO_OPCUA_SERVER_CERT",
                                    "NAZELO_OPCUA_SERVER_CERT_PEM",
                                    "NAZELO_OPCUA_TRUST_STORE"}


def test_the_sandbox_also_gets_a_trust_store_the_standard_describes(tmp_path):
    """OPC UA names no variable a client reads, but OPC 10000-12 Annex F.1 does
    recommend WHERE a trusted certificate goes. The run writes that layout, so
    a client pointed at a trust list finds the proxy without being told about
    any one file."""
    from asyncua.crypto.truststore import TrustStore
    from cryptography.x509 import load_der_x509_certificate

    from nazelo.backends import write_run_opcua_trust_store
    from nazelo.opcua_terminator import OpcUaIdentity

    identity = OpcUaIdentity(hostnames=("plc.example",))
    root = write_run_opcua_trust_store(tmp_path / "trust", identity)
    certs = root / "trusted" / "certs"
    written = list(certs.glob("*.der"))
    assert len(written) == 1
    assert written[0].read_bytes() == identity.certificate_der
    assert identity.thumbprint.hex() in written[0].name
    # The directories a stack scanning the store expects to be there.
    for relative in ("trusted/crl", "issuer/certs", "issuer/crl"):
        assert (root / relative).is_dir()
    # The workload's own key is its own business, and nothing here is writable.
    assert not (root / "own").exists() and not (root / "rejected").exists()

    # The reference stack's own trust store, pointed at that directory: it
    # trusts the proxy's certificate and nothing else.
    store = TrustStore([certs], [root / "trusted" / "crl"])
    asyncio.run(store.load())
    assert store.is_trusted(load_der_x509_certificate(identity.certificate_der))
    other = OpcUaIdentity(hostnames=("plc.example",))
    assert not store.is_trusted(
        load_der_x509_certificate(other.certificate_der))


def test_a_client_that_discovers_the_certificate_gets_the_proxys(tmp_path):
    """The standard way a client learns a server's certificate is GetEndpoints,
    so that is where the proxy has to present its own. A client handed no
    certificate at all configures itself from the answer and reaches a
    terminated channel — nothing was provisioned into it."""
    outcome, decisions = asyncio.run(
        _run(tmp_path, ("read",), client_trusts="discover"))
    assert outcome.get("read") == 42.0, (outcome, decisions)
    # The clear channel it asked on was opened for discovery and decided.
    assert "get_endpoints" in _ops(decisions)
    assert "read" in _ops(decisions)
    assert all(d.observation is Observation.COMPLETE for d in decisions), decisions


def test_without_that_splice_the_discovering_client_cannot_connect(tmp_path):
    """The negative control: leave the server's own certificate in the endpoint
    answer and the client seals its open request to a key the proxy does not
    hold. Fail-closed — refused, not relayed."""
    from nazelo import opcua_terminator as terminator

    outcome, decisions = asyncio.run(_run(
        tmp_path, ("read",), client_trusts="discover",
        patch=(terminator._Termination, "_splice_endpoints",
               lambda self, body: body)))
    assert outcome.get("read") != 42.0
    refused = [d for d in decisions if d.action is Action.BLOCK]
    assert refused and "sealed to another certificate" in refused[-1].reason
