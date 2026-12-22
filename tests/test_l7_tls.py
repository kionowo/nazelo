"""TLS termination (the proxy's ``terminate`` mode) on real sockets.

A client that trusts the per-run CA connects over TLS; the proxy mints a leaf for
the SNI, terminates, sees the plaintext request, enforces the FULL contract, and
forwards. Real ssl handshakes, no hand-rolled record layer.
"""

from __future__ import annotations

import asyncio
import ssl

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from nazelo.l7_proxy import Action, HostPolicy
from nazelo.l7_tls import RunCA

# --- the per-run CA -----------------------------------------------------------


def test_run_ca_leaf_chains_to_the_ca_and_names_the_host():
    ca = RunCA()
    cert_pem, _key_pem = ca.leaf("api.example.com")
    leaf = x509.load_pem_x509_certificate(cert_pem)
    ca_cert = x509.load_pem_x509_certificate(ca.ca_cert_pem())
    assert leaf.issuer == ca_cert.subject
    san = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value
    assert "api.example.com" in san.get_values_for_type(x509.DNSName)
    # The CA key really signed the leaf.
    ca_cert.public_key().verify(
        leaf.signature, leaf.tbs_certificate_bytes,
        ec.ECDSA(leaf.signature_hash_algorithm))


def test_a_strict_client_accepts_the_run_ca_leaf(tmp_path):
    """Python 3.13+ verifies with VERIFY_X509_STRICT by default. The leaf had no
    Authority Key Identifier and the CA no Key Usage, so a sandbox running such
    a Python refused every terminated host ("Missing Authority Key Identifier"),
    while 3.12 accepted it: green here, red on an ubuntu-26.04 runner."""
    import socket
    import threading

    ca = RunCA()
    cert_pem, key_pem = ca.leaf("api.example.com")
    (tmp_path / "ca.pem").write_bytes(ca.ca_cert_pem())
    (tmp_path / "leaf.pem").write_bytes(cert_pem)
    (tmp_path / "leaf.key").write_bytes(key_pem)

    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
    client = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
    client.verify_flags |= ssl.VERIFY_X509_STRICT

    a, b = socket.socketpair()

    def serve():
        try:
            with server.wrap_socket(a, server_side=True) as s:
                s.recv(1)
        except (ssl.SSLError, OSError):
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    with client.wrap_socket(b, server_hostname="api.example.com") as s:
        assert s.version()
    t.join(5)


# --- termination inside the stream proxy (what `--l7` runs) -------------------
#
# The in-sandbox proxy reads the ClientHello before it knows where the
# connection goes, then terminates. The upstream here is a real TLS server
# with a certificate of its own, so the re-encryption and its certificate check
# are exercised too.

from nazelo.l7_integration import L7ProxyManager  # noqa: E402
from nazelo.l7_proxy import TlsMode  # noqa: E402
from nazelo.l7_proxy_server import L7ProxyServer  # noqa: E402
from nazelo.l7_tls import TlsTerminator  # noqa: E402


async def _tls_upstream(upstream_ca: RunCA, name: str = "localhost"):
    """A TLS server answering every request with 200, and the requests it saw."""
    import os
    import tempfile

    cert_pem, key_pem = upstream_ca.leaf(name)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # The context keeps what it loaded; the files go with the directory.
    with tempfile.TemporaryDirectory() as d:
        cp, kp = os.path.join(d, "u.crt"), os.path.join(d, "u.key")
        with open(cp, "wb") as f:
            f.write(cert_pem)
        with open(kp, "wb") as f:
            f.write(key_pem)
        ctx.load_cert_chain(cp, kp)
    seen = []

    async def handle(r, w):
        try:
            while True:
                head = await r.readuntil(b"\r\n\r\n")
                seen.append(head.split(b"\r\n", 1)[0])
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    return srv, srv.sockets[0].getsockname()[1], seen


async def _through_the_stream_proxy(requests, *, client_trusts_run_ca=True,
                                    terminator=True, allowed=("GET",)):
    run_ca, upstream_ca = RunCA(), RunCA()
    upstream, uport, seen = await _tls_upstream(upstream_ca)
    decisions = []
    policy = HostPolicy(host="localhost", allowed_methods=allowed,
                        tls_mode=TlsMode.TERMINATE, protocol="tls",
                        port=uport, addresses=("127.0.0.1",))
    up_ctx = ssl.create_default_context(cadata=upstream_ca.ca_cert_pem().decode())
    # The terminator is its owner's to close, as L7ProxyManager does.
    term = TlsTerminator(run_ca) if terminator else None
    proxy = L7ProxyServer(
        policy_for=lambda h, p: policy,
        on_decision=lambda d, h, p: decisions.append(d),
        dest_resolver=lambda first, lp: ("localhost", uport),
        terminator=term,
        upstream_ssl=up_ctx)
    pport = await proxy.start()

    trusted = run_ca if client_trusts_run_ca else RunCA()
    client_ctx = ssl.create_default_context(cadata=trusted.ca_cert_pem().decode())
    answers = b""
    try:
        r, w = await asyncio.open_connection(
            "127.0.0.1", pport, ssl=client_ctx, server_hostname="localhost")
        for req in requests:
            w.write(req.encode())
            await w.drain()
            try:
                answers += await asyncio.wait_for(r.read(65536), timeout=3)
            except asyncio.TimeoutError:
                pass
        w.close()
    except (ssl.SSLError, ConnectionError):
        pass
    await proxy.stop()
    if term is not None:
        term.close()
    upstream.close()
    await upstream.wait_closed()
    return answers, decisions, seen


def _req(method, port_note=""):
    return f"{method} / HTTP/1.1\r\nHost: localhost{port_note}\r\n\r\n"


def test_the_stream_proxy_terminates_decides_on_plaintext_and_reencrypts():
    answers, decisions, seen = asyncio.run(_through_the_stream_proxy([_req("GET")]))
    assert b"200 OK" in answers
    assert seen == [b"GET / HTTP/1.1"]          # it reached the upstream, over TLS
    assert decisions[0].action is Action.ALLOW
    assert decisions[0].observation.value == "complete"
    assert decisions[0].method == "GET"


def test_a_forbidden_method_after_an_allowed_one_is_refused_under_termination():
    answers, decisions, seen = asyncio.run(
        _through_the_stream_proxy([_req("GET"), _req("DELETE")]))
    assert seen == [b"GET / HTTP/1.1"]          # the DELETE never crossed
    assert [d.action for d in decisions] == [Action.ALLOW, Action.BLOCK]
    assert "DELETE" in decisions[1].reason


def test_a_client_that_does_not_trust_the_run_ca_is_refused_and_sealed():
    _answers, decisions, seen = asyncio.run(
        _through_the_stream_proxy([_req("GET")], client_trusts_run_ca=False))
    assert seen == []
    assert decisions and decisions[0].action is Action.BLOCK
    assert "TLS termination failed" in decisions[0].reason


def test_terminate_without_a_terminator_is_refused_not_relayed_as_ciphertext():
    _answers, decisions, seen = asyncio.run(
        _through_the_stream_proxy([_req("GET")], terminator=False))
    assert seen == []
    assert decisions[0].action is Action.BLOCK
    assert "termination required" in decisions[0].reason


def test_an_upstream_whose_certificate_does_not_verify_is_not_reached():
    async def scenario():
        run_ca = RunCA()
        upstream, uport, seen = await _tls_upstream(RunCA())
        decisions = []
        policy = HostPolicy(host="localhost", tls_mode=TlsMode.TERMINATE,
                            protocol="tls", port=uport, addresses=("127.0.0.1",))
        # The proxy trusts some other authority than the upstream's.
        term = TlsTerminator(run_ca)
        proxy = L7ProxyServer(
            policy_for=lambda h, p: policy,
            on_decision=lambda d, h, p: decisions.append(d),
            dest_resolver=lambda first, lp: ("localhost", uport),
            terminator=term,
            upstream_ssl=ssl.create_default_context(
                cadata=RunCA().ca_cert_pem().decode()))
        pport = await proxy.start()
        ctx = ssl.create_default_context(cadata=run_ca.ca_cert_pem().decode())
        r, w = await asyncio.open_connection("127.0.0.1", pport, ssl=ctx,
                                             server_hostname="localhost")
        w.write(_req("GET").encode())
        await w.drain()
        try:
            await asyncio.wait_for(r.read(65536), timeout=3)
        except (asyncio.TimeoutError, ConnectionError, ssl.SSLError):
            pass
        w.close()
        await proxy.stop()
        term.close()
        upstream.close()
        return decisions, seen

    decisions, seen = asyncio.run(scenario())
    assert seen == []
    assert decisions[-1].action is Action.BLOCK
    assert decisions[-1].reason == "upstream connect failed"


def test_the_manager_makes_a_ca_only_when_a_policy_terminates():
    sni = HostPolicy(host="a.example", tls_mode=TlsMode.SNI, protocol="tls", port=443)
    term = HostPolicy(host="b.example", tls_mode=TlsMode.TERMINATE, protocol="tls",
                      port=443)
    assert L7ProxyManager(policy_map={"a.example": sni}).ca_cert_pem is None
    pem = L7ProxyManager(policy_map={"a.example": sni, "b.example": term}).ca_cert_pem
    assert pem and pem.startswith(b"-----BEGIN CERTIFICATE-----")
    # A CA handed in is the one the sandbox was told to trust: it is kept.
    ca = RunCA()
    assert L7ProxyManager(policy_map={"b.example": term}, ca=ca).ca_cert_pem \
        == ca.ca_cert_pem()


def test_the_sandbox_bundle_keeps_the_host_cas_and_adds_the_run_ca(tmp_path):
    from nazelo.backends import l7_terminates_tls, write_run_ca_bundle

    ca = RunCA()
    out = tmp_path / "bundle.crt"
    write_run_ca_bundle(out, ca.ca_cert_pem())
    data = out.read_bytes()
    assert data.endswith(ca.ca_cert_pem())
    assert data.count(b"BEGIN CERTIFICATE") >= 1
    term = HostPolicy(host="b", tls_mode=TlsMode.TERMINATE, protocol="tls")
    assert l7_terminates_tls({"b": (term,)})
    assert not l7_terminates_tls({"a": HostPolicy(host="a")})
    assert not l7_terminates_tls(None)
