"""TLS termination for the L7 proxy (the ``terminate`` mode).

For a host the operator controls the trust for, the proxy terminates TLS with a
leaf certificate it mints on the fly, signed by a **per-run CA** injected into the
sandbox trust store (like the vsock token, a per-run secret). It then sees the
plaintext request and enforces the FULL contract — method and size — that SNI-only
mode cannot. What it decrypts it re-encrypts to the real upstream.

The termination uses the stdlib ``ssl`` object over memory BIOs, not a
hand-rolled record layer: :class:`TlsTerminator` hands the ClientHello the stream
proxy already read to OpenSSL, with the leaf for the host the proxy decided on,
and :class:`nazelo.l7_proxy_server.L7ProxyServer` then frames and decides the
decrypted requests. A subtly-wrong record layer would be a security hole; this
avoids writing one. (A stand-alone ``TerminatingProxyServer`` lived here too;
nothing ran it but its own tests, and it framed requests without the stream
proxy's destination pinning, so it was removed rather than kept in step.)
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import os
import shutil
import ssl
import tempfile
from typing import Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_DAY = datetime.timedelta(days=1)
_SKEW = datetime.timedelta(minutes=5)


class RunCA:
    """A per-run certificate authority. Its cert is injected into the sandbox
    trust store; it mints short-lived leaf certs for the hosts the proxy
    terminates. Never persisted, never reused across runs."""

    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nazelo-run-ca")])
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _SKEW).not_valid_after(now + _DAY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            # What a strict verifier requires of a CA, and Python 3.13+ verifies
            # strictly by default (VERIFY_X509_STRICT): without these the run's
            # own sandbox refused the leaf, and every terminated host was cut off.
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=True, crl_sign=True, encipher_only=False,
                decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._key.public_key()),
                           critical=False)
            .sign(self._key, hashes.SHA256())
        )

    def ca_cert_pem(self) -> bytes:
        """The CA cert to provision into the sandbox trust store."""
        return self._cert.public_bytes(serialization.Encoding.PEM)

    def leaf(self, hostname: str) -> Tuple[bytes, bytes]:
        """A (cert_pem, key_pem) leaf for ``hostname``, signed by this CA."""
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        try:
            san: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(hostname))
        except ValueError:
            san = x509.DNSName(hostname)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(self._cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _SKEW).not_valid_after(now + _DAY)
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False,
                decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self._key.public_key()), critical=False)
            .sign(self._key, hashes.SHA256())
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
        )


class TlsTerminator:
    """Terminates TLS on a connection the proxy has already started reading.

    The in-sandbox proxy reads a connection's ClientHello before it knows the
    destination, so it cannot hand the socket to ``asyncio``'s TLS layer: the
    bytes it consumed would be missing from the handshake. OpenSSL is driven
    through memory BIOs instead — the ClientHello goes in first, the rest of the
    connection after it — so the record layer is still OpenSSL's, and only the
    pumping is ours.

    One leaf per host, minted on first use and kept for the run; the leaf keys
    live in a private directory that :meth:`close` removes.
    """

    def __init__(self, ca: RunCA):
        self._ca = ca
        self._dir: Optional[str] = None
        self._contexts: Dict[str, ssl.SSLContext] = {}

    def ca_cert_pem(self) -> bytes:
        return self._ca.ca_cert_pem()

    def _context(self, host: str) -> ssl.SSLContext:
        if host not in self._contexts:
            if self._dir is None:
                self._dir = tempfile.mkdtemp(prefix="nazelo-l7-tls-")
            cert_pem, key_pem = self._ca.leaf(host)
            cp = os.path.join(self._dir, f"{len(self._contexts)}.crt")
            kp = os.path.join(self._dir, f"{len(self._contexts)}.key")
            fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key_pem)
            with open(cp, "wb") as f:
                f.write(cert_pem)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cp, kp)
            # The contract is decided on HTTP/1.1 requests. A client offered h2
            # would send frames the proxy cannot split, so it is not offered.
            ctx.set_alpn_protocols(["http/1.1"])
            self._contexts[host] = ctx
        return self._contexts[host]

    async def accept(self, host: str, first: bytes,
                     reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter,
                     timeout: float = 10.0) -> "TerminatedConnection":
        """Complete the handshake for *host* and return the plaintext side.
        Raises :class:`ssl.SSLError` or :class:`ConnectionError` when the
        client does not finish it — a client that does not trust the run's CA
        is one of those, and nothing has been relayed by then."""
        conn = TerminatedConnection(self._context(host), reader, writer)
        await asyncio.wait_for(conn.handshake(first), timeout)
        return conn

    def close(self) -> None:
        if self._dir is not None:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None
        self._contexts.clear()


class TerminatedConnection:
    """The plaintext side of a terminated client connection.

    It reads like a stream reader (``read``) and writes like a stream writer
    (``write``, ``drain``, ``close``), which is all the HTTP relay asks of the
    two ends it is given.
    """

    def __init__(self, ctx: ssl.SSLContext, reader: asyncio.StreamReader,
                 writer: asyncio.StreamWriter):
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._tls = ctx.wrap_bio(self._incoming, self._outgoing, server_side=True)
        self._reader = reader
        self._writer = writer

    def _flush(self) -> None:
        data = self._outgoing.read()
        if data:
            self._writer.write(data)

    async def _pull(self) -> bool:
        """Move more ciphertext from the client into OpenSSL. False on EOF."""
        self._flush()
        await self._writer.drain()
        chunk = await self._reader.read(65536)
        if not chunk:
            self._incoming.write_eof()
            return False
        self._incoming.write(chunk)
        return True

    async def handshake(self, first: bytes) -> None:
        self._incoming.write(first)
        while True:
            try:
                self._tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                if not await self._pull():
                    raise ConnectionError("client closed during the TLS handshake")
        self._flush()
        await self._writer.drain()

    async def read(self, n: int = 65536) -> bytes:
        """Decrypted bytes; ``b""`` once the client has closed."""
        while True:
            try:
                data = self._tls.read(n)
                self._flush()
                return data
            except ssl.SSLWantReadError:
                if not await self._pull():
                    return b""
            except ssl.SSLZeroReturnError:
                return b""

    def write(self, data: bytes) -> None:
        self._tls.write(data)
        self._flush()

    async def drain(self) -> None:
        await self._writer.drain()

    def close(self) -> None:
        try:
            self._tls.unwrap()
        except (ssl.SSLError, ssl.SSLWantReadError):
            pass
        try:
            self._flush()
        except (OSError, RuntimeError):
            pass
        self._writer.close()
