"""The L7 proxy terminating an encrypted OPC UA channel.

Relayed, an encrypted channel hides what the workload asks: the boundary holds
— it is the channel the contract allowed — but each request is sealed
``observation: unavailable``, because its service sits inside the ciphertext.
Terminating the channel is what turns that into a decision: the proxy holds an
application certificate of its own, opens one channel to the client and one to
the server, and reads every request so the contract is enforced on the service
it carries. The same move as ``TlsMode.TERMINATE`` for HTTPS, and the same
price: the two ends must trust the proxy's certificate instead of each other's.

**What the run must provision**, both before the first connection:

* the proxy's certificate (:attr:`OpcUaTerminator.certificate_der`) where the
  workload's client reads the server's — for asyncua, ``set_security(...,
  server_certificate=...)``; the client encrypts its open request to it, so a
  client that still holds the real server's certificate is refused, not
  silently relayed;
* the server's certificate, per target, so the proxy can encrypt its own open
  request to it — or, instead of the certificate itself, the contract's
  ``server_thumbprints`` pinning it, and the proxy then reads it off the
  server's own endpoints (``GetEndpoints`` on a clear channel) and keeps it
  only if the pin matches. A target with neither is refused and nothing is
  relayed: a contract asking for a terminated channel is not served by letting
  an unseen one through. Either way the certificate is pinned for the rest of
  the connection — the server presents it again in its open response, and
  another one ends the connection.

**What the two ends no longer prove to each other.** A session is bound to the
certificates the two ends exchanged (OPC 10000-4, 5.6.2): the server signs the
client's certificate and nonce, and the client signs the server's. Terminated,
each side signs the proxy's, so the proxy verifies each signature and replaces
it with its own over the data the far side expects. The server therefore
authenticates the PROXY, not the workload — and the workload's own certificate
is what the contract pins (``client_thumbprints``) and what each decision
seals. An x509 *user* token cannot cross: its signature is the user's, over a
certificate the proxy replaced, and no one but the user can redo it. It is
refused by name rather than failing deep inside the server.
"""

from __future__ import annotations

import asyncio
import dataclasses
import datetime
import hashlib
import os
import struct
import time
from typing import Dict, List, Mapping, Optional, Sequence, Union

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import opcua_binary as uab
from .l7_proxy import (
    Action,
    HostPolicy,
    L7Decision,
    OpcUaSession,
    leaf_certificate,
    numeric_node_id,
)
from .l7_proxy_server import FramingError, _close, _ot_frame_length, _Stream
from .opcua_secure_channel import (
    HEADER_SIZE,
    POLICY_URI_NONE,
    SEQUENCE_SIZE,
    TERMINATING_POLICIES,
    Chunk,
    ChunkError,
    SecurityPolicy,
    SymmetricKeys,
    asymmetric_header,
    open_asymmetric,
    open_clear,
    open_symmetric,
    parse_asymmetric_header,
    public_key_of,
    seal_asymmetric,
    seal_clear,
    seal_symmetric,
)

#: The services whose binary encoding the proxy must splice, by the numeric id
#: that opens their body. Request ids are in ``ot_operations.OPCUA``; the
#: responses have none there, because a contract never names one.
_OPEN_REQUEST = 446
_OPEN_RESPONSE = 449
_CREATE_SESSION_REQUEST = 461
_CREATE_SESSION_RESPONSE = 464
_ACTIVATE_SESSION_REQUEST = 467
_ACTIVATE_SESSION_RESPONSE = 470
_SERVICE_FAULT = 397
#: ``GetEndpoints`` and ``CloseSecureChannel``, which the proxy asks on its own
#: behalf when it has to learn a server's certificate from the server.
_GET_ENDPOINTS_REQUEST = 428
_GET_ENDPOINTS_RESPONSE = 431
_CLOSE_REQUEST = 452

#: User identity tokens, by the id of the extension object that carries them.
_ANONYMOUS_TOKEN = 321
_USERNAME_TOKEN = 324
_X509_TOKEN = 327
_ISSUED_TOKEN = 940

#: What a refused request is answered with — the client gets a service fault on
#: its own request id rather than a dropped connection.
_BAD_USER_ACCESS_DENIED = 0x801F0000

#: UA DateTime is 100 ns ticks since 1601-01-01; ``datetime`` counts from 1970.
_EPOCH_TICKS = 116444736000000000

#: RSA-OAEP padding URIs a username token's password may be encrypted under.
_OAEP_SHA1 = b"http://www.w3.org/2001/04/xmlenc#rsa-oaep"
_OAEP_SHA256 = b"http://opcfoundation.org/UA/security/rsa-oaep-sha2-256"

_DAY = datetime.timedelta(days=1)
_SKEW = datetime.timedelta(minutes=5)


def _ua_time(when: Optional[float] = None) -> bytes:
    return struct.pack("<Q", _EPOCH_TICKS + int((when or time.time()) * 10_000_000))


def _four_byte_node_id(identifier: int) -> bytes:
    return b"\x01\x00" + struct.pack("<H", identifier)


#: A null NodeId: the two-byte encoding of identifier 0. An authentication token
#: of a request that belongs to no session, and — followed by an encoding byte
#: of 0 — an absent additional header.
_NULL_NODE_ID = b"\x00\x00"


def _request_header(handle: int, timeout_ms: int = 10_000) -> bytes:
    """A RequestHeader with no session behind it: what a request the proxy
    makes for itself carries."""
    return (_NULL_NODE_ID + _ua_time()
            + struct.pack("<II", handle, 0)       # request handle, no diagnostics
            + struct.pack("<i", -1)               # no audit entry id
            + struct.pack("<I", timeout_ms)
            + _NULL_NODE_ID + b"\x00")            # no additional header


def _hello_message(url: bytes, buffer_size: int = 65536) -> bytes:
    """The UA-TCP hello of a connection the proxy opens for itself. A hello has
    no channel, so its header is the 8-byte message one."""
    body = (struct.pack("<IIIII", 0, buffer_size, buffer_size, 16 << 20, 0)
            + uab.encode_bytes(url))
    return b"HELF" + struct.pack("<I", 8 + len(body)) + body


class OpcUaIdentity:
    """The proxy's OPC UA application instance certificate, made per run.

    An OPC UA peer wants an application certificate with the application's URI
    in its subject alternative name and a key usable for both signing and key
    transport (OPC 10000-6, 6.2.2); a certificate without them is refused by
    some stacks before anything is read. Never persisted, never reused across
    runs — like the TLS mode's run CA."""

    def __init__(self, application_uri: str = "urn:nazelo:l7-proxy",
                 hostnames: Union[str, Sequence[str]] = "nazelo-l7-proxy",
                 key_size: int = 2048):
        # A client checks the name it dialled against the certificate's DNS
        # names, so every governed target belongs in there.
        names = [hostnames] if isinstance(hostnames, str) else list(hostnames)
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "nazelo-l7-proxy"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "naZelo"),
        ])
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _SKEW).not_valid_after(now + _DAY)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                           critical=True)
            .add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(application_uri),
                 *(x509.DNSName(name) for name in names)]), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=True, data_encipherment=True,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH,
                 ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(self._key, hashes.SHA256())
        )
        self.application_uri = application_uri

    @property
    def private_key(self) -> rsa.RSAPrivateKey:
        return self._key

    @property
    def certificate_der(self) -> bytes:
        return self._cert.public_bytes(serialization.Encoding.DER)

    def certificate_pem(self) -> bytes:
        return self._cert.public_bytes(serialization.Encoding.PEM)

    @property
    def thumbprint(self) -> bytes:
        return hashlib.sha1(self.certificate_der).digest()


class OpcUaTerminator:
    """Terminates the OPC UA channels of the targets whose certificate it was
    given. ``server_certificates`` maps a target — ``host`` or ``host:port`` —
    to that server's DER application certificate."""

    def __init__(self, identity: Optional[OpcUaIdentity] = None,
                 server_certificates: Optional[Mapping[str, bytes]] = None):
        self._identity = identity or OpcUaIdentity()
        self._servers: Dict[str, bytes] = dict(server_certificates or {})
        # One discovery per target, not one per connection: the exchange is a
        # second connection to the server, and the answer does not change.
        self._discovering: Dict[str, asyncio.Lock] = {}

    @property
    def identity(self) -> OpcUaIdentity:
        return self._identity

    @property
    def certificate_der(self) -> bytes:
        """What the workload's client must hold as the server's certificate."""
        return self._identity.certificate_der

    def certificate_pem(self) -> bytes:
        return self._identity.certificate_pem()

    def add_server_certificate(self, host: str, port: Optional[int],
                               der: bytes) -> None:
        self._servers[f"{host}:{port}" if port else host] = der

    def server_certificate(self, host: str, port: Optional[int]) -> Optional[bytes]:
        """The pinned certificate of this target, by ``host:port`` then ``host``."""
        return self._servers.get(f"{host}:{port}") or self._servers.get(host)

    async def discover_server_certificate(
            self, host: str, port: Optional[int], pinned: "set[str]",
            open_upstream) -> Optional[bytes]:
        """Ask the server itself for its certificate and keep it if *pinned*
        — the contract's ``server_thumbprints`` — names it.

        ``None`` when no endpoint presents a pinned certificate: what the
        server sent is then not kept, because the contract named which server
        the proxy may open a channel to and this is not it.

        :class:`ChunkError` when the exchange itself fails.
        """
        key = f"{host}:{port}" if port else host
        lock = self._discovering.setdefault(key, asyncio.Lock())
        async with lock:
            known = self.server_certificate(host, port)
            if known is not None:
                return known
            for der in await _Discovery(
                    host=host, port=port or 4840,
                    open_upstream=open_upstream).certificates():
                if hashlib.sha1(der).hexdigest() in pinned:
                    self._servers[key] = der
                    return der
        return None

    def close(self) -> None:
        """Nothing is written to disk; here so a caller can close every
        terminator the same way."""

    async def relay(self, *, stream: _Stream, host: str, port: int,
                    policy: HostPolicy, session: OpcUaSession, rate_checked,
                    on_decision, open_upstream, client_writer) -> None:
        await _Termination(
            terminator=self, stream=stream, host=host, port=port, policy=policy,
            session=session, rate_checked=rate_checked, on_decision=on_decision,
            open_upstream=open_upstream, client_writer=client_writer).run()


class _Discovery:
    """One ``GetEndpoints`` on a clear channel: a server's own certificate,
    read off the server.

    A proxy holding no certificate for its target cannot open a secure channel
    to it, and a server hands its own over on a channel in ``SecurityPolicy
    None`` — the exchange every OPC UA client makes before its first secure
    connection. What the exchange does not give is a reason to believe the
    answer: whatever replied chose what to send. So the caller keeps a
    certificate only when the contract's ``server_thumbprints`` names it, and
    this saves an operator the transcription of a certificate, never its
    pinning.
    """

    def __init__(self, *, host: str, port: int, open_upstream):
        self._open_upstream = open_upstream
        self._url = f"opc.tcp://{host}:{port}".encode()
        self._channel = 0
        self._token = 0
        self._sequence = 0

    async def certificates(self) -> List[bytes]:
        """Every distinct certificate the server's endpoints present.

        :class:`ChunkError` when the exchange reaches none: a server that
        answers nothing readable here is one the proxy does not terminate.
        """
        reader, writer = await self._open_upstream()
        stream = _Stream(reader, b"")
        try:
            writer.write(_hello_message(self._url))
            await writer.drain()
            ack = await self._frame(stream)
            if ack[:3] != b"ACK":
                raise ChunkError(
                    f"the server answered {ack[:3].decode(errors='replace')} "
                    "to the discovery hello")
            await self._open(stream, writer)
            found = self._certificates(await self._ask(stream, writer))
            self._goodbye(writer)
            return found
        finally:
            _close(writer)

    def _next(self) -> int:
        self._sequence += 1
        return self._sequence

    async def _frame(self, stream: _Stream) -> bytes:
        total = await _ot_frame_length("opcua", stream)
        if total is None:
            raise ChunkError("the server closed the discovery connection")
        return await stream.read_exact(total)

    @staticmethod
    def _answers(body: bytes, expected: int, what: str) -> int:
        service = numeric_node_id(body, 0)
        if service != expected:
            raise ChunkError(f"the server answered service {service} where a "
                             f"{what} belongs")
        at = uab.skip_node_id(body, 0)
        result, at = uab.response_header(body, at)
        if result:
            raise ChunkError(f"the server refused the {what} (0x{result:08x})")
        return at

    async def _open(self, stream: _Stream, writer) -> None:
        """A channel in ``SecurityPolicy None``, mode None: no nonce, no
        certificate, nothing to sign with."""
        body = (_four_byte_node_id(_OPEN_REQUEST) + _request_header(1)
                + struct.pack("<III", 0, 0, 1)    # version, issue, mode None
                + struct.pack("<i", -1)           # no client nonce
                + struct.pack("<I", 600_000))     # requested lifetime
        writer.write(seal_clear(Chunk(
            b"OPN", b"F", 0, asymmetric_header(POLICY_URI_NONE, None, None),
            self._next(), 1, body)))
        await writer.drain()
        answer = open_clear(await self._frame(stream))
        at = self._answers(answer.body, _OPEN_RESPONSE, "clear channel")
        at = uab.skip(answer.body, at, 4, "a server protocol version")
        self._channel, at = uab.u32(answer.body, at)   # the token's channel
        self._token, at = uab.u32(answer.body, at)

    async def _ask(self, stream: _Stream, writer) -> bytes:
        body = (_four_byte_node_id(_GET_ENDPOINTS_REQUEST) + _request_header(2)
                + uab.encode_bytes(self._url)
                + struct.pack("<ii", -1, -1))     # no locale ids, no profile uris
        writer.write(seal_clear(Chunk(
            b"MSG", b"F", self._channel, struct.pack("<I", self._token),
            self._next(), 2, body)))
        await writer.drain()
        # One chunk per endpoint buffer: a server with many endpoints answers in
        # as many as its send buffer needed, and the certificates sit across them.
        parts: List[bytes] = []
        while True:
            chunk = open_clear(await self._frame(stream))
            if chunk.chunk_type == b"A":
                raise ChunkError("the server aborted its endpoint answer")
            parts.append(chunk.body)
            if chunk.chunk_type == b"F":
                return b"".join(parts)
            if len(parts) > 1024:
                raise ChunkError("the server's endpoint answer does not end")

    def _certificates(self, body: bytes) -> List[bytes]:
        at = self._answers(body, _GET_ENDPOINTS_RESPONSE, "endpoint answer")
        count, at = uab.array_count(body, at)
        found: List[bytes] = []
        for _ in range(count):
            certificate, _mode, _uri, at = uab.endpoint_terms(body, at)
            # An endpoint in mode None carries no certificate, and a sender
            # certificate may be followed by its chain.
            leaf = leaf_certificate(certificate) if certificate else None
            if leaf is not None and leaf not in found:
                found.append(leaf)
        return found

    def _goodbye(self, writer) -> None:
        """Close the clear channel, so the server is not left with a connection
        that simply stopped answering. Best effort: the answer is of no use."""
        try:
            writer.write(seal_clear(Chunk(
                b"CLO", b"F", self._channel, struct.pack("<I", self._token),
                self._next(), 3,
                _four_byte_node_id(_CLOSE_REQUEST) + _request_header(3))))
        except (ConnectionError, OSError):
            pass


class _Termination:
    """One terminated connection: two channels, each with its own nonces,
    tokens and sequence numbers, and the contract decided in between."""

    def __init__(self, *, terminator: OpcUaTerminator, stream: _Stream, host: str,
                 port: int, policy: HostPolicy, session: OpcUaSession,
                 rate_checked, on_decision, open_upstream, client_writer):
        self._t = terminator
        self._identity = terminator.identity
        self._client = stream
        self._client_writer = client_writer
        self._host, self._port = host, port
        self._policy = policy
        self._session = session
        self._rate_checked = rate_checked
        self._on_decision = on_decision
        self._open_upstream = open_upstream
        self._server: Optional[_Stream] = None
        self._server_writer = None
        self._server_der: Optional[bytes] = None
        self._client_der: Optional[bytes] = None
        self._sec: Optional[SecurityPolicy] = None
        self._encrypt = True
        self._channel_id = 0
        self._token = 0
        # Keys of the four directions, newest first: a renewal leaves the
        # previous ones usable for the chunks already in flight under them.
        self._from_client: List[SymmetricKeys] = []
        self._to_client: List[SymmetricKeys] = []
        self._from_server: List[SymmetricKeys] = []
        self._to_server: List[SymmetricKeys] = []
        self._seq_to_client = 0
        self._seq_to_server = 0
        self._peer_seq_client: Optional[int] = None
        self._peer_seq_server: Optional[int] = None
        # Session splicing: what each side signed, and what must be re-signed.
        # What each side signed over, kept because the other side's signature
        # is made over the same nonce and the certificate it never saw.
        self._client_nonce: Optional[bytes] = None
        self._server_nonce: Optional[bytes] = None
        self._server_opn: asyncio.Queue = asyncio.Queue()
        #: The largest chunk the proxy may send the client, from the hello the
        #: two ends negotiated between themselves. 8192 is the smallest buffer
        #: the standard allows, so it is the safe answer before the ACK.
        self._to_client_chunk = 8192
        self._responses: Optional[asyncio.Task] = None
        self._ended = False

    # -- plumbing -------------------------------------------------------------

    def _block(self, reason: str, **kw) -> L7Decision:
        return L7Decision(self._host, "opcua", Action.BLOCK, reason, **kw)

    def _seal(self, decision: L7Decision) -> bool:
        decision = self._rate_checked(decision)
        self._on_decision(decision, self._host, self._port)
        return decision.allowed

    def _refuse(self, reason: str, **kw) -> None:
        self._seal(self._block(reason, **kw))

    async def _frame(self, stream: _Stream) -> Optional[bytes]:
        total = await _ot_frame_length("opcua", stream)
        if total is None:
            return None
        return await stream.read_exact(total)

    def _next_to_server(self) -> int:
        self._seq_to_server += 1
        return self._seq_to_server

    def _next_to_client(self) -> int:
        self._seq_to_client += 1
        return self._seq_to_client

    @staticmethod
    def _increases(previous: Optional[int], now: int) -> bool:
        """Whether *now* follows *previous* (6.7.2.4: by one, wrapping near the
        32-bit ceiling). A chunk that does not is a replay or a reorder, and is
        refused — the record layer verifies a signature, not a position."""
        if previous is None:
            return True
        return now == previous + 1 or (now < 1024 and previous >= (1 << 32) - 1024)

    def _open_chunk(self, data: bytes, keys: List[SymmetricKeys]) -> Chunk:
        """Open a symmetric chunk under the newest keys, falling back to the
        previous ones — a renewal does not invalidate what is already in
        flight."""
        assert self._sec is not None
        last: ChunkError = ChunkError("no keys for this channel")
        for key in keys:
            try:
                return open_symmetric(self._sec, data, key)
            except ChunkError as exc:
                last = exc
        raise last

    def _write_server(self, data: bytes) -> None:
        self._server_writer.write(data)

    def _write_client(self, data: bytes) -> None:
        self._client_writer.write(data)

    # -- the connection -------------------------------------------------------

    async def run(self) -> None:
        try:
            await self._run()
        except (FramingError, ChunkError, uab.BodyError) as exc:
            self._refuse(str(exc))
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            if self._responses is not None:
                self._responses.cancel()
            if self._server_writer is not None:
                _close(self._server_writer)

    async def _run(self) -> None:
        if not await self._server_certificate():
            return
        if not await self._hello():
            return
        if not await self._first_open():
            return
        self._responses = asyncio.ensure_future(self._relay_responses())
        await self._requests()

    async def _server_certificate(self) -> bool:
        """The certificate the proxy opens its upstream channel to: the one the
        run provisioned, or — when it provisioned none — the one the server
        hands over on a clear channel, which is kept only if the contract
        pinned its thumbprint.

        Either way it ends up pinned, and a target with neither is refused and
        never relayed: a contract that asks for a terminated channel is not
        served by letting an unseen one through.
        """
        pinned = {t.lower() for t in self._policy.server_thumbprints}
        self._server_der = self._t.server_certificate(self._host, self._port)
        if self._server_der is not None:
            thumbprint = hashlib.sha1(self._server_der).hexdigest()
            if pinned and thumbprint not in pinned:
                self._refuse(
                    f"the provisioned server certificate {thumbprint} is not in "
                    "the contract", operation="open_secure_channel")
                return False
            return True
        if not pinned:
            self._refuse(
                "this contract asks the proxy to terminate the OPC UA channel "
                "and names no server certificate: provision one for this target, "
                "or pin its thumbprint in the contract so the proxy can read it "
                "off the server", operation="open_secure_channel")
            return False
        try:
            self._server_der = await self._t.discover_server_certificate(
                self._host, self._port, pinned, self._open_upstream)
        except (ChunkError, uab.BodyError, ConnectionError, OSError,
                asyncio.IncompleteReadError, FramingError) as exc:
            self._refuse(f"the server's certificate could not be read from its "
                         f"endpoints ({exc})", operation="open_secure_channel")
            return False
        if self._server_der is None:
            self._refuse(
                "no endpoint of the server presents a certificate this contract "
                "pins, so there is none to open a channel to",
                operation="open_secure_channel")
            return False
        return True

    async def _hello(self) -> bool:
        """The client's hello, and the server's acknowledgement, relayed as they
        are: the two ends negotiate their own buffer sizes, and the proxy sends
        no chunk larger than what they agreed."""
        data = await self._frame(self._client)
        if data is None:
            return False
        if data[:3] != b"HEL":
            self._refuse(f"a terminated channel opens with a hello, not "
                         f"{data[:3]!r}")
            return False
        if not self._seal(self._session.decide(data)):
            return False
        try:
            up_r, self._server_writer = await self._open_upstream()
        except (OSError, asyncio.TimeoutError):
            self._refuse("upstream connect failed")
            return False
        self._server = _Stream(up_r, b"")
        self._write_server(data)
        await self._server_writer.drain()
        ack = await self._frame(self._server)
        if ack is None or ack[:3] not in (b"ACK", b"ERR"):
            self._refuse("the server did not acknowledge the hello")
            return False
        if ack[:3] == b"ACK" and len(ack) >= 28:
            # The server's SendBufferSize: the largest chunk the client agreed
            # to receive, so the largest the proxy may send it.
            self._to_client_chunk = struct.unpack_from("<I", ack, 16)[0]
        self._write_client(ack)
        await self._client_writer.drain()
        return ack[:3] == b"ACK"

    # -- opening a channel ----------------------------------------------------

    async def _first_open(self) -> bool:
        data = await self._frame(self._client)
        if data is None:
            return False
        if data[:3] != b"OPN":
            self._refuse(f"{data[:3].decode(errors='replace')} before a secure "
                         "channel is open")
            return False
        uri, cert, thumb, _end = parse_asymmetric_header(data)
        sec = TERMINATING_POLICIES.get(uri)
        if sec is None:
            # SecurityPolicy None, or one of the two the standard deprecates:
            # nothing to terminate (None) or nothing we will (the other two).
            # The decision is the session's, and the connection stays in clear.
            return await self._unterminated(data)
        if not self._seal(self._session.decide(data)):
            return False
        self._sec = sec
        # A sender certificate may be followed by its chain; everything signed
        # and encrypted uses the leaf, which is what the far side holds too.
        self._client_der = leaf_certificate(cert)
        if self._client_der is None:
            self._refuse("the open request carries no readable certificate",
                         method="OPN", operation="open_secure_channel")
            return False
        return await self._open_channel(data, renewal=False)

    async def _open_channel(self, data: bytes, *, renewal: bool) -> bool:
        """One open (or renewal), both sides. The client's request and the
        server's response cross with one field replaced each: the nonce the
        peer's keys are derived from, which is the whole point — neither end's
        nonce reaches the other, so neither can derive the keys of the channel
        the proxy holds on the other side."""
        assert self._sec is not None and self._client_der is not None
        if data[3:4] != b"F":
            self._refuse("an open request must be a single final chunk",
                         method="OPN", operation="open_secure_channel")
            return False
        _uri, _cert, thumb, _end = parse_asymmetric_header(data)
        if thumb and thumb != self._identity.thumbprint:
            self._refuse(
                "the open request is sealed to another certificate than the "
                "proxy's, so the client was not told to trust it",
                method="OPN", operation="open_secure_channel")
            return False
        request = open_asymmetric(self._sec, data, self._identity.private_key,
                                  public_key_of(self._client_der))
        if not self._increases(self._peer_seq_client, request.sequence_number):
            self._refuse("an open request out of sequence")
            return False
        self._peer_seq_client = request.sequence_number
        body = request.body
        at = self._service_is(body, _OPEN_REQUEST, "open request")
        at = uab.skip_request_header(body, at)
        at = uab.skip(body, at, 4, "a client protocol version")
        _kind, at = uab.u32(body, at)                 # issue or renew
        mode, at = uab.u32(body, at)
        nonce_at = at
        client_nonce, at = uab.read_bytes(body, at)
        if mode not in (2, 3):
            self._refuse(f"security mode {mode} on a policy that encrypts",
                         method="OPN", operation="open_secure_channel")
            return False
        self._encrypt = mode == 3
        # Our nonce to the server, and the server's to us: the upstream channel.
        ours_up = os.urandom(self._sec.nonce_length)
        splice = uab.Splice(body)
        splice.replace(nonce_at, at, uab.encode_bytes(ours_up))
        self._write_server(seal_asymmetric(
            self._sec,
            Chunk(b"OPN", b"F", request.channel_id,
                  asymmetric_header(self._sec.uri, self._identity.certificate_der,
                                    hashlib.sha1(self._server_der).digest()),
                  self._next_to_server(), request.request_id, splice.apply()),
            self._identity.private_key, public_key_of(self._server_der)))
        await self._server_writer.drain()
        answer = (await self._server_opn.get() if renewal
                  else await self._frame(self._server))
        if answer is None or answer[:3] != b"OPN":
            self._refuse("the server did not open the channel")
            return False
        return await self._finish_open(answer, request, client_nonce, ours_up)

    async def _finish_open(self, answer: bytes, request: Chunk,
                           client_nonce: Optional[bytes], ours_up: bytes) -> bool:
        assert self._sec is not None
        _uri, sender, _thumb, _end = parse_asymmetric_header(answer)
        if sender and leaf_certificate(sender) != self._server_der:
            self._refuse("the server presented a certificate other than the "
                         "provisioned one", method="OPN",
                         operation="open_secure_channel")
            return False
        response = open_asymmetric(self._sec, answer, self._identity.private_key,
                                   public_key_of(self._server_der))
        if not self._increases(self._peer_seq_server, response.sequence_number):
            self._refuse("an open response out of sequence")
            return False
        self._peer_seq_server = response.sequence_number
        body = response.body
        at = self._service_is(body, _OPEN_RESPONSE, "open response")
        at = uab.skip_response_header(body, at)
        at = uab.skip(body, at, 4, "a server protocol version")
        self._channel_id, at = uab.u32(body, at)
        self._token, at = uab.u32(body, at)
        at = uab.skip(body, at, 12, "a security token's lifetime")
        nonce_at = at
        server_nonce, at = uab.read_bytes(body, at)
        if not server_nonce or not client_nonce:
            self._refuse("a channel opened with no nonce on one side",
                         method="OPN", operation="open_secure_channel")
            return False
        # Downstream: the client's nonce, and ours in place of the server's.
        ours_down = os.urandom(self._sec.nonce_length)
        splice = uab.Splice(body)
        splice.replace(nonce_at, at, uab.encode_bytes(ours_down))
        self._write_client(seal_asymmetric(
            self._sec,
            Chunk(b"OPN", b"F", self._channel_id,
                  asymmetric_header(self._sec.uri, self._identity.certificate_der,
                                    hashlib.sha1(self._client_der).digest()),
                  self._next_to_client(), request.request_id, splice.apply()),
            self._identity.private_key, public_key_of(self._client_der)))
        await self._client_writer.drain()
        enc = self._encrypt
        self._from_client.insert(0, SymmetricKeys.derive(
            self._sec, ours_down, client_nonce, enc))
        self._to_client.insert(0, SymmetricKeys.derive(
            self._sec, client_nonce, ours_down, enc))
        self._to_server.insert(0, SymmetricKeys.derive(
            self._sec, server_nonce, ours_up, enc))
        self._from_server.insert(0, SymmetricKeys.derive(
            self._sec, ours_up, server_nonce, enc))
        del self._from_client[2:], self._to_client[2:]
        del self._from_server[2:], self._to_server[2:]
        return True

    def _service_is(self, body: bytes, expected: int, what: str) -> int:
        """The offset past the body's leading NodeId, which must name
        *expected* — a body that names something else is not the message the
        channel's state says it is."""
        service = numeric_node_id(body, 0)
        if service != expected:
            raise uab.BodyError(f"a chunk carries service {service} where an "
                                f"{what} belongs")
        return uab.skip_node_id(body, 0)

    async def _unterminated(self, opn: bytes) -> bool:
        """A channel the proxy does not terminate — SecurityPolicy None, where
        there is nothing to decrypt, or a deprecated policy it will not open.
        Decided and relayed as the un-terminating path does, on this connection
        only: a client that discovers an endpoint on a clear channel then opens
        a secure one on a connection of its own."""
        # Nothing here is decrypted, so an encrypted request on a policy the
        # proxy does not open stays unseen — and the decision says so rather
        # than reading a service out of ciphertext.
        self._session.relays_unseen()
        clear = parse_asymmetric_header(opn)[0] == POLICY_URI_NONE
        self._responses = asyncio.ensure_future(
            self._clear_responses() if clear else self._pipe_responses())
        data = opn
        while True:
            if not self._seal(self._session.decide(data)):
                return False
            self._write_server(data)
            await self._server_writer.drain()
            data = await self._frame(self._client)
            if data is None:
                return False

    async def _clear_responses(self) -> None:
        """Server frames on a channel in ``SecurityPolicy None``, with the
        server's certificate replaced by the proxy's wherever the server
        announces one.

        This is where a client learns which certificate to seal its open
        request to: given none, it opens a clear channel, calls
        ``GetEndpoints`` and reads ``ServerCertificate`` off the endpoint it
        picked (OPC 10000-4, 5.4.2). So it is the one place the proxy MUST
        present its own — a client doing exactly what the standard says would
        otherwise seal its open request to the real server's key, which the
        proxy does not hold, and be refused for it.

        Only the endpoints whose security policy the proxy terminates are
        rewritten. One it relays unseen keeps the real certificate, because
        there the two ends still have to secure the channel between
        themselves.
        """
        pending: Dict[int, List[bytes]] = {}
        try:
            while True:
                data = await self._frame(self._server)
                if data is None:
                    return
                if data[:3] not in (b"OPN", b"MSG", b"CLO"):
                    self._write_client(data)      # ACK, ERR: not a chunk
                    await self._client_writer.drain()
                    continue
                chunk = open_clear(data)
                if chunk.chunk_type == b"A":
                    # An aborted request carries an error, not a body to splice.
                    pending.pop(chunk.request_id, None)
                    self._write_client(data)
                    await self._client_writer.drain()
                    continue
                if chunk.chunk_type == b"C":
                    pending.setdefault(chunk.request_id, []).append(chunk.body)
                    continue
                body = b"".join(pending.pop(chunk.request_id, ())) + chunk.body
                if chunk.msg_type == b"MSG":
                    body = self._splice_endpoints(body)
                for out in self._clear_chunks(chunk, body):
                    self._write_client(out)
                await self._client_writer.drain()
        except (FramingError, ChunkError, uab.BodyError, ConnectionError, OSError):
            pass

    def _splice_endpoints(self, body: bytes) -> bytes:
        """A ``GetEndpointsResponse`` with the proxy's certificate on every
        endpoint it would terminate; anything else returned untouched."""
        if numeric_node_id(body, 0) != _GET_ENDPOINTS_RESPONSE:
            return body
        at = uab.skip_node_id(body, 0)
        result, at = uab.response_header(body, at)
        if result:
            return body
        count, at = uab.array_count(body, at)
        splice = uab.Splice(body)
        ours = uab.encode_bytes(self._identity.certificate_der)
        for _ in range(count):
            cert_at, cert_end, _cert, _mode, uri, at = uab.endpoint_fields(body, at)
            if uri is not None and uri.decode("ascii", "replace") in TERMINATING_POLICIES:
                splice.replace(cert_at, cert_end, ours)
        return splice.apply()

    def _clear_chunks(self, chunk: Chunk, body: bytes):
        """*body* as however many chunks the negotiated buffer takes, with the
        proxy's own sequence numbers: the splice changes the body's length, so
        the number of chunks can change, and 6.7.2.4 wants each sequence number
        one more than the last."""
        room = max(self._to_client_chunk - HEADER_SIZE
                   - len(chunk.security_header) - SEQUENCE_SIZE, 1024)
        parts = [body[i:i + room] for i in range(0, len(body), room)] or [b""]
        for n, part in enumerate(parts, start=1):
            yield seal_clear(Chunk(
                chunk.msg_type, b"F" if n == len(parts) else b"C",
                chunk.channel_id, chunk.security_header,
                self._next_to_client(), chunk.request_id, part))

    async def _pipe_responses(self) -> None:
        """Server frames relayed untouched — a channel under a policy the proxy
        does not open, where every body is ciphertext it cannot read."""
        try:
            while True:
                data = await self._frame(self._server)
                if data is None:
                    return
                self._write_client(data)
                await self._client_writer.drain()
        except (FramingError, ConnectionError, OSError):
            pass

    # -- requests and responses ----------------------------------------------

    async def _requests(self) -> None:
        while True:
            data = await self._frame(self._client)
            if data is None:
                return
            kind = data[:3]
            if kind == b"OPN":
                if not self._seal(self._session.decide(data)):
                    return
                if not await self._open_channel(data, renewal=True):
                    return
                continue
            if kind == b"CLO":
                if not self._seal(self._session.decide(data)):
                    return
                chunk = self._open_chunk(data, self._from_client)
                self._write_server(self._reseal_to_server(chunk))
                await self._server_writer.drain()
                return
            if kind != b"MSG":
                self._refuse(f"message type {kind!r} is not one a client sends")
                return
            if not await self._message(data):
                return

    async def _message(self, data: bytes) -> bool:
        chunk = self._open_chunk(data, self._from_client)
        if not self._increases(self._peer_seq_client, chunk.sequence_number):
            self._refuse("a request chunk out of sequence")
            return False
        self._peer_seq_client = chunk.sequence_number
        decision = self._session.decide_body(chunk.chunk_type, chunk.request_id,
                                             chunk.body)
        if not self._seal(decision):
            # The channel is the proxy's, so a refusal is an ANSWER: the client
            # gets a fault on its own request id and the session goes on being
            # policed. Nothing reached the server, so from here the two sides
            # are one chunk apart — which is why each direction carries its own
            # sequence numbers rather than the ones it received.
            await self._fault(chunk)
            return True
        body = chunk.body
        if chunk.chunk_type == b"F":
            try:
                body = self._splice_request(decision, body)
            except uab.BodyError as exc:
                self._refuse(str(exc), method=decision.method,
                             operation=decision.operation)
                await self._fault(chunk)
                return False
        elif decision.operation in ("create_session", "activate_session"):
            self._refuse("a session request split across chunks cannot be "
                         "re-signed", method=decision.method,
                         operation=decision.operation)
            await self._fault(chunk)
            return False
        self._write_server(self._reseal_to_server(
            Chunk(chunk.msg_type, chunk.chunk_type, self._channel_id,
                  b"", chunk.sequence_number, chunk.request_id, body)))
        await self._server_writer.drain()
        return True

    def _reseal_to_server(self, chunk: Chunk) -> bytes:
        assert self._sec is not None
        return seal_symmetric(self._sec, Chunk(
            chunk.msg_type, chunk.chunk_type, self._channel_id,
            struct.pack("<I", self._token), self._next_to_server(),
            chunk.request_id, chunk.body), self._to_server[0])

    def _reseal_to_client(self, chunk: Chunk, body: bytes) -> bytes:
        assert self._sec is not None
        return seal_symmetric(self._sec, Chunk(
            chunk.msg_type, chunk.chunk_type, self._channel_id,
            struct.pack("<I", self._token), self._next_to_client(),
            chunk.request_id, body), self._to_client[0])

    async def _relay_responses(self) -> None:
        """The server's side of the connection: every chunk opened with the
        upstream channel's keys and resealed with the downstream's. An open
        response is handed to the request loop, which is what asked for it."""
        try:
            while True:
                data = await self._frame(self._server)
                if data is None:
                    return
                kind = data[:3]
                if kind == b"OPN":
                    await self._server_opn.put(data)
                    continue
                if kind in (b"ACK", b"ERR"):
                    self._write_client(data)
                    await self._client_writer.drain()
                    continue
                chunk = self._open_chunk(data, self._from_server)
                if not self._increases(self._peer_seq_server, chunk.sequence_number):
                    self._refuse("a response chunk out of sequence")
                    return
                self._peer_seq_server = chunk.sequence_number
                body = (self._splice_response(chunk.body)
                        if chunk.chunk_type == b"F" else chunk.body)
                self._write_client(self._reseal_to_client(chunk, body))
                await self._client_writer.drain()
        except (FramingError, ChunkError, uab.BodyError) as exc:
            self._refuse(f"the server's answer could not be relayed: {exc}")
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            _close(self._client_writer)

    async def _fault(self, chunk: Chunk) -> None:
        """A service fault on the refused request's own id, so the client gets
        ``BadUserAccessDenied`` where it awaits its answer."""
        if self._sec is None or not self._to_client:
            return
        handle = 0
        try:
            handle = uab.request_handle(chunk.body, uab.skip_node_id(chunk.body, 0))
        except uab.BodyError:
            pass
        body = (_four_byte_node_id(_SERVICE_FAULT) + _ua_time()
                + struct.pack("<II", handle, _BAD_USER_ACCESS_DENIED)
                + b"\x00"                      # no diagnostic info
                + struct.pack("<i", -1)        # no string table
                + b"\x00\x00\x00")             # no additional header
        try:
            self._write_client(seal_symmetric(self._sec, Chunk(
                b"MSG", b"F", self._channel_id, struct.pack("<I", self._token),
                self._next_to_client(), chunk.request_id, body),
                self._to_client[0]))
            await self._client_writer.drain()
        except (ConnectionError, OSError):
            pass

    # -- the session's signatures --------------------------------------------

    def _splice_request(self, decision: L7Decision, body: bytes) -> bytes:
        if decision.operation == "create_session":
            return self._splice_create_session(body)
        if decision.operation == "activate_session":
            return self._splice_activate_session(body)
        return body

    def _splice_create_session(self, body: bytes) -> bytes:
        """The client's own certificate replaced by the proxy's: a compliant
        server checks that this field matches the certificate the channel was
        opened with, and that certificate is the proxy's."""
        at = self._service_is(body, _CREATE_SESSION_REQUEST, "create session")
        at = uab.skip_request_header(body, at)
        at = uab.skip_application_description(body, at)
        at = uab.skip_bytes(body, at)                  # server uri
        at = uab.skip_bytes(body, at)                  # endpoint url
        at = uab.skip_bytes(body, at)                  # session name
        self._client_nonce, at = uab.read_bytes(body, at)
        cert_at = at
        at = uab.skip_bytes(body, at)                  # client certificate
        splice = uab.Splice(body)
        splice.replace(cert_at, at,
                       uab.encode_bytes(self._identity.certificate_der))
        return splice.apply()

    def _splice_activate_session(self, body: bytes) -> bytes:
        """The client signed the proxy's certificate and the server's nonce;
        the server will verify a signature over ITS certificate and that nonce,
        by the key of the certificate the channel carries — the proxy's. So the
        client's signature is verified here and replaced by the proxy's."""
        assert self._sec is not None
        at = self._service_is(body, _ACTIVATE_SESSION_REQUEST, "activate session")
        at = uab.skip_request_header(body, at)
        sig_at = at
        algorithm, signature, at = uab.signature_data(body, at)
        sig_end = at
        at = uab.skip_signed_software_certificates(body, at)
        at = uab.skip_string_array(body, at)           # locale ids
        token_at = at
        at = uab.skip_extension_object(body, at)       # user identity token
        token_end = at
        if signature is not None:
            theirs = (self._identity.certificate_der + (self._server_nonce or b""))
            if not self._sec.asym_verify(public_key_of(self._client_der), theirs,
                                         signature):
                raise uab.BodyError(
                    "the client's session signature does not verify against the "
                    "certificate its channel was opened with")
        ours = self._sec.asym_sign(
            self._identity.private_key,
            self._server_der + (self._server_nonce or b""))
        splice = uab.Splice(body)
        splice.replace(sig_at, sig_end, uab.encode_signature(algorithm, ours))
        token = self._splice_user_token(body, token_at, token_end)
        if token is not None:
            splice.replace(token_at, token_end, token)
        return splice.apply()

    def _splice_user_token(self, body: bytes, at: int, end: int) -> Optional[bytes]:
        """A user token the proxy has to touch. A password is encrypted to the
        certificate the client believes is the server's — the proxy's — so it
        is opened here and sealed to the real server's. A token the proxy
        cannot re-make is refused by name."""
        kind = numeric_node_id(body, at)
        if kind in (_X509_TOKEN, _ISSUED_TOKEN):
            raise uab.BodyError(
                "an x509 or issued user token cannot cross a terminated channel: "
                "its signature is the user's, over a certificate the proxy "
                "replaced, and only the user could redo it")
        if kind != _USERNAME_TOKEN:
            return None                                # anonymous: nothing to do
        assert self._sec is not None
        inner_at = uab.skip_node_id(body, at)
        if inner_at >= len(body) or body[inner_at] != 0x01:
            raise uab.BodyError("a username token must travel as a byte string")
        token, _after = uab.read_bytes(body, inner_at + 1)
        if token is None:
            raise uab.BodyError("a username token with no body")
        pos = uab.skip_bytes(token, 0)                 # policy id
        pos = uab.skip_bytes(token, pos)               # user name
        pw_at = pos
        password, pos = uab.read_bytes(token, pos)
        pw_end = pos
        algorithm, pos = uab.read_bytes(token, pos)
        if not password or not algorithm:
            return None                                # a channel-encrypted password
        oaep256 = algorithm == _OAEP_SHA256
        if algorithm not in (_OAEP_SHA1, _OAEP_SHA256):
            raise uab.BodyError(
                f"a password encrypted under {algorithm.decode('ascii', 'replace')} "
                "is not re-encrypted by the proxy")
        sec = dataclasses.replace(self._sec, oaep_sha256=oaep256)
        block = self._identity.private_key.key_size // 8
        if len(password) % block:
            raise uab.BodyError("an encrypted password is not a whole number of "
                                "RSA blocks")
        plain = b"".join(sec.asym_decrypt(self._identity.private_key,
                                          password[i:i + block])
                         for i in range(0, len(password), block))
        server_key = public_key_of(self._server_der)
        out = sec.asym_plaintext_block(server_key)
        sealed = b"".join(sec.asym_encrypt(server_key, plain[i:i + out])
                          for i in range(0, len(plain), out))
        spliced = uab.Splice(token)
        spliced.replace(pw_at, pw_end, uab.encode_bytes(sealed))
        return (body[at:inner_at] + b"\x01"
                + uab.encode_bytes(spliced.apply()))

    def _splice_response(self, body: bytes) -> bytes:
        """The server's answers. Only a create-session response is touched: its
        certificate and signature are what bind the session to a channel the
        client does not have."""
        service = numeric_node_id(body, 0)
        if service == _ACTIVATE_SESSION_RESPONSE:
            # Every activation issues a new server nonce, and the next one is
            # signed over it: read it as it passes, change nothing.
            at = uab.skip_response_header(body, uab.skip_node_id(body, 0))
            self._server_nonce = uab.read_bytes(body, at)[0]
            return body
        if service != _CREATE_SESSION_RESPONSE:
            return body
        assert self._sec is not None
        at = uab.skip_node_id(body, 0)
        at = uab.skip_response_header(body, at)
        at = uab.skip_node_id(body, at)                # session id
        at = uab.skip_node_id(body, at)                # authentication token
        at = uab.skip(body, at, 8, "a session timeout")
        server_nonce, at = uab.read_bytes(body, at)
        cert_at = at
        _server_cert, at = uab.read_bytes(body, at)
        cert_end = at
        splice = uab.Splice(body)
        ours = uab.encode_bytes(self._identity.certificate_der)
        splice.replace(cert_at, cert_end, ours)
        count, at = uab.array_count(body, at)
        for _ in range(count):
            ep_cert_at, ep_cert_end, at = uab.endpoint_description(body, at)
            splice.replace(ep_cert_at, ep_cert_end, ours)
        at = uab.skip_signed_software_certificates(body, at)
        sig_at = at
        algorithm, signature, at = uab.signature_data(body, at)
        if signature is not None:
            signed = self._identity.certificate_der + (self._client_nonce or b"")
            if not self._sec.asym_verify(public_key_of(self._server_der), signed,
                                         signature):
                raise uab.BodyError(
                    "the server's session signature does not verify against the "
                    "certificate it opened the channel with")
            splice.replace(sig_at, at, uab.encode_signature(
                algorithm, self._sec.asym_sign(
                    self._identity.private_key,
                    self._client_der + (self._client_nonce or b""))))
        self._server_nonce = server_nonce
        return splice.apply()
