"""The stream proxy's networking loop (asyncio) — it enforces the L7 engine's
decisions on real sockets.

The eBPF L3/L4 boundary is what makes this the ONLY egress path a sandbox has
(the bypass lock, wired in the backend): the allow-list permits the workload to
reach the proxy and nothing else, so a workload cannot skip it. This loop is what
enforces the *semantics* once traffic arrives: accept a connection, resolve the
real destination (the Host header / TLS SNI, and the port the workload dialled),
and decide with :func:`nazelo.l7_proxy.enforce` — **once per request**, not once
per connection.

**Every request is decided.** A connection carries as many requests as the
client likes — HTTP keep-alive and pipelining, one Modbus frame after another.
Deciding only the first request and relaying the rest unread would let an
allowed ``GET`` open the way for a forbidden ``DELETE`` on the same socket, so
the client→upstream direction is framed: each HTTP request
(head, then exactly ``Content-Length`` body bytes) and each OT frame (MBAP,
TPKT, MQTT fixed header) is read whole, decided, and only then forwarded.
Framing the proxy cannot bound — ``Transfer-Encoding``, a connection upgrade,
two ``Content-Length`` headers — is refused, never forwarded on trust.

**The destination is the signed one.** A policy names a port and the addresses
its host resolved to when the run was approved. The proxy connects to one of
those addresses, on that port, and to nothing a request names for itself: a
``Host: api.example.com:22`` on an allowed host is a different destination,
and a name that resolves somewhere new mid-run is not followed.

TLS to a host whose policy says ``terminate`` is decrypted when the proxy holds
a terminator (the run's own CA, which the sandbox trusts): its requests are then
framed and decided like any other HTTP, and re-encrypted to the real host, whose
certificate is checked against the name the contract signed. Without a
terminator such a host is refused, never relayed as ciphertext.

An OPC UA channel whose policy says ``opcua_terminate`` is terminated the same
way, by an ``OpcUaTerminator`` the caller passes: the proxy holds a channel to
each side with keys of its own, so each request is decided on the service it
carries instead of being relayed unseen. Without a terminator, or without the
server's certificate, such a target is refused rather than relayed.

TLS without termination is the one stream that cannot be framed: after the
ClientHello the bytes are ciphertext. The host is decided on the SNI and the
rest relayed under the payload cap, as the decision already says
(``observation=unavailable``).

Fail-closed: a connection whose destination cannot be resolved, or whose bytes
the engine refuses, is dropped — never blindly forwarded.
"""

from __future__ import annotations

import asyncio
import dataclasses
import ssl
from typing import Awaitable, Callable, Optional, Tuple

from .l7_proxy import (
    OT_PROTOCOLS,
    OT_SESSIONS,
    Action,
    HostPolicy,
    L7Decision,
    TlsMode,
    enforce,
    parse_http_request,
    parse_tls_sni,
    sniff,
)

#: ``(first_bytes, listener_port) -> (host, port)`` or ``None``.
DestResolver = Callable[[bytes, int], Optional[Tuple[str, int]]]
DecisionSink = Callable[[L7Decision, str, int], None]
#: ``(host, port) -> HostPolicy``.
PolicyLookup = Callable[[str, int], HostPolicy]


def default_dest_from_first_bytes(
    first: bytes, listener_port: Optional[int] = None
) -> Optional[Tuple[str, int]]:
    """Resolve the intended destination from the opening bytes: the HTTP Host
    header (default port 80) or the TLS SNI (default port 443). ``None`` when it
    cannot be determined — the caller then fail-closes."""
    kind = sniff(first)
    if kind == "http":
        try:
            _m, _p, headers, _cl = parse_http_request(first)
        except ValueError:
            return None
        return _host_header_dest(headers.get("host"), 80)
    if kind == "tls":
        sni = parse_tls_sni(first)
        if sni:
            return (sni.lower(), 443)
    return None


def _host_header_dest(hostval: Optional[str], default_port: int):
    if not hostval:
        return None
    if ":" in hostval:
        h, _, p = hostval.rpartition(":")
        try:
            return (h.lower(), int(p))
        except ValueError:
            return None
    return (hostval.lower(), default_port)


def _explicit_port(first: bytes) -> Optional[int]:
    """The port an HTTP Host header spells out, if it spells one. TLS carries
    none: SNI is a name only."""
    if sniff(first) != "http":
        return None
    try:
        _m, _p, headers, _cl = parse_http_request(first)
    except ValueError:
        return None
    dest = _host_header_dest(headers.get("host"), -1)
    return None if dest is None or dest[1] == -1 else dest[1]


class FramingError(ValueError):
    """Bytes the proxy cannot split into requests it can decide one by one."""


class IdleTimeout(FramingError):
    """A client that went quiet in the middle of a request."""


class _Stream:
    """A client stream with a look-ahead buffer, so the proxy can read exactly
    one request (or frame) and leave the next one for its own decision.

    *idle_timeout* bounds every wait for the client's next bytes once the
    opening has been decided. Without it a client could hold a connection —
    and the upstream it opened — for ever, one byte of a request head at a
    time (the opening alone was bounded). Quiet inside a request (a head or a
    body begun) is :class:`IdleTimeout`; quiet between requests is a clean end
    of the client's side, so the answers still on their way reach it."""

    def __init__(self, reader: asyncio.StreamReader, first: bytes,
                 idle_timeout: Optional[float] = None):
        self._reader = reader
        self._buf = bytearray(first)
        self._idle = idle_timeout

    async def _fill(self, *, inside: bool = False) -> bool:
        if self._idle is None:
            data = await self._reader.read(65536)
        else:
            try:
                data = await asyncio.wait_for(self._reader.read(65536), self._idle)
            except asyncio.TimeoutError:
                if inside or self._buf:
                    raise IdleTimeout(
                        f"client idle for {self._idle:g}s inside a request") from None
                return False
        if not data:
            return False
        self._buf += data
        return True

    async def at_eof(self) -> bool:
        return not self._buf and not await self._fill()

    async def read_until(self, sep: bytes, cap: int) -> Optional[bytes]:
        """Bytes up to and including *sep*. ``None`` on a clean EOF before any
        byte; :class:`FramingError` past *cap* or on EOF mid-way."""
        while True:
            i = self._buf.find(sep)
            if i >= 0:
                out = bytes(self._buf[:i + len(sep)])
                del self._buf[:i + len(sep)]
                return out
            if len(self._buf) > cap:
                raise FramingError(f"request head exceeds {cap} bytes")
            if not await self._fill():
                if not self._buf:
                    return None
                raise FramingError("connection closed inside a request head")

    async def peek(self, n: int) -> bytes:
        while len(self._buf) < n and await self._fill():
            pass
        return bytes(self._buf[:n])

    async def read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            if not await self._fill(inside=True):
                raise FramingError("connection closed inside a request body")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def read_some(self) -> bytes:
        if not self._buf and not await self._fill():
            return b""
        out = bytes(self._buf)
        self._buf.clear()
        return out


# --- HTTP request framing ----------------------------------------------------


def _frame_http_head(head: bytes) -> int:
    """The body length the head declares, after refusing every framing the
    proxy cannot bound. A request whose length is not ``Content-Length`` (or
    nothing) cannot be split from the next one, and the next one would then be
    relayed undecided."""
    lines = head.split(b"\r\n")
    names = [ln.partition(b":")[0].strip().lower() for ln in lines[1:] if b":" in ln]
    if b"transfer-encoding" in names:
        raise FramingError("unsupported framing: Transfer-Encoding")
    if names.count(b"content-length") > 1:
        raise FramingError("unsupported framing: more than one Content-Length")
    if names.count(b"host") > 1:
        raise FramingError("unsupported framing: more than one Host")
    if b"upgrade" in names:
        raise FramingError("unsupported framing: connection upgrade")
    try:
        method, _path, _headers, content_length = parse_http_request(head)
    except ValueError as exc:
        raise FramingError(f"unparseable http request: {exc}") from exc
    if method == "CONNECT":
        raise FramingError("unsupported framing: CONNECT tunnel")
    if content_length is not None and content_length < 0:
        raise FramingError("negative Content-Length")
    return content_length or 0


async def relay_http_requests(
    stream: _Stream,
    *,
    host: str,
    port: int,
    policy: HostPolicy,
    decide: Callable[[bytes], L7Decision],
    on_decision: DecisionSink,
    open_upstream: Callable[[], Awaitable[Tuple[asyncio.StreamReader,
                                                 asyncio.StreamWriter]]],
    client_writer: asyncio.StreamWriter,
    read_cap: int,
    default_port: int,
) -> None:
    """Relay HTTP requests one at a time, each decided before a byte of it is
    forwarded. Stops — and closes — at the first refused request.

    ``decide`` sees the request head plus as much of the body as fits in
    *read_cap* (the window the body rules need); the rest of the body is then
    streamed, and it is exactly the declared length, so the size the decision
    accepted is the size that crosses.
    """
    up_w: Optional[asyncio.StreamWriter] = None
    responses: Optional[asyncio.Task] = None
    finished = False  # the client ended cleanly: let the last answers through
    try:
        while True:
            try:
                head = await stream.read_until(b"\r\n\r\n", read_cap)
                if head is None:
                    finished = True
                    return
                body_len = _frame_http_head(head)
                _m, _p, headers, _cl = parse_http_request(head)
                # One connection, one destination: the upstream is already
                # chosen, so a request naming another host or port would reach
                # it under a decision taken for somebody else.
                named = _host_header_dest(headers.get("host"), default_port)
                if named != (host, port):
                    raise FramingError(
                        f"request names {named[0] if named else 'no host'}"
                        f"{':' + str(named[1]) if named else ''}, the connection "
                        f"is to {host}:{port}")
                window = min(body_len, max(0, read_cap - len(head)))
                prefix = head + await stream.read_exact(window)
            except FramingError as exc:
                on_decision(L7Decision(host, "http", Action.BLOCK, str(exc)), host, port)
                return
            decision = decide(prefix)
            on_decision(decision, host, port)
            if not decision.allowed:
                return
            if up_w is None:
                try:
                    up_r, up_w = await open_upstream()
                except (OSError, asyncio.TimeoutError):
                    on_decision(L7Decision(host, "http", Action.BLOCK,
                                           "upstream connect failed"), host, port)
                    return
                responses = asyncio.ensure_future(_pipe(up_r, client_writer, None))
            up_w.write(prefix)
            remaining = body_len - window
            try:
                while remaining > 0:
                    chunk = await stream.read_exact(min(remaining, 65536))
                    up_w.write(chunk)
                    await up_w.drain()
                    remaining -= len(chunk)
            except FramingError:
                return
            await up_w.drain()
    finally:
        await _end_upstream(up_w, responses, finished)


# --- OT frame lengths ----------------------------------------------------------


async def _mqtt_policy_length(stream: _Stream, total: int) -> int:
    """How many bytes of the next MQTT packet its decision needs: up to the end
    of a PUBLISH's topic, which is what a topic rule reads. 0 for another
    packet type. Bounded by the protocol itself — a topic is at most 65535
    bytes — so this never reads more than 5 + 2 + 65535 bytes ahead."""
    hdr = await stream.peek(5)
    if not hdr or (hdr[0] >> 4) != 3:
        return 0
    hlen = next((i + 1 for i in range(1, min(5, len(hdr))) if not hdr[i] & 0x80), None)
    if hlen is None:
        raise FramingError("MQTT remaining length longer than 4 bytes")
    tl = await stream.peek(hlen + 2)
    if len(tl) < hlen + 2:
        raise FramingError("connection closed inside an MQTT PUBLISH header")
    needed = hlen + 2 + ((tl[hlen] << 8) | tl[hlen + 1])
    if needed > total:
        raise FramingError("MQTT topic longer than its packet")
    return needed


#: The largest OPC UA chunk relayed. Clients and servers negotiate their buffer
#: sizes in the hello; this bounds what the proxy accepts whatever they agree.
_OPCUA_MAX_CHUNK = 16 * 1024 * 1024

#: EtherNet/IP encapsulation header, and the largest frame relayed (the spec
#: caps the data part at 65511, so 24 + that, rounded).
_ENIP_HEADER = 24
_ENIP_MAX = _ENIP_HEADER + 65535

#: The SLMP request data length field is 16-bit, so a frame is bounded.
_SLMP_MAX = 13 + 65535

#: FINS/TCP length is 32-bit; bound what the proxy will buffer for one frame.
_FINS_MAX = 8 + (1 << 20)

#: AMS/TCP length is 32-bit; bound what the proxy buffers for one frame.
_ADS_MAX = 6 + (1 << 20)


async def _ot_frame_length(protocol: str, stream: _Stream) -> Optional[int]:
    """The total length of the next frame, read from its own header. ``None``
    at a clean end of stream; :class:`FramingError` on a header that does not
    hold a frame boundary."""
    if protocol == "modbus":
        hdr = await stream.peek(6)
        if not hdr:
            return None
        if len(hdr) < 6:
            raise FramingError("connection closed inside an MBAP header")
        if hdr[2] != 0 or hdr[3] != 0:
            raise FramingError("not an MBAP PDU boundary (protocol id != 0)")
        length = int.from_bytes(hdr[4:6], "big")
        if not 2 <= length <= 254:
            raise FramingError(f"MBAP length {length} outside 2..254")
        return 6 + length
    if protocol == "s7":
        hdr = await stream.peek(4)
        if not hdr:
            return None
        if len(hdr) < 4 or hdr[0] != 0x03:
            raise FramingError("not a TPKT frame boundary")
        length = int.from_bytes(hdr[2:4], "big")
        if length < 7:
            raise FramingError(f"TPKT length {length} too short")
        return length
    if protocol == "mqtt":
        hdr = await stream.peek(5)
        if not hdr:
            return None
        rlen, mult = 0, 1
        for i in range(1, 5):
            if i >= len(hdr):
                raise FramingError("connection closed inside an MQTT header")
            rlen += (hdr[i] & 0x7F) * mult
            mult *= 128
            if not hdr[i] & 0x80:
                return 1 + i + rlen
        raise FramingError("MQTT remaining length longer than 4 bytes")
    if protocol == "enip":
        hdr = await stream.peek(_ENIP_HEADER)
        if not hdr:
            return None
        if len(hdr) < _ENIP_HEADER:
            raise FramingError("connection closed inside an EtherNet/IP header")
        length = int.from_bytes(hdr[2:4], "little")
        if _ENIP_HEADER + length > _ENIP_MAX:
            raise FramingError(f"EtherNet/IP length {length} too large")
        return _ENIP_HEADER + length
    if protocol == "ads":
        hdr = await stream.peek(6)
        if not hdr:
            return None
        if len(hdr) < 6:
            raise FramingError("connection closed inside an AMS/TCP header")
        length = int.from_bytes(hdr[2:6], "little")
        total = 6 + length
        if not 6 <= total <= _ADS_MAX:
            raise FramingError(f"AMS/TCP length {length} out of range")
        return total
    if protocol == "fins":
        hdr = await stream.peek(8)
        if not hdr:
            return None
        if len(hdr) < 8:
            raise FramingError("connection closed inside a FINS/TCP header")
        if hdr[0:4] != b"FINS":
            raise FramingError("not a FINS/TCP frame boundary")
        length = int.from_bytes(hdr[4:8], "big")
        total = 8 + length
        if not 16 <= total <= _FINS_MAX:
            raise FramingError(f"FINS/TCP length {length} out of range")
        return total
    if protocol == "slmp":
        hdr = await stream.peek(15)
        if not hdr:
            return None
        if len(hdr) < 2:
            raise FramingError("connection closed inside an SLMP subheader")
        sub = int.from_bytes(hdr[0:2], "little")
        if sub == 0x0050:            # 3E request: data length at offset 7
            length_at, header = 7, 9
        elif sub == 0x0054:          # 4E request: 4 bytes of serial move it to 11
            length_at, header = 11, 13
        else:
            raise FramingError(f"SLMP subheader {sub:#06x} is not a 3E/4E request")
        if len(hdr) < length_at + 2:
            raise FramingError("connection closed inside an SLMP header")
        data_length = int.from_bytes(hdr[length_at:length_at + 2], "little")
        total = header + data_length
        if not header <= total <= _SLMP_MAX:
            raise FramingError(f"SLMP data length {data_length} out of range")
        return total
    if protocol == "opcua":
        hdr = await stream.peek(8)
        if not hdr:
            return None
        if len(hdr) < 8:
            raise FramingError("connection closed inside an OPC UA message header")
        size = int.from_bytes(hdr[4:8], "little")
        if not 8 <= size <= _OPCUA_MAX_CHUNK:
            raise FramingError(f"OPC UA message size {size} outside 8..{_OPCUA_MAX_CHUNK}")
        return size
    raise FramingError(f"no framing for protocol {protocol!r}")



_METHOD_TOKENS = tuple((m + " ").encode() for m in (
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"))


def _opening_complete(buf: bytes) -> bool:
    """Whether *buf* holds enough to decide on: a whole HTTP request head, a
    whole TLS ClientHello record — or bytes that can be neither, which the
    caller then refuses (or hands to an OT parser) without waiting."""
    if not buf:
        return False
    if buf[0] == 0x16:                       # a TLS record, maybe
        if len(buf) < 5:
            return False
        if buf[1] != 0x03:
            return True                      # not TLS after all: decide now
        return len(buf) >= 5 + int.from_bytes(buf[3:5], "big")
    head = buf[:8]
    if any(t.startswith(head) for t in _METHOD_TOKENS):
        return False                         # a method still arriving
    if any(head.startswith(t) for t in _METHOD_TOKENS):
        return b"\r\n\r\n" in buf
    return True                              # neither: an OT frame, or junk


async def _pipe(src, dst, cap: Optional[int], seen: int = 0) -> None:
    try:
        while True:
            data = await src.read(65536)
            if not data:
                break
            seen += len(data)
            if cap is not None and seen > cap:
                break  # payload cap exceeded — cut the stream
            dst.write(data)
            await dst.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        _close(dst)


async def _end_upstream(up_w, responses, finished: bool) -> None:
    """A client that ended cleanly gets every answer still on its way: the
    upstream is half-closed and read to its end. A refused request ends the
    connection now — nothing more crosses in either direction."""
    if up_w is None:
        return
    # A TLS upstream cannot be half-closed: waiting for it to end would wait
    # for a server that is waiting for the next request. The client has
    # ended, so the connection ends with it.
    if finished and responses is not None and up_w.can_write_eof():
        try:
            up_w.write_eof()
            await responses
        except (ConnectionError, OSError):
            pass
        _close(up_w)
        return
    _close(up_w)
    if responses is not None:
        responses.cancel()


def _close(w) -> None:
    try:
        w.close()
    except (OSError, RuntimeError):
        pass


class L7ProxyServer:
    """A protocol-aware forwarding proxy. ``policy_for(host, port)`` yields the
    :class:`HostPolicy` for a destination; ``on_decision`` seals each decision
    (into the Litatoli chain, in production).

    ``listener_is_destination``: the workload reached this listener because its
    hosts file points every governed name at the proxy, so the port it dialled
    IS the destination port, and a Host header naming another is refused."""

    def __init__(
        self,
        *,
        policy_for: PolicyLookup,
        dest_resolver: DestResolver = default_dest_from_first_bytes,
        on_decision: DecisionSink = lambda d, h, p: None,
        read_cap: int = 65536,
        connect_timeout: float = 10.0,
        opening_timeout: float = 10.0,
        idle_timeout: Optional[float] = 60.0,
        rate_gate: Callable[[str, int], bool] = lambda host, rpm: True,
        listener_is_destination: bool = False,
        terminator=None,
        opcua_terminator=None,
        upstream_ssl: Optional[ssl.SSLContext] = None,
    ):
        self._policy_for = policy_for
        self._dest = dest_resolver
        self._on_decision = on_decision
        self._read_cap = read_cap
        self._connect_timeout = connect_timeout
        self._opening_timeout = opening_timeout
        # After the opening, an HTTP client's silence is bounded too: see
        # _Stream. HTTP only — an OT session (a PLC polled every few minutes)
        # and a TLS passthrough relay are long-lived by design.
        self._idle_timeout = idle_timeout
        # Stateful rate ceiling: given (host, max_rate_per_min) returns False when
        # this request would exceed the contract's rate — the one check the pure
        # per-request `enforce` cannot make.
        self._rate_gate = rate_gate
        self._listener_is_destination = listener_is_destination
        # A `nazelo.l7_tls.TlsTerminator`, or None: a `terminate` host is then
        # refused. `upstream_ssl` verifies the real host; None is the system
        # trust store, which is what a run uses.
        self._terminator = terminator
        # A `nazelo.opcua_terminator.OpcUaTerminator`, or None: a target whose
        # policy asks for a terminated OPC UA channel is then refused.
        self._opcua_terminator = opcua_terminator
        self._upstream_ssl = upstream_ssl
        self._servers: list = []
        self.host = "127.0.0.1"
        self.port: Optional[int] = None

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        server = await asyncio.start_server(self._handle, host, port)
        self._servers.append(server)
        sockname = server.sockets[0].getsockname()
        self.host, self.port = sockname[0], sockname[1]
        return sockname[1]

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
            await server.wait_closed()
        self._servers.clear()

    def _decide(self, data: bytes, host: str, policy: HostPolicy,
                enforcer: Callable[[bytes, HostPolicy], L7Decision] = enforce,
                ) -> L7Decision:
        return self._rate_checked(enforcer(data, policy), host, policy)

    def _rate_checked(self, decision: L7Decision, host: str,
                      policy: HostPolicy) -> L7Decision:
        """The contract's rate ceiling, applied to a decision already taken.
        Checked only when the request would otherwise be allowed, so a request
        already blocked on method/size/schema is not also counted against the
        rate."""
        if decision.allowed and policy.max_rate_per_min:
            if not self._rate_gate(host, policy.max_rate_per_min):
                decision = L7Decision(
                    host, decision.protocol, Action.BLOCK,
                    f"rate exceeded ({policy.max_rate_per_min}/min)",
                    method=decision.method)
        return decision

    async def _opening(self, reader: asyncio.StreamReader) -> tuple[bytes, bool]:
        """The connection's opening bytes, read until they can be decided on.

        A client may send its request head, or its ClientHello, in several
        writes; one ``read()`` returned whatever had arrived, and a Host
        header or an SNI still in flight made a valid connection
        "unresolvable". Bounded by the read cap and by ``opening_timeout``: a
        client that never completes its opening is dropped, not waited on.
        Returns the bytes and whether they are a complete opening.
        """
        buf = b""

        async def fill() -> bytes:
            nonlocal buf
            while len(buf) < self._read_cap and not _opening_complete(buf):
                chunk = await reader.read(self._read_cap - len(buf))
                if not chunk:
                    break
                buf += chunk
            return buf

        try:
            await asyncio.wait_for(fill(), self._opening_timeout)
        except asyncio.TimeoutError:
            pass
        return buf, _opening_complete(buf)

    async def _connect(self, host: str, port: int, policy: HostPolicy,
                       tls: bool = False):
        """Open the upstream on an APPROVED address. A policy with addresses is
        never re-resolved: the name was resolved when the run was approved, and
        a resolver that answers differently now is not followed. With *tls*
        the connection is re-encrypted and the certificate checked against
        *host*: pinning the route must not unpin the identity."""
        if policy.port is not None and not policy.addresses:
            # A signed destination whose name did not resolve when the run was
            # approved: there is no approved address, so there is no upstream.
            raise OSError(f"no approved address for {host}")
        targets = policy.addresses or (host,)
        last: Exception = OSError(f"no address for {host}")
        for addr in targets:
            try:
                if tls:
                    return await asyncio.wait_for(
                        asyncio.open_connection(
                            addr, port,
                            ssl=self._upstream_ssl or ssl.create_default_context(),
                            server_hostname=host),
                        self._connect_timeout)
                return await asyncio.wait_for(
                    asyncio.open_connection(addr, port), self._connect_timeout)
            except (OSError, asyncio.TimeoutError) as exc:
                last = exc
        raise last

    async def _handle(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        try:
            listener_port = writer.get_extra_info("sockname")[1]
            first, complete = await self._opening(reader)
            if not first:
                return
            if not complete:
                self._on_decision(
                    L7Decision("?", sniff(first), Action.BLOCK,
                               "opening incomplete: no whole request head or "
                               "ClientHello within the read cap and timeout"), "?", 0)
                return
            dest = self._dest(first, listener_port)
            if dest and self._listener_is_destination:
                # The port the workload dialled is the destination port. A
                # request may repeat it, never name another.
                named = _explicit_port(first)
                if named is not None and named != listener_port:
                    self._on_decision(
                        L7Decision(dest[0], "unknown", Action.BLOCK,
                                   f"request names port {named}, dialled "
                                   f"{listener_port}"), dest[0], named)
                    return
                dest = (dest[0], listener_port)
            if not dest:
                self._on_decision(
                    L7Decision("?", "unknown", Action.BLOCK,
                               "destination not resolvable"), "?", 0)
                return
            host, port = dest
            policy = self._policy_for(host, port)
            stream = _Stream(reader, first)

            async def upstream():
                return await self._connect(host, port, policy)

            kind = "ot" if policy.protocol in OT_PROTOCOLS else sniff(first)
            if kind == "http":
                stream = _Stream(reader, first, idle_timeout=self._idle_timeout)
                await relay_http_requests(
                    stream, host=host, port=port, policy=policy,
                    decide=lambda data: self._decide(data, host, policy),
                    on_decision=self._on_decision, open_upstream=upstream,
                    client_writer=writer, read_cap=self._read_cap,
                    default_port=port if self._listener_is_destination else 80)
            elif kind == "ot":
                await self._relay_frames(stream, host, port, policy, upstream, writer)
            elif (kind == "tls" and policy.tls_mode is TlsMode.TERMINATE
                  and self._terminator is not None):
                await self._relay_terminated(first, host, port, policy, reader, writer)
            else:
                await self._relay_tls(stream, first, host, port, policy, upstream, writer)
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            _close(writer)

    async def _relay_terminated(self, first, host, port, policy, reader, writer):
        """Terminate the client's TLS with a leaf for *host*, then relay its
        requests as HTTP — each one decided on its plaintext — over a TLS
        upstream. A client that does not complete the handshake (one that
        does not trust the run's CA, or pins another key) is refused and the
        refusal sealed: nothing has crossed by then."""
        try:
            plain = await self._terminator.accept(
                host, first, reader, writer, timeout=self._opening_timeout)
        except (ssl.SSLError, ConnectionError, OSError, asyncio.TimeoutError) as exc:
            self._on_decision(
                L7Decision(host, "tls", Action.BLOCK,
                           f"TLS termination failed: {exc.__class__.__name__}"),
                host, port)
            return
        # What crosses now is HTTP: decided as HTTP, under the same contract.
        http_policy = dataclasses.replace(policy, protocol="http")
        try:
            await relay_http_requests(
                _Stream(plain, b"", idle_timeout=self._idle_timeout),
                host=host, port=port, policy=http_policy,
                decide=lambda data: self._decide(data, host, http_policy),
                on_decision=self._on_decision,
                open_upstream=lambda: self._connect(host, port, policy, tls=True),
                client_writer=plain, read_cap=self._read_cap, default_port=port)
        except ssl.SSLError:
            pass
        finally:
            _close(plain)

    async def _relay_frames(self, stream, host, port, policy, upstream, writer):
        """OT: every frame decided on its own, read whole up to the read cap
        (the function code sits in its first bytes; an MQTT topic is read to
        its end whatever its length), the rest of a larger frame streamed —
        exactly the length its header declared."""
        up_w = None
        responses = None
        finished = False
        # An OPC UA channel the contract has terminated is a connection of its
        # own shape — two channels, keys on both sides — so it is handed over
        # whole rather than framed here.
        if policy.protocol == "opcua" and policy.opcua_terminate:
            await self._relay_terminated_opcua(stream, host, port, policy, upstream,
                                               writer)
            return
        # A protocol whose decisions depend on what came before (OPC UA: hello,
        # then a channel, then requests) gets a decider of its own for this
        # connection; the others decide each frame alone.
        session_type = OT_SESSIONS.get(policy.protocol)
        enforcer = enforce
        if session_type is not None:
            session = session_type(policy)
            enforcer = lambda data, _policy: session.decide(data)  # noqa: E731
        try:
            while True:
                try:
                    total = await _ot_frame_length(policy.protocol, stream)
                    if total is None:
                        finished = True
                        return
                    window = min(total, self._read_cap)
                    if policy.protocol == "mqtt":
                        # A topic rule reads the whole topic: the window
                        # reaches its end even past the read cap, so a
                        # forbidden suffix is never forwarded unseen.
                        window = max(window, await _mqtt_policy_length(stream, total))
                    head = await stream.read_exact(window)
                except FramingError as exc:
                    self._on_decision(L7Decision(host, policy.protocol, Action.BLOCK,
                                                 str(exc)), host, port)
                    return
                decision = self._decide(head, host, policy, enforcer)
                self._on_decision(decision, host, port)
                if not decision.allowed:
                    return
                if up_w is None:
                    try:
                        up_r, up_w = await upstream()
                    except (OSError, asyncio.TimeoutError):
                        self._on_decision(L7Decision(host, policy.protocol, Action.BLOCK,
                                                     "upstream connect failed"), host, port)
                        return
                    responses = asyncio.ensure_future(_pipe(up_r, writer, None))
                up_w.write(head)
                remaining = total - window
                while remaining > 0:
                    try:
                        chunk = await stream.read_exact(min(remaining, 65536))
                    except FramingError:
                        return
                    up_w.write(chunk)
                    remaining -= len(chunk)
                await up_w.drain()
        finally:
            await _end_upstream(up_w, responses, finished)

    async def _relay_terminated_opcua(self, stream, host, port, policy, upstream,
                                      writer):
        """Hand the connection to the OPC UA terminator: it holds a channel to
        each side and decides every request on its service. Without a
        terminator the target is refused — a contract that asks for a
        terminated channel is not served by relaying one unseen."""
        from .l7_proxy import OpcUaSession

        if self._opcua_terminator is None:
            self._on_decision(
                L7Decision(host, "opcua", Action.BLOCK,
                           "this contract asks the proxy to terminate the OPC UA "
                           "channel and no terminator is configured"), host, port)
            return
        await self._opcua_terminator.relay(
            stream=stream, host=host, port=port, policy=policy,
            session=OpcUaSession(policy, terminated=True),
            rate_checked=lambda d: self._rate_checked(d, host, policy),
            on_decision=self._on_decision, open_upstream=upstream,
            client_writer=writer)

    async def _relay_tls(self, stream, first, host, port, policy, upstream, writer):
        """Decide on the ClientHello; then the stream is ciphertext, relayed
        under the payload cap (what an un-terminated TLS decision says)."""
        decision = self._decide(first, host, policy)
        self._on_decision(decision, host, port)
        if not decision.allowed:
            return
        try:
            up_r, up_w = await upstream()
        except (OSError, asyncio.TimeoutError):
            self._on_decision(L7Decision(host, decision.protocol, Action.BLOCK,
                                         "upstream connect failed"), host, port)
            return
        up_w.write(await stream.read_some())
        await up_w.drain()
        cap = (None if policy.max_payload_bytes is None
               else policy.max_payload_bytes + 65536)
        await asyncio.gather(
            _pipe(stream._reader, up_w, cap, len(first)),
            _pipe(up_r, writer, None),
        )
