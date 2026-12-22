"""Userspace L7 enforcement engine — the decision core of the stream proxy.

The permit's semantic constraints (method, payload size, purpose, data class) are an
L7 concern the kernel allow-list cannot see — under TLS it cannot even see the
path. The decided direction is a controlled userspace proxy: the eBPF L3/L4
boundary forces all egress through it, and it speaks the protocol and enforces
the contract (see ``nazelo-trust/docs/L7-ENFORCEMENT-CONTRACT.md``).

This module is the **muscle** that proxy calls, and it is a PURE function over
bytes — given the first bytes of a connection and a per-host policy, it decides
allow/block and WHY, and says honestly what it could NOT see (the method under
un-terminated TLS). The networking loop, the eBPF bypass lock and TLS termination
are separate; this decides, and it is testable without a socket.

Fail-closed by construction: a stream it cannot classify to a modelled protocol
is BLOCKED, never passed — the same doctrine as the eBPF non-TCP/UDP SHOT.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from .ot_operations import (
    ADS,
    ADS_HANDLE_GROUPS,
    CIP,
    ENIP,
    FINS,
    MODBUS,
    MODBUS_UMAS_FC,
    MQTT,
    OPCUA,
    S7,
    SLMP,
    UMAS,
    cip_service_name,
)

# HTTP request methods the sniffer recognises (RFC 7231 + PATCH + CONNECT).
_HTTP_METHODS = (
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
)


class TlsMode(str, Enum):
    """How the proxy treats TLS to a host (the hybrid decision, per host)."""

    SNI = "sni"              # host only; method/size sealed UNAVAILABLE under TLS
    TERMINATE = "terminate"  # proxy terminates TLS (injected CA) → full L7
    SDK = "sdk"              # cooperative per-request token from the action SDK


class Action(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


class Observation(str, Enum):
    COMPLETE = "complete"        # the proxy saw and enforced the semantics
    UNAVAILABLE = "unavailable"  # boundary held, but the semantics were unseen


@dataclass(frozen=True)
class HostPolicy:
    """The per-host slice of a contract the proxy enforces. Empty
    ``allowed_methods`` means any method; ``max_payload_bytes=None`` means no
    size cap."""

    host: str
    allowed_methods: Tuple[str, ...] = ()
    max_payload_bytes: Optional[int] = None
    tls_mode: TlsMode = TlsMode.SNI
    protocol: str = "http"
    # Rich-contract semantics beyond method+size (declare-model). ``max_rate_per_min`` is
    # a per-host request ceiling enforced statefully by the proxy manager;
    # ``body_schema`` is a JSON Schema (as a JSON string) the request body must
    # satisfy, checked here in ``enforce_http`` (fail-closed).
    max_rate_per_min: Optional[int] = None
    body_schema: Optional[str] = None
    # Field-level data governance (concrete allow-list): the dotted field paths the
    # request body may carry. A body leaf whose path is not covered by an entry is
    # refused — a classified value the contract never declared cannot cross.
    allowed_fields: Optional[Tuple[str, ...]] = None
    # Data classes this contract must NOT carry (by the data-class catalog): a
    # body field classified as one of these — e.g. `phi` on a public call — is
    # refused. Uses the shipped catalog, overridable via NAZELO_DATA_CLASSES.
    blocked_data_classes: Optional[Tuple[str, ...]] = None
    purpose: Optional[str] = None
    data_class: Optional[str] = None
    # OT protocol policy (Modbus/S7 function codes; MQTT publish topics). The
    # proxy can reassemble a stream to a full PDU before deciding — the eBPF
    # per-packet path could not, which is why OT policing moves here.
    blocked_function_codes: Tuple[int, ...] = ()
    blocked_topics: Tuple[str, ...] = ()
    # OPC UA secure channel. ``security_policies``: the policies a channel may
    # use, by URI or by the name after its ``#`` (empty: any but the two the
    # standard deprecates). ``client_thumbprints`` / ``server_thumbprints``: the
    # SHA-1 of the DER certificates allowed on either side, in hex (empty: any).
    security_policies: Tuple[str, ...] = ()
    client_thumbprints: Tuple[str, ...] = ()
    server_thumbprints: Tuple[str, ...] = ()
    # ``opcua_terminate``: the proxy stands in the middle of the channel with an
    # application certificate of its own and decides each request on its
    # service. False — an encrypted channel is relayed unseen, its requests
    # sealed ``observation: unavailable``.
    opcua_terminate: bool = False
    # The signed destination. ``port`` is the contract's port (its scheme's
    # default when the target names none); ``addresses`` are what the host
    # resolved to when the run was approved, and the proxy connects to those
    # only — a name that resolves elsewhere mid-run is not followed. ``None`` /
    # empty: unspecified, for a policy built by hand (tests, a library caller);
    # the run path always sets both.
    port: Optional[int] = None
    transport: str = "tcp"
    addresses: Tuple[str, ...] = ()


@dataclass(frozen=True)
class L7Decision:
    """One enforcement decision, ready to seal into the Litatoli chain."""

    host: str
    protocol: str
    action: Action
    reason: str
    observation: Observation = Observation.COMPLETE
    method: Optional[str] = None
    payload_bytes: Optional[int] = None
    # For an OT protocol: the operation, named (``read_holding_registers``),
    # which is what a contract's ``allowed_methods`` lists.
    operation: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.action is Action.ALLOW

    def as_dict(self) -> dict:
        return {
            "host": self.host,
            "protocol": self.protocol,
            "action": self.action.value,
            "reason": self.reason,
            "observation": self.observation.value,
            "method": self.method,
            "payload_bytes": self.payload_bytes,
            **({"operation": self.operation} if self.operation else {}),
        }


# --- protocol sniffing -------------------------------------------------------


# A target's SCHEME — not a guess from its port — decides which parser the proxy
# uses. IT and the industrial/OT schemes naZelo governs are here; an unknown
# scheme maps to itself, so the proxy fails closed (no parser -> deny) rather than
# silently assuming HTTP. Extensible: a vertical registers its own via
# register_scheme_protocol().
_SCHEME_PROTOCOL: dict = {
    "http": "http", "https": "tls", "grpc": "tls",
    "modbus": "modbus", "s7": "s7", "mqtt": "mqtt", "mqtts": "mqtt",
    "opc.tcp": "opcua", "coap": "coap", "coaps": "coap",
    "enip": "enip", "slmp": "slmp", "fins": "fins", "ads": "ads",
    "dnp3": "dnp3", "bacnet": "bacnet",
}


def register_scheme_protocol(scheme: str, protocol: str) -> None:
    """Map a target scheme to the proxy parser that enforces it (a vertical adds
    its own schemes here at import; the core stays domain-neutral)."""
    _SCHEME_PROTOCOL[scheme.lower()] = protocol


def protocol_for_scheme(scheme: str) -> str:
    """The proxy protocol for a target scheme. An unknown scheme maps to itself,
    so `enforce` finds no parser and fails closed rather than assuming HTTP."""
    return _SCHEME_PROTOCOL.get((scheme or "").lower(), (scheme or "").lower())


def sniff(first_bytes: bytes) -> str:
    """Classify a connection's opening bytes: ``"http"`` | ``"tls"`` | ``"unknown"``.

    Deliberately strict — anything not recognised is ``"unknown"`` and will be
    denied. A permissive sniffer would be a bypass."""
    if not first_bytes:
        return "unknown"
    # TLS record: content-type 0x16 (handshake), version major 0x03.
    if first_bytes[0] == 0x16 and len(first_bytes) >= 3 and first_bytes[1] == 0x03:
        return "tls"
    # HTTP request line: "<METHOD> ".
    head = first_bytes[:8]
    for m in _HTTP_METHODS:
        token = (m + " ").encode()
        if head.startswith(token):
            return "http"
    return "unknown"


# --- HTTP (cleartext or post-termination plaintext) --------------------------


#: RFC 9110 ``token``: what a method and a header name may be made of.
_TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: An origin-form request target (RFC 9112 3.2.1): an absolute path and an
#: optional query, visible ASCII only.
_ORIGIN_FORM = re.compile(rb"/[\x21-\x7e]*")
_HTTP_VERSION = re.compile(rb"HTTP/1\.[01]")
#: A field value: visible ASCII, obs-text, space and tab — no other control.
_FIELD_VALUE = re.compile(rb"[\t\x20-\x7e\x80-\xff]*")
#: A Content-Length the proxy will act on: digits only, bounded.
_CONTENT_LENGTH = re.compile(rb"[0-9]{1,15}")


def parse_http_request(data: bytes):
    """Return ``(method, path, headers_dict, content_length)`` or raise
    ``ValueError``. Only the request line + headers are needed; the body is
    relayed under the size cap by the networking layer.

    Strict, because the proxy and the upstream must read the same request. A
    lenient reader here was a smuggling channel, shown end to end: a bare LF
    ends a line for most servers but not for a split on CRLF, so
    ``X: a\\nContent-Length: 26`` hid a second request (``DELETE /admin``)
    inside what the proxy took for one allowed ``GET``. The same holds for an
    obs-folded ``Transfer-Encoding``, a ``Content-Length : 5`` the upstream
    may ignore, a ``Content-Length: 1_000`` Python's ``int()`` accepts and a
    server does not, and an absolute-form target naming another host. Each of
    those is refused rather than interpreted.
    """
    header_blob = data.split(b"\r\n\r\n", 1)[0]
    lines = header_blob.split(b"\r\n")
    if len(lines) > 1 and lines[-1] == b"":
        lines.pop()          # a head handed in with one CRLF of its end only
    if not lines or not lines[0]:
        raise ValueError("empty request")
    for line in lines:
        # CRLF is the only line end: a lone LF or CR left inside a line is a
        # line end to some parser downstream, and a header this one never saw.
        if b"\n" in line or b"\r" in line:
            raise ValueError("bare LF or CR in the request head")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not _HTTP_VERSION.fullmatch(parts[2]):
        raise ValueError("malformed request line")
    if not _TOKEN.fullmatch(parts[0]):
        raise ValueError("malformed method")
    method = parts[0].decode("ascii").upper()
    target = parts[1]
    # Origin-form only: the destination is the connection's, never one the
    # request names (absolute-form) or a tunnel (authority-form). `*` is the
    # one asterisk-form, and only for OPTIONS.
    if not (_ORIGIN_FORM.fullmatch(target) or (target == b"*" and method == "OPTIONS")):
        raise ValueError("request target is not in origin form")
    path = target.decode("ascii")
    headers = {}
    content_lengths = []
    for line in lines[1:]:
        if line[:1] in (b" ", b"\t"):
            raise ValueError("obsolete line folding in the request head")
        name, colon, value = line.partition(b":")
        if not colon:
            raise ValueError("header line without a colon")
        # No whitespace in a name, nor between it and its colon: a server that
        # trims it and one that does not read two different headers.
        if not _TOKEN.fullmatch(name):
            raise ValueError("malformed header name")
        if not _FIELD_VALUE.fullmatch(value):
            raise ValueError("control character in a header value")
        key = name.decode("ascii").lower()
        stripped = value.strip(b" \t")
        if key == "content-length":
            content_lengths.append(stripped)
        headers[key] = stripped.decode("ascii", "replace")
    content_length = None
    if content_lengths:
        if len(content_lengths) > 1:
            raise ValueError("more than one Content-Length")
        if not _CONTENT_LENGTH.fullmatch(content_lengths[0]):
            raise ValueError("Content-Length is not a plain decimal number")
        content_length = int(content_lengths[0])
    return method, path, headers, content_length


def _loads_json_strict(body: bytes):
    """Parse a JSON body, refusing a duplicate key at any depth.

    The proxy and the upstream must see the same object. With duplicates,
    Python keeps the LAST value and many servers the FIRST, so
    ``{"name": {"ssn": …}, "name": "bob"}`` passed a field allow-list on
    ``"bob"`` while the server read the object carrying the SSN. Raises
    ``ValueError`` (``json.JSONDecodeError`` for bad JSON)."""
    import json as _json

    def no_duplicates(pairs):
        seen = set()
        for k, _v in pairs:
            if k in seen:
                raise ValueError(f"duplicate JSON key {k!r}")
            seen.add(k)
        return dict(pairs)

    return _json.loads(body.decode("utf-8"), object_pairs_hook=no_duplicates)


def enforce_http(plaintext: bytes, policy: HostPolicy) -> L7Decision:
    """Enforce the contract on a cleartext (or terminated-TLS) HTTP request.

    Fail-closed: an unparseable request is BLOCKED, never relayed."""
    try:
        method, _path, _headers, content_length = parse_http_request(plaintext)
    except ValueError as e:
        return L7Decision(policy.host, "http", Action.BLOCK,
                          f"unparseable http request: {e}")

    if policy.allowed_methods and method not in policy.allowed_methods:
        return L7Decision(policy.host, "http", Action.BLOCK,
                          f"method {method} not in contract", method=method)

    if (policy.max_payload_bytes is not None and content_length is not None
            and content_length > policy.max_payload_bytes):
        return L7Decision(policy.host, "http", Action.BLOCK,
                          f"payload {content_length}B exceeds cap "
                          f"{policy.max_payload_bytes}B",
                          method=method, payload_bytes=content_length)

    # Rich contract: the request body must satisfy the declared JSON Schema.
    # Fail-closed — a missing/unparseable body, or one the schema rejects, is
    # BLOCKED. Only checked when the body appears fully within the read bytes;
    # a declared schema on a streamed body larger than the read cap is refused
    # (we cannot validate what we cannot see, and we never wave it through).
    if policy.body_schema is not None:
        ok, reason = _validate_body_schema(plaintext, content_length, policy.body_schema)
        if not ok:
            return L7Decision(policy.host, "http", Action.BLOCK, reason,
                              method=method, payload_bytes=content_length)

    # Field-level data governance: every field the body carries must be declared.
    if policy.allowed_fields is not None:
        ok, reason = _validate_body_fields(plaintext, content_length,
                                           policy.allowed_fields)
        if not ok:
            return L7Decision(policy.host, "http", Action.BLOCK, reason,
                              method=method, payload_bytes=content_length)

    # Data-class governance: a body field classified as a forbidden class cannot
    # cross (e.g. no PHI on a public-facing contract).
    if policy.blocked_data_classes:
        ok, reason = _validate_data_classes(plaintext, content_length,
                                            policy.blocked_data_classes)
        if not ok:
            return L7Decision(policy.host, "http", Action.BLOCK, reason,
                              method=method, payload_bytes=content_length)

    return L7Decision(policy.host, "http", Action.ALLOW, "within contract",
                      method=method, payload_bytes=content_length)


def _body_leaf_paths(obj, prefix: str = ""):
    """Yield the dotted path of every leaf in a JSON value (list indices are
    collapsed to their parent, so ``items[].sku`` is just ``items.sku``)."""
    if isinstance(obj, dict):
        if not obj:
            yield prefix
        for k, v in obj.items():
            yield from _body_leaf_paths(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        if not obj:
            yield prefix
        for v in obj:
            yield from _body_leaf_paths(v, prefix)
    else:
        yield prefix


def _validate_body_fields(plaintext: bytes, content_length: Optional[int],
                          allowed_fields):
    """Refuse a body that carries a field the contract did not declare. A leaf is
    allowed if its dotted path equals an entry or sits under one (an allowed
    ``patient`` permits ``patient.name``). Fail-closed on a body we cannot read."""
    import json as _json

    sep = plaintext.find(b"\r\n\r\n")
    if sep < 0:
        return False, "field allow-list declared but request headers are incomplete"
    body = plaintext[sep + 4:]
    if content_length is not None and len(body) < content_length:
        return False, "field allow-list declared but body is larger than the read window"
    try:
        instance = _loads_json_strict(body)
    except (_json.JSONDecodeError, UnicodeDecodeError):
        return False, "body does not parse as JSON for the field allow-list"
    except ValueError as exc:            # a duplicate key: two readings of one body
        return False, f"{exc}: refused for the field allow-list"
    allowed = tuple(allowed_fields)
    for path in _body_leaf_paths(instance):
        if not path:
            continue
        if not any(path == a or path.startswith(a + ".") for a in allowed):
            return False, f"undeclared field {path!r} (not in the contract's allow-list)"
    return True, "fields within the allow-list"


def _body_name_value_pairs(obj, key=None):
    """Yield ``(field_name, value)`` for every leaf in a JSON value (the name is
    the nearest key; container leaves carry their own key)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _body_name_value_pairs(v, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _body_name_value_pairs(v, key)
    else:
        yield (key, obj)


def _validate_data_classes(plaintext: bytes, content_length: Optional[int],
                           blocked_classes):
    """Refuse a body carrying a forbidden data class — detected by the field NAME
    or by the VALUE (so a classified value in an innocuously-named field is still
    caught). Fail-closed on a body we cannot read."""
    import json as _json

    from .data_classes import classify_field, classify_value, load_catalog

    sep = plaintext.find(b"\r\n\r\n")
    if sep < 0:
        return False, "data-class rule declared but request headers are incomplete"
    body = plaintext[sep + 4:]
    if content_length is not None and len(body) < content_length:
        return False, "data-class rule declared but body is larger than the read window"
    try:
        instance = _loads_json_strict(body)
    except (_json.JSONDecodeError, UnicodeDecodeError):
        return False, "body does not parse as JSON for the data-class rule"
    except ValueError as exc:            # a duplicate key: two readings of one body
        return False, f"{exc}: refused for the data-class rule"
    blocked = {c.lower() for c in blocked_classes}
    catalog = load_catalog()
    for name, value in _body_name_value_pairs(instance):
        by_name = classify_field(name, catalog) if name else "public"
        if by_name in blocked:
            return False, (f"field {name!r} is data class {by_name!r}, "
                           f"forbidden on this contract")
        by_value = classify_value(value)
        if by_value in blocked:
            return False, (f"field {name!r} carries a {by_value!r} value, "
                           f"forbidden on this contract")
    return True, "no forbidden data class"


def _validate_body_schema(plaintext: bytes, content_length: Optional[int],
                          schema_json: str):
    """Validate the HTTP request body against a JSON Schema. Returns
    ``(ok, reason)``; fail-closed on anything it cannot fully verify."""
    import json as _json

    sep = plaintext.find(b"\r\n\r\n")
    if sep < 0:
        return False, "body schema declared but request headers are incomplete"
    body = plaintext[sep + 4:]
    if content_length is not None and len(body) < content_length:
        return False, "body schema declared but body is larger than the read window"
    try:
        import jsonschema
        instance = _loads_json_strict(body)
        schema = _json.loads(schema_json)
        jsonschema.validate(instance, schema)
    except ImportError:
        return False, "body schema declared but the validator is unavailable"
    except (_json.JSONDecodeError, UnicodeDecodeError):
        return False, "body does not parse as JSON for the declared schema"
    except ValueError as exc:            # a duplicate key: two readings of one body
        return False, f"{exc}: refused for the declared schema"
    except Exception as exc:  # noqa: BLE001 — jsonschema.ValidationError et al.
        return False, f"body violates the declared schema ({type(exc).__name__})"
    return True, "within schema"


# --- TLS (SNI extraction; method/size only after termination) ----------------


def parse_tls_sni(data: bytes) -> Optional[str]:
    """Extract the SNI host from a TLS ClientHello, or ``None`` if absent/short.

    A minimal, bounds-checked walk — never raises on truncated input (returns
    ``None``), because a proxy must not crash on a hostile first packet."""
    try:
        # TLSPlaintext: type(1) version(2) length(2) then Handshake.
        if len(data) < 43 or data[0] != 0x16:
            return None
        # Handshake: msg_type(1)=0x01 ClientHello, length(3), version(2), random(32).
        if data[5] != 0x01:
            return None
        pos = 43  # skip to session_id length
        sid_len = data[pos]
        pos += 1 + sid_len
        cs_len = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2 + cs_len
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data):
            return None
        ext_total = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            etype = int.from_bytes(data[pos:pos + 2], "big")
            elen = int.from_bytes(data[pos + 2:pos + 4], "big")
            pos += 4
            if etype == 0x0000:  # server_name
                # server_name_list(2) then name_type(1)=0 host_name len(2) host.
                if pos + 5 > len(data):
                    return None
                name_len = int.from_bytes(data[pos + 3:pos + 5], "big")
                host = data[pos + 5:pos + 5 + name_len]
                return host.decode("ascii", "replace") or None
            pos += elen
    except (IndexError, ValueError):
        return None
    return None


def enforce_tls(first_bytes: bytes, policy: HostPolicy) -> L7Decision:
    """Decide on a TLS connection under the host's mode.

    ``SNI``: the host is already enforced at L4; the method/size the contract
    names are UNSEEABLE without termination, so the decision is sealed with
    ``observation=unavailable`` — never presented as if the semantics were
    enforced. ``TERMINATE``: the caller decrypts and re-enters via
    :func:`enforce_http`; reaching here with ciphertext means termination is not
    yet wired, which is fail-closed BLOCK, not a silent pass."""
    sni = parse_tls_sni(first_bytes)
    host = sni or policy.host
    # The proxy is the host-enforcement point, NOT the L4 layer: under the
    # in-sandbox bypass lock the eBPF allow-list is the proxy address ALONE, so
    # every host — allowed or not — reaches the proxy, and the proxy MUST refuse a
    # host the policy does not admit. A deny-all policy (no method permitted,
    # e.g. an unlisted host) admits no connection either, TLS included: there is
    # no method it could be using that the contract allows. Blocking here is what
    # stops an unlisted host from riding the one open path out.
    if "__none__" in policy.allowed_methods:
        return L7Decision(host, "tls", Action.BLOCK,
                          "host not in the L7 allow-list")
    if policy.tls_mode is TlsMode.SNI:
        return L7Decision(host, "tls", Action.ALLOW,
                          "host enforced at the proxy; method/size unseeable "
                          "under TLS without termination",
                          observation=Observation.UNAVAILABLE)
    if policy.tls_mode is TlsMode.TERMINATE:
        # The plaintext path is enforce_http after the proxy terminates TLS.
        # Ciphertext here means the terminator did not run — deny, do not pass.
        return L7Decision(host, "tls", Action.BLOCK,
                          "TLS termination required but not applied")
    # SDK mode: without a validated token the request is not admitted.
    return L7Decision(host, "tls", Action.BLOCK,
                      "SDK mode: no validated action token on this connection")


# --- OT protocols (moved off per-packet eBPF; the proxy reassembles) ---------


def _operation_refused(policy: HostPolicy, protocol: str, vocabulary, name: str,
                       method: str) -> Optional[L7Decision]:
    """The refusal of an operation the contract does not list, or ``None``."""
    if vocabulary.permits(policy.allowed_methods, name):
        return None
    return L7Decision(policy.host, protocol, Action.BLOCK,
                      f"operation {name} is not in the contract", method=method,
                      operation=name)


def enforce_modbus(data: bytes, policy: HostPolicy) -> L7Decision:
    """Modbus/TCP: the function code must be one the contract lists, and none
    it blocks. MBAP header is ``[txn(2)][proto(2)=0][len(2)][unit(1)][fc(1)]``
    — fail-closed on anything that is not a clean MBAP PDU boundary (a
    split/pipelined segment)."""
    if len(data) < 8:
        return L7Decision(policy.host, "modbus", Action.BLOCK,
                          "too short to hold MBAP + function code")
    if data[2] != 0 or data[3] != 0:
        return L7Decision(policy.host, "modbus", Action.BLOCK,
                          "not an MBAP PDU boundary (protocol id != 0)")
    fc = data[7]
    name, method = MODBUS.name_of(fc), f"fc={fc}"
    if fc in policy.blocked_function_codes:
        return L7Decision(policy.host, "modbus", Action.BLOCK,
                          f"blocked function code {fc}", method=method, operation=name)
    if fc == MODBUS_UMAS_FC:
        return _enforce_umas(data, policy)
    refused = _operation_refused(policy, "modbus", MODBUS, name, method)
    if refused is not None:
        return refused
    return L7Decision(policy.host, "modbus", Action.ALLOW, "allowed function code",
                      method=method, operation=name)


def _enforce_umas(data: bytes, policy: HostPolicy) -> L7Decision:
    """Schneider UMAS, in Modbus function 90: ``[fc=90][session][umas fc]``.
    Decided on the UMAS function, never on function 90 alone — allowing the
    carrier would allow stopping the PLC and downloading a program to it. A
    request too short to carry its UMAS function is refused."""
    if len(data) < 10:
        return L7Decision(policy.host, "modbus", Action.BLOCK,
                          "function 90 too short to hold a UMAS function",
                          method=f"fc={MODBUS_UMAS_FC}", operation="umas")
    code = data[9]
    name, method = UMAS.name_of(code), f"fc={MODBUS_UMAS_FC} umas={code:#04x}"
    if not MODBUS.permits_carried(policy.allowed_methods, name):
        return L7Decision(policy.host, "modbus", Action.BLOCK,
                          f"operation {name} is not in the contract", method=method,
                          operation=name)
    return L7Decision(policy.host, "modbus", Action.ALLOW, "allowed UMAS function",
                      method=method, operation=name)


#: S7 header roles (ROSCTR) a client sends: a job, or a userdata request.
_S7_JOB, _S7_USERDATA = 0x01, 0x07


def enforce_s7(data: bytes, policy: HostPolicy) -> L7Decision:
    """S7comm over TPKT/COTP. A COTP connection request opens the transport
    and is implicit. A data transfer must carry an S7 header (``0x32``): a job
    is decided on its function byte, a userdata request as the ``userdata``
    operation. Anything else is fail-closed.

    The S7 header does not sit at a fixed offset: COTP frames itself with a
    length byte (LI) at ``data[4]``, so the S7 PDU starts at ``5 + LI`` (7 for
    the usual 3-byte data header, more for a longer one). Reading the offset
    rather than assuming it is what lets the proxy police a device whose COTP
    header is not the common length."""
    if len(data) < 6 or data[0] != 0x03:  # TPKT version 3
        return L7Decision(policy.host, "s7", Action.BLOCK,
                          "not a TPKT/COTP/S7 PDU boundary")
    cotp_type = data[5] & 0xF0
    if cotp_type == 0xE0:  # COTP connection request
        return L7Decision(policy.host, "s7", Action.ALLOW, "COTP connection request",
                          method="cotp=cr", operation="cotp_connect")
    s7_off = 5 + data[4]                       # 4 = TPKT header, data[4] = COTP LI
    if cotp_type != 0xF0 or s7_off >= len(data) or data[s7_off] != 0x32:
        return L7Decision(policy.host, "s7", Action.BLOCK,
                          "not a COTP data transfer carrying an S7 header")
    if s7_off + 1 >= len(data):
        return L7Decision(policy.host, "s7", Action.BLOCK, "S7 header truncated")
    rosctr = data[s7_off + 1]
    if rosctr == _S7_USERDATA:
        name, method = "userdata", "rosctr=7"
        refused = _operation_refused(policy, "s7", S7, name, method)
        if refused is not None:
            return refused
        return L7Decision(policy.host, "s7", Action.ALLOW, "allowed S7 userdata",
                          method=method, operation=name)
    fc_off = s7_off + 10
    if rosctr != _S7_JOB or fc_off >= len(data):
        return L7Decision(policy.host, "s7", Action.BLOCK,
                          f"S7 PDU role {rosctr} is not a job or userdata request")
    fc = data[fc_off]
    name, method = S7.name_of(fc), f"fc={fc}"
    if fc in policy.blocked_function_codes:
        return L7Decision(policy.host, "s7", Action.BLOCK,
                          f"blocked S7 function {fc}", method=method, operation=name)
    refused = _operation_refused(policy, "s7", S7, name, method)
    if refused is not None:
        return refused
    return L7Decision(policy.host, "s7", Action.ALLOW, "allowed S7 function",
                      method=method, operation=name)


def _mqtt_topic_matches(pattern: str, topic: str) -> bool:
    """MQTT topic match with ``#`` (multi-level suffix) and ``+`` (single level)."""
    p, t = pattern.split("/"), topic.split("/")
    for i, seg in enumerate(p):
        if seg == "#":
            return True
        if i >= len(t):
            return False
        if seg != "+" and seg != t[i]:
            return False
    return len(p) == len(t)


def enforce_mqtt(data: bytes, policy: HostPolicy) -> L7Decision:
    """MQTT: block a PUBLISH to a forbidden topic. Non-PUBLISH control packets
    carry no topic and are allowed; a truncated PUBLISH is fail-closed.

    The decision is made on the WHOLE topic or not at all: a PUBLISH whose
    topic does not end inside *data* is refused, because the part not seen is
    where a forbidden suffix would be (``plant/ok/…/valve/set`` read as
    ``plant/ok/``)."""
    if len(data) < 2:
        return L7Decision(policy.host, "mqtt", Action.BLOCK, "too short for MQTT")
    packet_type = data[0] >> 4
    name = MQTT.name_of(packet_type)
    refused = _operation_refused(policy, "mqtt", MQTT, name, f"type={packet_type}")
    if refused is not None:
        return refused
    if packet_type != 3:  # PUBLISH
        return L7Decision(policy.host, "mqtt", Action.ALLOW,
                          "non-publish control packet", method=f"type={packet_type}",
                          operation=name)
    pos, mult, rlen = 1, 1, 0
    while True:
        if pos >= len(data) or pos > 4:
            return L7Decision(policy.host, "mqtt", Action.BLOCK,
                              "malformed MQTT remaining length")
        b = data[pos]
        rlen += (b & 0x7F) * mult
        mult *= 128
        pos += 1
        if not (b & 0x80):
            break
    if pos + 2 > len(data):
        return L7Decision(policy.host, "mqtt", Action.BLOCK, "truncated MQTT publish")
    tlen = (data[pos] << 8) | data[pos + 1]
    if 2 + tlen > rlen:
        return L7Decision(policy.host, "mqtt", Action.BLOCK,
                          "MQTT topic longer than its packet")
    pos += 2
    if pos + tlen > len(data):
        return L7Decision(policy.host, "mqtt", Action.BLOCK,
                          "MQTT topic not wholly inside the bytes decided on")
    try:
        topic = data[pos:pos + tlen].decode("utf-8")
    except UnicodeDecodeError:
        # A replacement character would let a malformed byte stand in for a
        # topic level, and the match be made on something the broker reads
        # otherwise. MQTT topics are UTF-8 by the specification.
        return L7Decision(policy.host, "mqtt", Action.BLOCK, "MQTT topic is not UTF-8")
    for pat in policy.blocked_topics:
        if _mqtt_topic_matches(pat, topic):
            return L7Decision(policy.host, "mqtt", Action.BLOCK,
                              f"blocked topic {topic}", method=topic, operation=name)
    return L7Decision(policy.host, "mqtt", Action.ALLOW, "allowed topic", method=topic,
                      operation=name)


#: The one security policy whose requests the proxy can read. Under any other,
#: the requests are encrypted: the channel is decided on what its opening shows
#: in clear — policy and certificates — and each request is relayed unseen.
OPCUA_POLICY_NONE = "http://opcfoundation.org/UA/SecurityPolicy#None"

#: Deprecated by the standard (SHA-1 signatures, PKCS#1 v1.5): refused unless a
#: contract names one.
OPCUA_DEPRECATED_POLICIES = frozenset({"Basic128Rsa15", "Basic256"})

#: What a channel in ``SecurityPolicy None`` may carry when the contract named
#: other policies: the services a client has to call BEFORE it can secure
#: anything. It does not hold the server's certificate yet, so there is no
#: encrypted channel to ask on — the standard has it ask in clear (OPC 10000-4,
#: 5.4). Refusing that channel outright makes every client that configures
#: itself the standard way unusable behind the proxy; allowing anything on it
#: would undo the policy the contract named. So: these, and nothing else.
OPCUA_DISCOVERY_SERVICES = frozenset({"find_servers", "get_endpoints",
                                      "find_servers_on_network"})

#: Message types a client sends. ACK, ERR and RHE (reverse hello) are the
#: server's, and from a client they are refused.
_OPCUA_CLIENT_TYPES = (b"HEL", b"OPN", b"MSG", b"CLO")


class OpcUaSession:
    """One OPC UA connection, decided chunk by chunk (OPC 10000-6, UA TCP and
    UA Secure Conversation).

    A connection is a sequence the proxy must follow, which is why this holds
    state where the other enforcers hold none: ``HEL`` first and once, then
    ``OPN`` before any ``MSG``. A request is decided on its first chunk, by the
    service its body opens with; the chunks after it, under the same request
    id, follow that decision.

    The channel itself is decided on what its opening shows in clear (the
    security policy and the two certificates). What happens to the requests
    then depends on the policy: in ``SecurityPolicy None`` the bodies are read
    as they travel; on an encrypted channel the bodies are inside the
    ciphertext, so either the terminator hands them here decrypted
    (``terminated``) or each request is sealed ``observation: unavailable``. A
    decision is never taken on trust."""

    def __init__(self, policy: HostPolicy, terminated: bool = False):
        self._policy = policy
        #: Whether the proxy holds the channel's keys (``opcua_terminate``): its
        #: requests are then decided on their service like a clear channel's,
        #: instead of being relayed unseen.
        self._terminated = terminated
        self._hello = False
        self._channel = False
        #: The policy and client certificate the channel opened with; a renewal
        #: must keep both.
        self._opened: Optional[tuple] = None
        #: Whether this channel is a clear one the contract did not name, open
        #: for the discovery services alone (:data:`OPCUA_DISCOVERY_SERVICES`).
        self._discovery_only = False
        #: request id -> its decision, for a request still sending chunks.
        self._pending: dict = {}

    def relays_unseen(self) -> None:
        """Say this channel is NOT terminated after all: its policy is one the
        proxy does not open — deprecated, or ``None`` where there is nothing to
        open. Its requests are then relayed and sealed ``observation:
        unavailable`` instead of being read out of ciphertext."""
        self._terminated = False

    def _block(self, reason: str, method: Optional[str] = None,
               operation: Optional[str] = None) -> L7Decision:
        return L7Decision(self._policy.host, "opcua", Action.BLOCK, reason,
                          method=method, operation=operation)

    def _allow(self, reason: str, method: str, operation: str) -> L7Decision:
        return L7Decision(self._policy.host, "opcua", Action.ALLOW, reason,
                          method=method, operation=operation)

    def decide(self, data: bytes) -> L7Decision:
        if len(data) < 8:
            return self._block("too short for an OPC UA message header")
        kind, chunk = data[0:3], data[3:4]
        if kind not in _OPCUA_CLIENT_TYPES:
            return self._block(f"message type {kind!r} is not one a client sends")
        if chunk not in (b"F", b"C", b"A"):
            return self._block(f"chunk type {chunk!r} is not F, C or A")
        if kind == b"HEL":
            if self._hello:
                return self._block("a second hello on the same connection",
                                   method="HEL", operation="hello")
            if chunk != b"F":
                return self._block("a hello must be a single final chunk",
                                   method="HEL", operation="hello")
            self._hello = True
            return self._allow("hello", "HEL", "hello")
        if not self._hello:
            return self._block(f"{kind.decode()} before the hello")
        if kind == b"OPN":
            return self._open(data)
        if not self._channel:
            return self._block(f"{kind.decode()} before a secure channel is open")
        if kind == b"CLO":
            self._channel = False
            return self._allow("secure channel closed", "CLO", "close_secure_channel")
        if (self._opened is not None and not self._terminated
                and self._opened[0] != OPCUA_POLICY_NONE):
            # Encrypted: the service is inside the ciphertext. The boundary held
            # — this is the channel the contract allowed — and what the request
            # asks is unseen, which the decision says rather than hides.
            return L7Decision(self._policy.host, "opcua", Action.ALLOW,
                              "encrypted request on an allowed channel; its service "
                              "is unseen", observation=Observation.UNAVAILABLE,
                              method="MSG encrypted")
        return self._message(data, chunk)

    def _open(self, data: bytes) -> L7Decision:
        # [header 8][channel id 4][policy uri][sender certificate]
        # [receiver certificate thumbprint] — the asymmetric security header,
        # in clear whatever the policy.
        uri, at = _ua_bytes(data, 12)
        cert, at = _ua_bytes(data, at) if uri is not None else (None, at)
        thumb, _ = _ua_bytes(data, at) if cert is not None else (None, at)
        if uri is None or cert is None or thumb is None:
            return self._block("open request without a readable security header",
                               method="OPN", operation="open_secure_channel")
        try:
            uri_text = uri.decode("ascii")
        except UnicodeDecodeError:
            return self._block("security policy URI is not ASCII",
                               method="OPN", operation="open_secure_channel")
        name = uri_text.rpartition("#")[2]
        method = f"OPN policy={name}"
        listed = {p.rpartition("#")[2] for p in self._policy.security_policies}
        # A clear channel the contract did not name: open for discovery only.
        self._discovery_only = (uri_text == OPCUA_POLICY_NONE and bool(listed)
                                and "None" not in listed)
        if not self._discovery_only:
            refused = self.channel_refused(uri_text, name, cert, thumb)
            if refused is not None:
                return self._block(refused, method=method,
                                   operation="open_secure_channel")
        opened = (uri_text, _leaf_thumbprint(cert))
        if self._opened is not None and opened != self._opened:
            return self._block("a renewal changed the channel's security policy "
                               "or client certificate", method=method,
                               operation="open_secure_channel")
        self._opened = opened
        self._channel = True
        if self._discovery_only:
            return self._allow(
                "clear channel opened for discovery only; the contract names "
                "the policy its requests travel under", method,
                "open_secure_channel")
        if uri_text == OPCUA_POLICY_NONE:
            return self._allow("secure channel opened (SecurityPolicy None)", method,
                               "open_secure_channel")
        if self._terminated:
            return self._allow(f"secure channel opened ({name}) and terminated by "
                               "the proxy; its requests are decided on their "
                               "service", method, "open_secure_channel")
        return self._allow(f"secure channel opened ({name}); its requests are "
                           "encrypted and relayed unseen", method,
                           "open_secure_channel")

    def channel_refused(self, uri: str, name: str, cert: bytes,
                        thumb: bytes) -> Optional[str]:
        """Why the contract refuses this channel, or ``None``."""
        policy = self._policy
        listed = {p.rpartition("#")[2] for p in policy.security_policies}
        if listed and name not in listed:
            return f"security policy {name} is not in the contract"
        if not listed and name in OPCUA_DEPRECATED_POLICIES:
            return (f"security policy {name} is deprecated by the standard; a "
                    "contract that needs it names it")
        if not uri.startswith("http://opcfoundation.org/UA/SecurityPolicy#"):
            return f"security policy {uri} is not one the standard defines"
        if policy.client_thumbprints:
            client = _leaf_thumbprint(cert)
            if client is None:
                return "the contract names client certificates and this channel " \
                       "presents none"
            if client not in {t.lower() for t in policy.client_thumbprints}:
                return f"client certificate {client} is not in the contract"
        if policy.server_thumbprints and not self._terminated:
            # On a terminated channel this thumbprint is the PROXY'S — the
            # client seals its open request to the certificate it was told is
            # the server's. What the contract pins is checked against the real
            # server's certificate instead, by the terminator, before the
            # upstream channel is opened at all.
            server = thumb.hex() if thumb else None
            if server is None:
                return "the contract names server certificates and this channel " \
                       "names none"
            if server not in {t.lower() for t in policy.server_thumbprints}:
                return f"server certificate {server} is not in the contract"
        return None

    def _message(self, data: bytes, chunk: bytes) -> L7Decision:
        # [header 8][channel id 4][token id 4][sequence 4][request id 4][body]
        if len(data) < 24:
            return self._block("message chunk too short for its security and "
                               "sequence headers")
        request_id = int.from_bytes(data[20:24], "little")
        return self.decide_body(chunk, request_id, data[24:])

    def decide_body(self, chunk: bytes, request_id: int, body: bytes) -> L7Decision:
        """One request, decided on the body of its chunk. A clear channel's
        body is read off the wire; a terminated channel's is what the proxy
        decrypted — the same decision either way, which is why there is one of
        them and not two."""
        earlier = self._pending.get(request_id)
        if earlier is not None:
            if chunk != b"C":
                del self._pending[request_id]
            return self._allow("next chunk of an allowed request", earlier.method,
                               earlier.operation)
        if chunk == b"A":
            return self._block("abort of a request the proxy never saw")
        service = numeric_node_id(body, 0)
        if service is None:
            return self._block("request does not open with a numeric NodeId of "
                               "namespace 0")
        name, method = OPCUA.name_of(service), f"MSG service={service}"
        if self._discovery_only and name not in OPCUA_DISCOVERY_SERVICES:
            decision = self._block(
                f"{name} on a clear channel the contract does not allow; it "
                f"names {', '.join(self._policy.security_policies)}, and a "
                "clear channel is open for discovery alone",
                method=method, operation=name)
        elif not OPCUA.permits(self._policy.allowed_methods, name):
            decision = self._block(f"operation {name} is not in the contract",
                                   method=method, operation=name)
        else:
            decision = self._allow("allowed service", method, name)
        if chunk == b"C" and decision.allowed:
            self._pending[request_id] = decision
        return decision


def _ua_bytes(data: bytes, offset: int):
    """An OPC UA String or ByteString at *offset*: ``(value, next offset)``.
    ``(None, offset)`` when it does not fit in *data*; a null one (length -1)
    is ``b""``."""
    if offset + 4 > len(data):
        return None, offset
    length = int.from_bytes(data[offset:offset + 4], "little", signed=True)
    start = offset + 4
    if length < 0:
        return b"", start
    if start + length > len(data):
        return None, offset
    return data[start:start + length], start + length


def leaf_certificate(cert: bytes) -> Optional[bytes]:
    """The first DER certificate in *cert*, a sender certificate being allowed
    to carry its chain behind it; ``None`` when there is none. The leaf is what
    the channel's keys and signatures belong to."""
    if len(cert) < 4 or cert[0] != 0x30:
        return None
    first = cert[1]
    if first < 0x80:
        end = 2 + first
    else:
        width = first & 0x7F
        if not 1 <= width <= 4 or len(cert) < 2 + width:
            return None
        end = 2 + width + int.from_bytes(cert[2:2 + width], "big")
    if end > len(cert):
        return None
    return cert[:end]


def _leaf_thumbprint(cert: bytes) -> Optional[str]:
    """The SHA-1 of that leaf, in hex; ``None`` when there is none."""
    import hashlib

    leaf = leaf_certificate(cert)
    return None if leaf is None else hashlib.sha1(leaf).hexdigest()


def numeric_node_id(data: bytes, offset: int) -> Optional[int]:
    """The identifier of a numeric NodeId of namespace 0 at *offset*, in any
    of its three encodings; ``None`` for anything else."""
    if offset >= len(data):
        return None
    encoding = data[offset]
    if encoding == 0x00 and offset + 2 <= len(data):
        return data[offset + 1]
    if encoding == 0x01 and offset + 4 <= len(data):
        if data[offset + 1] != 0:
            return None
        return int.from_bytes(data[offset + 2:offset + 4], "little")
    if encoding == 0x02 and offset + 7 <= len(data):
        if data[offset + 1:offset + 3] != b"\x00\x00":
            return None
        return int.from_bytes(data[offset + 3:offset + 7], "little")
    return None


def enforce_opcua(data: bytes, policy: HostPolicy) -> L7Decision:
    """One OPC UA chunk, decided as the first of its connection. The proxy
    server keeps an :class:`OpcUaSession` per connection instead."""
    return OpcUaSession(policy).decide(data)


#: Protocols decided with state that lasts the connection: a fresh decider per
#: connection, called on every frame. The others are decided frame by frame.
OT_SESSIONS = {"opcua": OpcUaSession}


# EtherNet/IP encapsulation + CIP ------------------------------------------------

_ENIP_HEADER = 24
#: CIP services that carry another CIP message, decided on what they carry.
_CIP_UNCONNECTED_SEND = "cip:unconnected_send"
_CIP_MULTIPLE = "cip:multiple_service_packet"


def _cip_class_from_path(path: bytes):
    """The first logical class in a CIP request path (EPATH), or ``None`` for a
    symbolic (tag) path. Logical class segments are ``0x20 <u8>`` and
    ``0x21 0x00 <u16 le>`` (CIP Vol.1 Appendix C)."""
    i = 0
    while i < len(path):
        seg = path[i]
        if seg == 0x20 and i + 2 <= len(path):
            return path[i + 1]
        if seg == 0x21 and i + 4 <= len(path):
            return int.from_bytes(path[i + 2:i + 4], "little")
        # Any other segment: we only need the class, and a class segment is
        # first in a well-formed path to an object. Stop rather than guess the
        # width of a segment we do not read.
        return None
    return None


def _enforce_cip(data: bytes, policy: HostPolicy, depth: int = 0):
    """Decide one CIP message request, and the messages a carrier embeds.

    A request is ``[service u8][path size (words) u8][path][service data]``.
    The service's meaning is read with its target class; ``Unconnected_Send``
    and ``Multiple_Service_Packet`` are decided on every message they carry, so
    a forbidden service cannot ride inside an allowed envelope. Fail-closed on
    anything that does not parse."""
    if depth > 4:
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "CIP messages nested deeper than 4 carriers")
    if len(data) < 2:
        return L7Decision(policy.host, "enip", Action.BLOCK, "CIP request too short")
    service = data[0] & 0x7F
    path_words = data[1]
    path_end = 2 + path_words * 2
    if path_end > len(data):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "CIP request path runs past the message")
    path = data[2:path_end]
    body = data[path_end:]
    cip_class = _cip_class_from_path(path)
    name = cip_service_name(service, cip_class)
    method = (f"cip svc={service:#04x} class="
              + (f"{cip_class:#04x}" if cip_class is not None else "symbolic"))
    if name == _CIP_UNCONNECTED_SEND:
        return _cip_unconnected(body, policy, depth, method)
    if name == _CIP_MULTIPLE:
        return _cip_multiple(body, policy, depth, method)
    if not CIP.permits(policy.allowed_methods, name):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          f"operation {name} is not in the contract", method=method,
                          operation=name)
    return L7Decision(policy.host, "enip", Action.ALLOW, "allowed CIP service",
                      method=method, operation=name)


def _cip_unconnected(body: bytes, policy: HostPolicy, depth: int, method: str):
    """The embedded message of an Unconnected_Send: ``[priority u8][timeout
    ticks u8][message size u16 le][embedded message][route path...]``. The
    envelope is transparent; the decision is on the message it carries."""
    if not CIP.permits(policy.allowed_methods, _CIP_UNCONNECTED_SEND):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          f"operation {_CIP_UNCONNECTED_SEND} is not in the contract",
                          method=method, operation=_CIP_UNCONNECTED_SEND)
    if len(body) < 4:
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "Unconnected_Send too short for its embedded message")
    size = int.from_bytes(body[2:4], "little")
    if 4 + size > len(body):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "Unconnected_Send embedded message runs past the frame")
    return _enforce_cip(body[4:4 + size], policy, depth + 1)


def _cip_multiple(body: bytes, policy: HostPolicy, depth: int, method: str):
    """Every message a Multiple_Service_Packet carries: ``[count u16 le][offset
    u16 le × count][requests]``, each offset from the start of this body. The
    packet is allowed only when every message it carries is."""
    if not CIP.permits(policy.allowed_methods, _CIP_MULTIPLE):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          f"operation {_CIP_MULTIPLE} is not in the contract",
                          method=method, operation=_CIP_MULTIPLE)
    if len(body) < 2:
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "Multiple_Service_Packet has no service count")
    count = int.from_bytes(body[0:2], "little")
    if count == 0 or 2 + count * 2 > len(body):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "Multiple_Service_Packet offset list runs past the frame")
    offsets = [int.from_bytes(body[2 + i * 2:4 + i * 2], "little") for i in range(count)]
    for n, off in enumerate(offsets):
        if off > len(body):
            return L7Decision(policy.host, "enip", Action.BLOCK,
                              "a Multiple_Service_Packet offset runs past the frame")
        end = offsets[n + 1] if n + 1 < count else len(body)
        if end < off:
            return L7Decision(policy.host, "enip", Action.BLOCK,
                              "Multiple_Service_Packet offsets out of order")
        decision = _enforce_cip(body[off:end], policy, depth + 1)
        if not decision.allowed:
            return decision
    return L7Decision(policy.host, "enip", Action.ALLOW,
                      "every carried service allowed", method=method,
                      operation=_CIP_MULTIPLE)


def _cip_from_cpf(data: bytes):
    """The CIP message inside a SendRRData/SendUnitData: the Common Packet
    Format's data item. ``(cip_bytes, None)`` or ``(None, reason)``.

    Layout: ``[interface handle u32][timeout u16][CPF]``; the CPF is
    ``[item count u16]`` then items ``[type u16][length u16][data]``. The
    unconnected data item is type ``0x00B2``; the connected one ``0x00B1``,
    whose data opens with a 2-byte sequence count before the CIP message."""
    if len(data) < 8:
        return None, "SendData too short for its CPF header"
    count = int.from_bytes(data[6:8], "little")
    pos = 8
    for _ in range(count):
        if pos + 4 > len(data):
            return None, "a CPF item runs past the frame"
        item_type = int.from_bytes(data[pos:pos + 2], "little")
        item_len = int.from_bytes(data[pos + 2:pos + 4], "little")
        start = pos + 4
        if start + item_len > len(data):
            return None, "a CPF item length runs past the frame"
        item = data[start:start + item_len]
        if item_type == 0x00B2:                       # unconnected data
            return item, None
        if item_type == 0x00B1:                       # connected data
            if len(item) < 2:
                return None, "connected data item too short for its sequence count"
            return item[2:], None
        pos = start + item_len
    return None, "SendData carries no CIP data item"


def enforce_enip(data: bytes, policy: HostPolicy) -> L7Decision:
    """EtherNet/IP: the 24-byte encapsulation header's command, then — for the
    two commands that carry a CIP message — the CIP service inside. Session and
    listing commands are implicit; nothing else is relayed without a decision.
    Fail-closed on a header or a CPF that does not parse."""
    if len(data) < _ENIP_HEADER:
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "too short for an EtherNet/IP encapsulation header")
    command = int.from_bytes(data[0:2], "little")
    length = int.from_bytes(data[2:4], "little")
    name = ENIP.name_of(command)
    method = f"cmd={command:#06x}"
    if _ENIP_HEADER + length > len(data):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          "encapsulation length runs past the frame", method=method,
                          operation=name)
    payload = data[_ENIP_HEADER:_ENIP_HEADER + length]
    if name in ("enip:send_rr_data", "enip:send_unit_data"):
        cip, reason = _cip_from_cpf(payload)
        if cip is None:
            return L7Decision(policy.host, "enip", Action.BLOCK, reason, method=method,
                              operation=name)
        return _enforce_cip(cip, policy)
    if not ENIP.permits(policy.allowed_methods, name):
        return L7Decision(policy.host, "enip", Action.BLOCK,
                          f"operation {name} is not in the contract", method=method,
                          operation=name)
    return L7Decision(policy.host, "enip", Action.ALLOW, "allowed encapsulation command",
                      method=method, operation=name)


# SLMP (Mitsubishi MELSEC) -------------------------------------------------------

#: Request subheaders: 3E ``0x5000`` and 4E ``0x5400`` (little-endian on the
#: wire, so bytes ``50 00`` / ``54 00``). 4E inserts a 4-byte serial block
#: after the subheader, which moves every field that follows by four.
_SLMP_3E, _SLMP_4E = 0x0050, 0x0054


def enforce_slmp(data: bytes, policy: HostPolicy) -> L7Decision:
    """SLMP binary 3E/4E: the 2-byte command of a request, decided against the
    contract. The ASCII form (subheader written as the text ``5000``) is
    refused with its own reason — the proxy reads the binary form. Fail-closed
    on a frame too short for its command, or a subheader that is neither."""
    if len(data) >= 4 and data[0:4] in (b"5000", b"5400"):
        return L7Decision(policy.host, "slmp", Action.BLOCK,
                          "SLMP ASCII frame; the proxy reads the binary form")
    if len(data) < 2:
        return L7Decision(policy.host, "slmp", Action.BLOCK, "too short for an SLMP subheader")
    subheader = int.from_bytes(data[0:2], "little")
    if subheader == _SLMP_3E:
        command_at = 11
    elif subheader == _SLMP_4E:
        command_at = 15
    else:
        return L7Decision(policy.host, "slmp", Action.BLOCK,
                          f"subheader {subheader:#06x} is not a 3E/4E request")
    if command_at + 4 > len(data):
        return L7Decision(policy.host, "slmp", Action.BLOCK,
                          "frame too short for its command and subcommand")
    command = int.from_bytes(data[command_at:command_at + 2], "little")
    subcommand = int.from_bytes(data[command_at + 2:command_at + 4], "little")
    name = SLMP.name_of(command)
    method = f"cmd={command:#06x} sub={subcommand:#06x}"
    if not SLMP.permits(policy.allowed_methods, name):
        return L7Decision(policy.host, "slmp", Action.BLOCK,
                          f"operation {name} is not in the contract", method=method,
                          operation=name)
    return L7Decision(policy.host, "slmp", Action.ALLOW, "allowed SLMP command",
                      method=method, operation=name)


# FINS/TCP (Omron) ---------------------------------------------------------------

#: FINS/TCP header: ``"FINS"`` magic, a 4-byte big-endian length, a 4-byte
#: command, a 4-byte error code — 16 bytes. The command 0x00000000/0x01 is the
#: node-address handshake; 0x00000002 carries a FINS frame.
_FINS_MAGIC = b"FINS"


def enforce_fins(data: bytes, policy: HostPolicy) -> L7Decision:
    """FINS over TCP: the node-address handshake is implicit; a FINS-frame-send
    is decided on the frame's command (MRC high byte, SRC low byte). The FINS
    frame opens with a 10-byte header (ICF, RSV, GCT, addresses, SID), so the
    command sits at offset 10. Fail-closed on a bad magic or a short frame."""
    if len(data) < 16 or data[0:4] != _FINS_MAGIC:
        return L7Decision(policy.host, "fins", Action.BLOCK,
                          "not a FINS/TCP frame boundary")
    tcp_command = int.from_bytes(data[8:12], "big")
    if tcp_command in (0x00000000, 0x00000001):
        name = "fins:node_address"
        if not FINS.permits(policy.allowed_methods, name):   # implicit: always true
            return L7Decision(policy.host, "fins", Action.BLOCK,
                              "node-address handshake refused", operation=name)
        return L7Decision(policy.host, "fins", Action.ALLOW, "node-address handshake",
                          method="tcp=0", operation=name)
    if tcp_command != 0x00000002:
        return L7Decision(policy.host, "fins", Action.BLOCK,
                          f"FINS/TCP command {tcp_command:#010x} carries no FINS frame",
                          method=f"tcp={tcp_command:#x}")
    command_at = 16 + 10                                      # FINS frame header is 10 bytes
    if command_at + 2 > len(data):
        return L7Decision(policy.host, "fins", Action.BLOCK,
                          "FINS frame too short for its MRC/SRC command")
    command = int.from_bytes(data[command_at:command_at + 2], "big")
    name = FINS.name_of(command)
    method = f"mrc={data[command_at]:#04x} src={data[command_at + 1]:#04x}"
    if not FINS.permits(policy.allowed_methods, name):
        return L7Decision(policy.host, "fins", Action.BLOCK,
                          f"operation {name} is not in the contract", method=method,
                          operation=name)
    return L7Decision(policy.host, "fins", Action.ALLOW, "allowed FINS command",
                      method=method, operation=name)


# ADS/AMS (Beckhoff) -------------------------------------------------------------


def enforce_ads(data: bytes, policy: HostPolicy) -> L7Decision:
    """Beckhoff ADS over AMS/TCP: the 2-byte ADS command id of the AMS header.

    Layout: ``[AMS/TCP header 6]`` (2 reserved, 4-byte length) then the AMS
    header, whose command id is 2 bytes at offset 16 of the AMS header — so at
    offset 6 + 16 = 22. A non-zero AMS/TCP reserved field is a router command
    (port open/close, not ADS); it is refused. Fail-closed on a short frame."""
    if len(data) < 6:
        return L7Decision(policy.host, "ads", Action.BLOCK,
                          "too short for an AMS/TCP header")
    if data[0] != 0 or data[1] != 0:
        return L7Decision(policy.host, "ads", Action.BLOCK,
                          "AMS/TCP router command (reserved field set), not an ADS command")
    command_at = 6 + 16
    if command_at + 2 > len(data):
        return L7Decision(policy.host, "ads", Action.BLOCK,
                          "frame too short for its ADS command id")
    command = int.from_bytes(data[command_at:command_at + 2], "little")
    name = ADS.name_of(command)
    method = f"cmd={command:#06x}"
    # Read/Write/ReadWrite carry an index group (first 4 bytes of the ADS data,
    # after the 32-byte AMS header). A Write or ReadWrite to a symbol-handle
    # group is variable addressing, not data access — named and implicit, so a
    # read-by-name (whose handle release is a Write) is not caught by blocking a
    # data write.
    if command in (0x0002, 0x0003, 0x0009):
        ads_at = 6 + 32
        if ads_at + 4 <= len(data):
            index_group = int.from_bytes(data[ads_at:ads_at + 4], "little")
            handle_op = ADS_HANDLE_GROUPS.get((command, index_group))
            if handle_op is not None:
                name = handle_op
            method = f"cmd={command:#06x} group={index_group:#06x}"
    if not ADS.permits(policy.allowed_methods, name):
        return L7Decision(policy.host, "ads", Action.BLOCK,
                          f"operation {name} is not in the contract", method=method,
                          operation=name)
    return L7Decision(policy.host, "ads", Action.ALLOW, "allowed ADS command",
                      method=method, operation=name)


_OT_ENFORCERS = {"modbus": enforce_modbus, "s7": enforce_s7, "mqtt": enforce_mqtt,
                 "opcua": enforce_opcua,
                 "enip": enforce_enip,
                 "slmp": enforce_slmp,
                 "fins": enforce_fins,
                 "ads": enforce_ads}

#: The industrial protocols the proxy governs — the one list. Each is read
#: frame by frame (the proxy server frames it), and none names its destination
#: in its bytes, so the proxy learns it from the port the workload dialled. A
#: new protocol is added by giving it an enforcer here and a framing in
#: ``l7_proxy_server._ot_frame_length``; a test holds the two to each other.
OT_PROTOCOLS = frozenset(_OT_ENFORCERS)


# --- the dispatcher ----------------------------------------------------------


def enforce(first_bytes: bytes, policy: HostPolicy) -> L7Decision:
    """Top-level: enforce by the host's protocol (OT parsers reassembled by the
    proxy), else classify http/tls, fail-closed on anything not modelled. This is
    what the proxy's connection loop calls on the first bytes."""
    ot = _OT_ENFORCERS.get(policy.protocol)
    if ot is not None:
        return ot(first_bytes, policy)
    kind = sniff(first_bytes)
    # The stream must speak the protocol the contract was signed for. TLS
    # under an HTTP contract would be decided on its SNI alone, so the methods,
    # sizes and body rules that contract names would govern nothing; HTTP under
    # a TLS contract is a cleartext path the contract never named. Either is
    # refused: the contract chooses the parser, never the bytes.
    if kind != policy.protocol:
        return L7Decision(policy.host, kind, Action.BLOCK,
                          f"{kind} stream under a {policy.protocol} contract")
    if kind == "http":
        return enforce_http(first_bytes, policy)
    return enforce_tls(first_bytes, policy)
