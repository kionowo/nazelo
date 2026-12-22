"""Just enough OPC UA binary encoding to splice a terminated channel.

The proxy terminates a secure channel the way it terminates TLS: it holds a key
of its own and stands between the two sides. Doing that to OPC UA means touching
five fields of four messages — the nonces of an ``OpenSecureChannel``, and the
certificates and signatures of ``CreateSession`` and ``ActivateSession``, which
bind a session to the certificates the two ends exchanged. Everything else is
relayed byte for byte.

So this is a *walker*, not a codec: it finds where a field starts and ends and
splices a new value in, leaving the rest of the body untouched. It never builds
a message from a model, which is why it needs no type library and cannot drift
from one. What it must know is the layout of the structures standing between the
start of a body and the fields that are rewritten (OPC 10000-6, 5.2); each is
walked by :func:`skip_*` below, and a body it cannot walk raises
:class:`BodyError` — nothing of it crosses.

Every length is a signed 32-bit count with ``-1`` for null, every string is
UTF-8, and the whole encoding is little-endian.
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple


#: A request or response body the walker cannot read. Fail-closed: the message
#: is refused, never relayed on the chance that the part it did read was right.
class BodyError(ValueError):
    pass


_I32 = struct.Struct("<i")
_U32 = struct.Struct("<I")


def _need(data: bytes, at: int, n: int, what: str) -> None:
    if at + n > len(data):
        raise BodyError(f"{what} overruns the message body")


def u32(data: bytes, at: int) -> Tuple[int, int]:
    _need(data, at, 4, "a 32-bit field")
    return _U32.unpack_from(data, at)[0], at + 4


def skip(data: bytes, at: int, n: int, what: str) -> int:
    _need(data, at, n, what)
    return at + n


def read_bytes(data: bytes, at: int) -> Tuple[Optional[bytes], int]:
    """A String or ByteString: ``(value, end)``; ``None`` for a null one."""
    _need(data, at, 4, "a length prefix")
    (length,) = _I32.unpack_from(data, at)
    at += 4
    if length == -1:
        return None, at
    if length < 0:
        raise BodyError(f"a length of {length} is not a null and not a size")
    _need(data, at, length, "a string or byte string")
    return data[at:at + length], at + length


def encode_bytes(value: Optional[bytes]) -> bytes:
    """A String or ByteString as it travels."""
    if value is None:
        return _I32.pack(-1)
    return _I32.pack(len(value)) + value


def skip_bytes(data: bytes, at: int) -> int:
    return read_bytes(data, at)[1]


def array_count(data: bytes, at: int) -> Tuple[int, int]:
    """The element count of an array; a null array counts zero."""
    _need(data, at, 4, "an array count")
    (count,) = _I32.unpack_from(data, at)
    if count < -1:
        raise BodyError(f"an array count of {count} is neither null nor a size")
    # An array longer than the body cannot be: one element is a byte at least.
    if count > len(data):
        raise BodyError(f"an array of {count} elements cannot fit the body")
    return max(count, 0), at + 4


def skip_string_array(data: bytes, at: int) -> int:
    count, at = array_count(data, at)
    for _ in range(count):
        at = skip_bytes(data, at)
    return at


def skip_node_id(data: bytes, at: int) -> int:
    """A NodeId in any of its six encodings (5.2.2.9), flags included."""
    _need(data, at, 1, "a node id")
    encoding = data[at]
    kind = encoding & 0x3F
    at += 1
    if kind == 0x00:                      # two-byte: identifier only
        at = skip(data, at, 1, "a two-byte node id")
    elif kind == 0x01:                    # four-byte: namespace, identifier
        at = skip(data, at, 3, "a four-byte node id")
    elif kind == 0x02:                    # numeric: namespace, 32-bit identifier
        at = skip(data, at, 6, "a numeric node id")
    elif kind == 0x03:                    # string
        at = skip_bytes(data, skip(data, at, 2, "a node id namespace"))
    elif kind == 0x04:                    # guid
        at = skip(data, at, 18, "a guid node id")
    elif kind == 0x05:                    # opaque (a session's token is one)
        at = skip_bytes(data, skip(data, at, 2, "a node id namespace"))
    else:
        raise BodyError(f"node id encoding {encoding:#04x} is not one of the six")
    if encoding & 0x80:                   # namespace URI
        at = skip_bytes(data, at)
    if encoding & 0x40:                   # server index
        at = skip(data, at, 4, "a node id server index")
    return at


def skip_extension_object(data: bytes, at: int) -> int:
    at = skip_node_id(data, at)
    _need(data, at, 1, "an extension object encoding")
    encoding = data[at]
    at += 1
    if encoding == 0x00:                  # nothing follows
        return at
    if encoding in (0x01, 0x02):          # a byte string / an XML element
        return skip_bytes(data, at)
    raise BodyError(f"extension object encoding {encoding:#04x} is not 0, 1 or 2")


def skip_localized_text(data: bytes, at: int) -> int:
    _need(data, at, 1, "a localized text mask")
    mask = data[at]
    at += 1
    if mask & 0x01:
        at = skip_bytes(data, at)
    if mask & 0x02:
        at = skip_bytes(data, at)
    return at


def skip_diagnostic_info(data: bytes, at: int) -> int:
    _need(data, at, 1, "a diagnostic info mask")
    mask = data[at]
    at += 1
    for bit, width in ((0x01, 4), (0x02, 4), (0x04, 4), (0x08, 4)):
        if mask & bit:
            at = skip(data, at, width, "a diagnostic info field")
    if mask & 0x10:
        at = skip_bytes(data, at)
    if mask & 0x20:
        at = skip(data, at, 4, "an inner status code")
    if mask & 0x40:
        at = skip_diagnostic_info(data, at)
    return at


def skip_request_header(data: bytes, at: int) -> int:
    at = skip_node_id(data, at)                       # authentication token
    at = skip(data, at, 8, "a request timestamp")
    at = skip(data, at, 4, "a request handle")
    at = skip(data, at, 4, "a diagnostics mask")
    at = skip_bytes(data, at)                         # audit entry id
    at = skip(data, at, 4, "a timeout hint")
    return skip_extension_object(data, at)            # additional header


def request_handle(data: bytes, at: int) -> int:
    """The handle of the request whose header starts at *at* — what a fault
    answering it must echo."""
    at = skip_node_id(data, at)                       # authentication token
    at = skip(data, at, 8, "a request timestamp")
    return u32(data, at)[0]


def skip_response_header(data: bytes, at: int) -> int:
    return response_header(data, at)[1]


def response_header(data: bytes, at: int) -> Tuple[int, int]:
    """Walk one ResponseHeader: ``(its service result, end)``. The result is
    returned because a request the proxy sent on its own behalf has nobody else
    to read it for — a fault there is not a fault to relay."""
    at = skip(data, at, 8, "a response timestamp")
    at = skip(data, at, 4, "a request handle")
    result, at = u32(data, at)
    at = skip_diagnostic_info(data, at)
    at = skip_string_array(data, at)                  # string table
    return result, skip_extension_object(data, at)    # additional header


def skip_application_description(data: bytes, at: int) -> int:
    at = skip_bytes(data, at)                         # application uri
    at = skip_bytes(data, at)                         # product uri
    at = skip_localized_text(data, at)                # application name
    at = skip(data, at, 4, "an application type")
    at = skip_bytes(data, at)                         # gateway server uri
    at = skip_bytes(data, at)                         # discovery profile uri
    return skip_string_array(data, at)                # discovery urls


def skip_user_token_policy(data: bytes, at: int) -> int:
    at = skip_bytes(data, at)                         # policy id
    at = skip(data, at, 4, "a token type")
    at = skip_bytes(data, at)                         # issued token type
    at = skip_bytes(data, at)                         # issuer endpoint url
    return skip_bytes(data, at)                       # security policy uri


def endpoint_fields(data: bytes, at: int):
    """Everything one EndpointDescription holds that the proxy uses: ``(start
    of its server certificate, its end, the certificate, the message security
    mode, the security policy URI, end of the description)``.

    Both the offsets and the values, because a terminated channel has to decide
    from the policy whether to replace the certificate sitting at those
    offsets. :func:`endpoint_description` and :func:`endpoint_terms` are the
    two halves of this, for callers that want only one."""
    return _endpoint(data, at)


def _endpoint(data: bytes, at: int):
    at = skip_bytes(data, at)                         # endpoint url
    at = skip_application_description(data, at)
    cert_at = at
    certificate, at = read_bytes(data, at)            # server certificate
    cert_end = at
    mode, at = u32(data, at)                          # message security mode
    policy_uri, at = read_bytes(data, at)
    count, at = array_count(data, at)
    for _ in range(count):
        at = skip_user_token_policy(data, at)
    at = skip_bytes(data, at)                         # transport profile uri
    at = skip(data, at, 1, "a security level")
    return cert_at, cert_end, certificate, mode, policy_uri, at


def endpoint_description(data: bytes, at: int) -> Tuple[int, int, int]:
    """Walk one EndpointDescription: ``(start of its server certificate, its
    end, end of the description)``. The certificate is returned because a
    terminated channel must present its own there too."""
    cert_at, cert_end, _cert, _mode, _uri, end = _endpoint(data, at)
    return cert_at, cert_end, end


def endpoint_terms(data: bytes, at: int):
    """The same walk, read instead of located: ``(server certificate, message
    security mode, security policy URI, end)`` — what a ``GetEndpoints`` answer
    is read for."""
    _cert_at, _cert_end, certificate, mode, policy_uri, end = _endpoint(data, at)
    return certificate, mode, policy_uri, end


def skip_signed_software_certificates(data: bytes, at: int) -> int:
    count, at = array_count(data, at)
    for _ in range(count):
        at = skip_bytes(data, at)                     # certificate data
        at = skip_bytes(data, at)                     # signature
    return at


def signature_data(data: bytes, at: int) -> Tuple[Optional[bytes], Optional[bytes], int]:
    """A SignatureData: ``(algorithm, signature, end)``."""
    algorithm, at = read_bytes(data, at)
    signature, at = read_bytes(data, at)
    return algorithm, signature, at


def encode_signature(algorithm: Optional[bytes], signature: bytes) -> bytes:
    return encode_bytes(algorithm) + encode_bytes(signature)


class Splice:
    """The pieces of one body with some ranges replaced.

    Collected as ``(start, end, replacement)`` and applied in one pass, so the
    offsets a walker found all refer to the body as it arrived."""

    def __init__(self, body: bytes):
        self._body = body
        self._cuts: List[Tuple[int, int, bytes]] = []

    def replace(self, start: int, end: int, value: bytes) -> None:
        self._cuts.append((start, end, value))

    def apply(self) -> bytes:
        out, at = [], 0
        for start, end, value in sorted(self._cuts):
            if start < at:
                raise BodyError("two splices overlap in one body")
            out.append(self._body[at:start])
            out.append(value)
            at = end
        out.append(self._body[at:])
        return b"".join(out)
