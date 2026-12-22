"""The record layer of an OPC UA secure channel (OPC 10000-6, UA Secure
Conversation), written against ``cryptography`` alone.

The L7 proxy terminates an encrypted OPC UA channel the way it terminates TLS:
it stands between the client and the server, holds a key of its own, and reads
each request so the contract is enforced on the service it carries rather than
relayed unseen. TLS leans on OpenSSL for its record layer; OPC UA has no stdlib
equivalent, so this module *is* the record layer — the key derivation, and the
sealing and opening of chunks, for the three non-deprecated security policies:

    Basic256Sha256        RSA-OAEP(SHA1)   RSA-PKCS1v15(SHA256)  AES-256-CBC
    Aes128Sha256RsaOaep   RSA-OAEP(SHA1)   RSA-PKCS1v15(SHA256)  AES-128-CBC
    Aes256Sha256RsaPss    RSA-OAEP(SHA256) RSA-PSS(SHA256)       AES-256-CBC

all signing their symmetric chunks with HMAC-SHA256 and deriving their keys with
P-SHA256 (specs part 6, 6.7.5). A record layer that is subtly wrong is a security
hole, so every primitive and both chunk forms are cross-checked against the
reference stack in ``tests/test_opcua_secure_channel.py``, in both directions.

A chunk (6.7.2) is::

    header        type(3) chunk(1) size(4) channel id(4)
    security      OPN: policy URI, sender certificate, receiver thumbprint
                  MSG / CLO: token id(4)
    protected     sequence number(4) request id(4) body padding signature

The signature covers everything before it; the encryption covers the protected
part, signature included. An ``OPN`` is always sealed asymmetrically — signed
with the sender's key, encrypted to the receiver's — even when the channel's
mode is Sign, because it carries the nonces the symmetric keys derive from.
"""

from __future__ import annotations

import hmac as _hmac
import struct
from dataclasses import dataclass
from hashlib import sha1, sha256
from typing import Callable, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

POLICY_URI_PREFIX = "http://opcfoundation.org/UA/SecurityPolicy#"

#: The policy of a channel that is not secured at all, which is the one a
#: server answers its endpoints on.
POLICY_URI_NONE = POLICY_URI_PREFIX + "None"

_HEADER = struct.Struct("<3scII")      # type, chunk type, size, channel id
_SEQUENCE = struct.Struct("<II")       # sequence number, request id
_HEADER_SIZE = _HEADER.size            # 12
HEADER_SIZE = _HEADER_SIZE             # the message header a chunk opens with
SEQUENCE_SIZE = _SEQUENCE.size         # sequence number + request id
_SYMMETRIC_SIGNATURE_SIZE = 32         # HMAC-SHA256


class ChunkError(ValueError):
    """A chunk that cannot be opened: malformed, wrongly sized, or failing its
    signature. Nothing of it may be relayed."""


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return _hmac.new(key, message, sha256).digest()


def p_sha256(secret: bytes, seed: bytes, *sizes: int) -> Tuple[bytes, ...]:
    """Derive keys from *secret* and *seed* (specs part 6, 6.7.5; RFC 2246).

    Returns one bytes block per requested size, in order. The accumulator starts
    at the seed; each round is ``A(i) = HMAC(secret, A(i-1))`` and appends
    ``HMAC(secret, A(i) + seed)`` until enough bytes are produced.
    """
    total = sum(sizes)
    out = b""
    accum = seed
    while len(out) < total:
        accum = hmac_sha256(secret, accum)
        out += hmac_sha256(secret, accum + seed)
    parts = []
    for size in sizes:
        parts.append(out[:size])
        out = out[size:]
    return tuple(parts)


@dataclass(frozen=True)
class SecurityPolicy:
    """The parameters of one OPC UA security policy, enough to seal and open a
    chunk. ``name`` is the suffix after ``#`` in the URI — what a contract's
    ``security_policies`` writes; ``uri`` is what a channel opens with."""

    name: str
    uri: str
    symmetric_key_size: int          # AES key: 16 (AES-128) or 32 (AES-256)
    signature_key_size: int = 32     # HMAC-SHA256 key
    block_size: int = 16             # AES-CBC block / IV length
    nonce_length: int = 32           # secure-channel nonce
    asym_pss: bool = False           # asymmetric signature: PSS, else PKCS1v15
    oaep_sha256: bool = False        # OAEP hash: SHA256, else SHA1

    def derive_keys(self, secret: bytes, seed: bytes) -> Tuple[bytes, bytes, bytes]:
        """``(signing_key, encrypting_key, iv)`` for the chunks one side sends:
        *secret* is the other side's nonce, *seed* the sender's own."""
        return p_sha256(secret, seed,  # type: ignore[return-value]
                        self.signature_key_size, self.symmetric_key_size,
                        self.block_size)

    # -- symmetric ------------------------------------------------------------

    def sym_sign(self, signing_key: bytes, data: bytes) -> bytes:
        return hmac_sha256(signing_key, data)

    def sym_verify(self, signing_key: bytes, data: bytes, signature: bytes) -> bool:
        return _hmac.compare_digest(hmac_sha256(signing_key, data), signature)

    def sym_encrypt(self, key: bytes, iv: bytes, plaintext: bytes) -> bytes:
        # Every chunk is its own CBC run from the derived IV (6.7.5).
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(plaintext) + enc.finalize()

    def sym_decrypt(self, key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(ciphertext) + dec.finalize()

    # -- asymmetric -----------------------------------------------------------

    def _oaep(self) -> padding.OAEP:
        algo: hashes.HashAlgorithm = hashes.SHA256() if self.oaep_sha256 else hashes.SHA1()
        return padding.OAEP(mgf=padding.MGF1(algorithm=algo), algorithm=algo, label=None)

    def _pss(self) -> padding.PSS:
        return padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                           salt_length=hashes.SHA256.digest_size)

    def asym_encrypt(self, public_key: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
        return public_key.encrypt(plaintext, self._oaep())

    def asym_decrypt(self, private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
        return private_key.decrypt(ciphertext, self._oaep())

    def asym_sign(self, private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
        pad = self._pss() if self.asym_pss else padding.PKCS1v15()
        return private_key.sign(data, pad, hashes.SHA256())

    def asym_verify(self, public_key: rsa.RSAPublicKey, data: bytes,
                    signature: bytes) -> bool:
        pad = self._pss() if self.asym_pss else padding.PKCS1v15()
        try:
            public_key.verify(signature, data, pad, hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    def asym_plaintext_block(self, public_key: rsa.RSAPublicKey) -> int:
        """The most plaintext one RSA-OAEP block carries for *public_key*."""
        hlen = (sha256() if self.oaep_sha256 else sha1()).digest_size
        return public_key.key_size // 8 - 2 * hlen - 2


BASIC256SHA256 = SecurityPolicy(
    name="Basic256Sha256", uri=POLICY_URI_PREFIX + "Basic256Sha256",
    symmetric_key_size=32)
AES128SHA256RSAOAEP = SecurityPolicy(
    name="Aes128_Sha256_RsaOaep", uri=POLICY_URI_PREFIX + "Aes128_Sha256_RsaOaep",
    symmetric_key_size=16)
AES256SHA256RSAPSS = SecurityPolicy(
    name="Aes256_Sha256_RsaPss", uri=POLICY_URI_PREFIX + "Aes256_Sha256_RsaPss",
    symmetric_key_size=32, asym_pss=True, oaep_sha256=True)

#: The policies the proxy can terminate, by full URI and by short name. The
#: deprecated Basic128Rsa15 and Basic256 are not here: a contract that names them
#: gets them relayed unseen, never terminated.
TERMINATING_POLICIES = {}
for _p in (BASIC256SHA256, AES128SHA256RSAOAEP, AES256SHA256RSAPSS):
    TERMINATING_POLICIES[_p.uri] = _p
    TERMINATING_POLICIES[_p.name] = _p


def public_key_of(der_certificate: bytes) -> rsa.RSAPublicKey:
    """The RSA public key of a DER-encoded X.509 certificate."""
    from cryptography.x509 import load_der_x509_certificate
    key = load_der_x509_certificate(der_certificate).public_key()
    if not isinstance(key, rsa.RSAPublicKey):
        raise ChunkError("OPC UA security requires an RSA certificate")
    return key


# -- chunks -------------------------------------------------------------------


@dataclass(frozen=True)
class Chunk:
    """One chunk, opened. ``security_header`` is kept as the bytes it travels
    as: for an ``OPN`` the asymmetric header, for ``MSG``/``CLO`` the token id."""

    msg_type: bytes          # b"OPN", b"MSG" or b"CLO"
    chunk_type: bytes        # b"F", b"C" or b"A"
    channel_id: int
    security_header: bytes
    sequence_number: int
    request_id: int
    body: bytes


@dataclass(frozen=True)
class SymmetricKeys:
    """The keys of one direction of a channel. ``encrypt`` is False for a
    channel in mode Sign: its chunks are signed and travel in clear."""

    signing_key: bytes
    encrypting_key: bytes
    iv: bytes
    encrypt: bool = True

    @classmethod
    def derive(cls, policy: SecurityPolicy, secret: bytes, seed: bytes,
               encrypt: bool = True) -> "SymmetricKeys":
        return cls(*policy.derive_keys(secret, seed), encrypt=encrypt)


def _ua_string(value: Optional[bytes]) -> bytes:
    if value is None:
        return struct.pack("<i", -1)
    return struct.pack("<i", len(value)) + value


def _read_ua_string(data: bytes, at: int) -> Tuple[Optional[bytes], int]:
    if at + 4 > len(data):
        raise ChunkError("security header truncated")
    (length,) = struct.unpack_from("<i", data, at)
    at += 4
    if length == -1:
        return None, at
    if length < 0 or at + length > len(data):
        raise ChunkError("security header field overruns the chunk")
    return data[at:at + length], at + length


def asymmetric_header(policy_uri: str, sender_certificate: Optional[bytes],
                      receiver_thumbprint: Optional[bytes]) -> bytes:
    """The security header of an ``OPN``, as it travels."""
    return (_ua_string(policy_uri.encode("ascii")) + _ua_string(sender_certificate)
            + _ua_string(receiver_thumbprint))


def parse_asymmetric_header(data: bytes) -> Tuple[str, Optional[bytes], Optional[bytes], int]:
    """``(policy URI, sender certificate, receiver thumbprint, end offset)`` of an
    ``OPN`` chunk — readable before anything is decrypted, which is how the
    receiver learns which key verifies it."""
    uri, at = _read_ua_string(data, _HEADER_SIZE)
    if uri is None:
        raise ChunkError("open request names no security policy")
    cert, at = _read_ua_string(data, at)
    thumb, at = _read_ua_string(data, at)
    try:
        return uri.decode("ascii"), cert, thumb, at
    except UnicodeDecodeError:
        raise ChunkError("security policy URI is not ASCII") from None


def _padding(size: int, signature_size: int, plain_block: int, cipher_block: int) -> bytes:
    """The padding that brings ``size + padding + signature`` to a whole number
    of plaintext blocks: PaddingSize bytes of value PaddingSize, then the size
    byte, then — for a cipher block over 256 bytes — the size's high byte."""
    wide = cipher_block > 256
    rem = (size + signature_size + (2 if wide else 1)) % plain_block
    if rem:
        rem = plain_block - rem
    pad = bytes([rem & 0xFF]) * (rem + 1)
    if wide:
        pad += bytes([rem >> 8])
    return pad


def _strip_padding(data: bytes, cipher_block: int) -> bytes:
    if cipher_block > 256:
        if len(data) < 2:
            raise ChunkError("padding truncated")
        n = int.from_bytes(data[-2:], "little") + 2
    else:
        if not data:
            raise ChunkError("padding truncated")
        n = data[-1] + 1
    if n > len(data):
        raise ChunkError("padding longer than the chunk")
    return data[:-n]


def _header(data: bytes) -> Tuple[bytes, bytes, int, int]:
    if len(data) < _HEADER_SIZE:
        raise ChunkError("too short for a secure-channel header")
    kind, chunk, size, channel = _HEADER.unpack_from(data)
    if size != len(data):
        raise ChunkError(f"chunk declares {size} bytes and carries {len(data)}")
    if chunk not in (b"F", b"C", b"A"):
        raise ChunkError(f"chunk type {chunk!r} is not F, C or A")
    return kind, chunk, size, channel


def _seal(chunk: Chunk, *, signature_size: int, plain_block: int, cipher_block: int,
          encrypting: bool, sign: Callable[[bytes], bytes],
          encrypt: Callable[[bytes], bytes]) -> bytes:
    protected = _SEQUENCE.pack(chunk.sequence_number, chunk.request_id) + chunk.body
    if encrypting:
        protected += _padding(len(protected), signature_size, plain_block, cipher_block)
        blocks, rest = divmod(len(protected) + signature_size, plain_block)
        if rest:
            raise ChunkError("padding did not reach a whole block")
        payload_size = blocks * cipher_block
    else:
        payload_size = len(protected) + signature_size
    size = _HEADER_SIZE + len(chunk.security_header) + payload_size
    head = _HEADER.pack(chunk.msg_type, chunk.chunk_type, size, chunk.channel_id)
    signature = sign(head + chunk.security_header + protected)
    if len(signature) != signature_size:
        raise ChunkError("signature is not the size the policy announces")
    payload = protected + signature
    return head + chunk.security_header + (encrypt(payload) if encrypting else payload)


def _open(data: bytes, security_end: int, *, signature_size: int, cipher_block: int,
          encrypting: bool, decrypt: Callable[[bytes], bytes],
          verify: Callable[[bytes, bytes], bool]) -> Chunk:
    kind, chunk_type, _size, channel = _header(data)
    payload = data[security_end:]
    if encrypting:
        if not payload or len(payload) % cipher_block:
            raise ChunkError("encrypted part is not a whole number of blocks")
        try:
            plain = decrypt(payload)
        except ValueError:
            raise ChunkError("chunk does not decrypt under the channel's key") from None
    else:
        plain = payload
    if len(plain) < signature_size + _SEQUENCE.size:
        raise ChunkError("chunk too short for its sequence header and signature")
    signed, signature = plain[:-signature_size], plain[-signature_size:]
    if not verify(data[:security_end] + signed, signature):
        raise ChunkError("chunk signature does not verify")
    if encrypting:
        signed = _strip_padding(signed, cipher_block)
    if len(signed) < _SEQUENCE.size:
        raise ChunkError("chunk too short for its sequence header")
    seq, request = _SEQUENCE.unpack_from(signed)
    return Chunk(kind, chunk_type, channel, data[_HEADER_SIZE:security_end], seq,
                 request, signed[_SEQUENCE.size:])


def _blocks(data: bytes, size: int):
    return (data[i:i + size] for i in range(0, len(data), size))


def seal_asymmetric(policy: SecurityPolicy, chunk: Chunk,
                    sender_key: rsa.RSAPrivateKey,
                    receiver_key: rsa.RSAPublicKey) -> bytes:
    """An ``OPN`` chunk, signed with *sender_key* and encrypted to *receiver_key*.
    ``chunk.security_header`` is the asymmetric header (:func:`asymmetric_header`)."""
    plain_block = policy.asym_plaintext_block(receiver_key)
    return _seal(
        chunk, signature_size=sender_key.key_size // 8, plain_block=plain_block,
        cipher_block=receiver_key.key_size // 8, encrypting=True,
        sign=lambda d: policy.asym_sign(sender_key, d),
        encrypt=lambda d: b"".join(policy.asym_encrypt(receiver_key, b)
                                   for b in _blocks(d, plain_block)))


def open_asymmetric(policy: SecurityPolicy, data: bytes,
                    receiver_key: rsa.RSAPrivateKey,
                    sender_key: rsa.RSAPublicKey) -> Chunk:
    """Decrypt an ``OPN`` chunk with *receiver_key* and verify it with
    *sender_key* — the key of the certificate its header names."""
    kind = data[:3]
    if kind != b"OPN":
        raise ChunkError(f"{kind!r} is not an open request")
    uri, _cert, _thumb, end = parse_asymmetric_header(data)
    if uri != policy.uri:
        raise ChunkError(f"chunk is sealed under {uri}, not {policy.uri}")
    cipher_block = receiver_key.key_size // 8
    return _open(
        data, end, signature_size=sender_key.key_size // 8, cipher_block=cipher_block,
        encrypting=True,
        decrypt=lambda d: b"".join(policy.asym_decrypt(receiver_key, b)
                                   for b in _blocks(d, cipher_block)),
        verify=lambda d, s: policy.asym_verify(sender_key, d, s))


def seal_symmetric(policy: SecurityPolicy, chunk: Chunk, keys: SymmetricKeys) -> bytes:
    """A ``MSG`` or ``CLO`` chunk, signed and — in SignAndEncrypt — encrypted
    with the keys of the direction it travels in."""
    block = policy.block_size if keys.encrypt else 1
    return _seal(
        chunk, signature_size=_SYMMETRIC_SIGNATURE_SIZE, plain_block=block,
        cipher_block=block, encrypting=keys.encrypt,
        sign=lambda d: policy.sym_sign(keys.signing_key, d),
        encrypt=lambda d: policy.sym_encrypt(keys.encrypting_key, keys.iv, d))


def open_symmetric(policy: SecurityPolicy, data: bytes, keys: SymmetricKeys) -> Chunk:
    """Open a ``MSG`` or ``CLO`` chunk with the keys of the direction it came
    from; :class:`ChunkError` when it was not sealed with them."""
    kind = data[:3]
    if kind not in (b"MSG", b"CLO"):
        raise ChunkError(f"{kind!r} is not a symmetric message")
    return _open(
        data, _HEADER_SIZE + 4, signature_size=_SYMMETRIC_SIGNATURE_SIZE,
        cipher_block=policy.block_size, encrypting=keys.encrypt,
        decrypt=lambda d: policy.sym_decrypt(keys.encrypting_key, keys.iv, d),
        verify=lambda d, s: policy.sym_verify(keys.signing_key, d, s))


def token_id(chunk: Chunk) -> int:
    """The security token a ``MSG``/``CLO`` chunk was sealed under."""
    return struct.unpack("<I", chunk.security_header)[0]


def seal_clear(chunk: Chunk) -> bytes:
    """A chunk of a channel in ``SecurityPolicy None``: nothing is signed,
    padded or encrypted, so the chunk is its two headers and its body.

    This is how a server is asked for its endpoints — the one question that has
    to be answered before any secure channel exists to ask it on."""
    protected = _SEQUENCE.pack(chunk.sequence_number, chunk.request_id) + chunk.body
    size = _HEADER_SIZE + len(chunk.security_header) + len(protected)
    return (_HEADER.pack(chunk.msg_type, chunk.chunk_type, size, chunk.channel_id)
            + chunk.security_header + protected)


def open_clear(data: bytes) -> Chunk:
    """A chunk received on a channel in ``SecurityPolicy None``."""
    kind, chunk_type, _size, channel = _header(data)
    if kind == b"OPN":
        _uri, _cert, _thumb, end = parse_asymmetric_header(data)
    elif kind in (b"MSG", b"CLO"):
        end = _HEADER_SIZE + 4
    else:
        raise ChunkError(f"{kind!r} is not a chunk of a secure channel")
    if len(data) < end + _SEQUENCE.size:
        raise ChunkError("chunk too short for its sequence header")
    seq, request = _SEQUENCE.unpack_from(data, end)
    return Chunk(kind, chunk_type, channel, data[_HEADER_SIZE:end], seq, request,
                 data[end + _SEQUENCE.size:])
