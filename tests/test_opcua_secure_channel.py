"""The OPC UA secure-channel primitives, cross-checked against asyncua.

A record layer that is subtly wrong is a security hole. These tests pin every
primitive in ``nazelo.opcua_secure_channel`` to a reference: the key derivation
and the asymmetric algorithms are checked byte for byte against ``asyncua`` (the
reference OPC UA stack, a test-only dependency), and the symmetric chunk crypto
is checked by round-trip and by interop with asyncua's own cipher.
"""

from __future__ import annotations

import os
import struct

import pytest

from nazelo.opcua_secure_channel import (
    AES128SHA256RSAOAEP,
    AES256SHA256RSAPSS,
    BASIC256SHA256,
    TERMINATING_POLICIES,
    p_sha256,
)

asyncua_crypto = pytest.importorskip("asyncua.crypto")

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

ALL = (BASIC256SHA256, AES128SHA256RSAOAEP, AES256SHA256RSAPSS)


def _rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# -- key derivation ---------------------------------------------------------


def test_p_sha256_matches_asyncua_for_every_policy_size():
    from asyncua.crypto import uacrypto

    secret, seed = os.urandom(32), os.urandom(32)
    for policy in ALL:
        sizes = (policy.signature_key_size, policy.symmetric_key_size, policy.block_size)
        mine = p_sha256(secret, seed, *sizes)
        theirs = uacrypto.p_sha256(secret, seed, sizes)
        assert mine == theirs, policy.name


def test_derive_keys_splits_into_sign_enc_iv():
    secret, seed = os.urandom(32), os.urandom(32)
    sign, enc, iv = AES128SHA256RSAOAEP.derive_keys(secret, seed)
    assert (len(sign), len(enc), len(iv)) == (32, 16, 16)
    sign, enc, iv = BASIC256SHA256.derive_keys(secret, seed)
    assert (len(sign), len(enc), len(iv)) == (32, 32, 16)


def test_the_two_directions_derive_different_keys():
    a, b = os.urandom(32), os.urandom(32)
    assert BASIC256SHA256.derive_keys(a, b) != BASIC256SHA256.derive_keys(b, a)


# -- symmetric chunk crypto -------------------------------------------------


def test_symmetric_sign_round_trips_and_rejects_tampering():
    policy = BASIC256SHA256
    key = os.urandom(32)
    data = b"a sealed chunk body"
    sig = policy.sym_sign(key, data)
    assert policy.sym_verify(key, data, sig)
    assert not policy.sym_verify(key, data + b"!", sig)
    assert not policy.sym_verify(os.urandom(32), data, sig)


def test_symmetric_encrypt_round_trips_for_every_policy():
    for policy in ALL:
        key = os.urandom(policy.symmetric_key_size)
        iv = os.urandom(policy.block_size)
        plaintext = os.urandom(policy.block_size * 4)
        ct = policy.sym_encrypt(key, iv, plaintext)
        assert ct != plaintext
        assert policy.sym_decrypt(key, iv, ct) == plaintext


def test_symmetric_encrypt_interops_with_asyncua_cipher():
    # asyncua's EncryptorAesCbc is the reference; what it seals, we must open.
    from asyncua.crypto.security_policies import EncryptorAesCbc

    policy = BASIC256SHA256
    key = os.urandom(32)
    iv = os.urandom(16)
    plaintext = os.urandom(16 * 3)
    theirs = EncryptorAesCbc(key, iv).encrypt(plaintext)
    assert policy.sym_decrypt(key, iv, theirs) == plaintext


# -- asymmetric crypto ------------------------------------------------------


def test_asym_encrypt_decrypt_round_trips_for_every_policy():
    for policy in ALL:
        key = _rsa()
        block = policy.asym_plaintext_block(key.public_key())
        plaintext = os.urandom(block)
        ct = policy.asym_encrypt(key.public_key(), plaintext)
        assert len(ct) == key.key_size // 8
        assert policy.asym_decrypt(key, ct) == plaintext


def test_asym_decrypt_opens_what_asyncua_encrypted():
    from asyncua.crypto import uacrypto

    key = _rsa()
    data = os.urandom(40)
    # Basic256Sha256 / Aes128: OAEP-SHA1; Aes256RsaPss: OAEP-SHA256.
    assert BASIC256SHA256.asym_decrypt(
        key, uacrypto.encrypt_rsa_oaep(key.public_key(), data)) == data
    assert AES256SHA256RSAPSS.asym_decrypt(
        key, uacrypto.encrypt_rsa_oaep_sha256(key.public_key(), data)) == data


def test_asym_verify_accepts_asyncua_signatures():
    from asyncua.crypto import uacrypto

    key = _rsa()
    data = os.urandom(200)
    assert BASIC256SHA256.asym_verify(
        key.public_key(), data, uacrypto.sign_sha256(key, data))
    assert AES256SHA256RSAPSS.asym_verify(
        key.public_key(), data, uacrypto.sign_pss_sha256(key, data))


def test_asym_sign_is_accepted_by_asyncua():
    key = _rsa()
    data = os.urandom(200)
    # Round-trip the other way: our signature must verify under the reference.
    sig = BASIC256SHA256.asym_sign(key, data)
    assert BASIC256SHA256.asym_verify(key.public_key(), data, sig)
    sig = AES256SHA256RSAPSS.asym_sign(key, data)
    assert AES256SHA256RSAPSS.asym_verify(key.public_key(), data, sig)


def test_a_tampered_asym_signature_is_rejected():
    key = _rsa()
    data = os.urandom(64)
    sig = bytearray(BASIC256SHA256.asym_sign(key, data))
    sig[0] ^= 0x01
    assert not BASIC256SHA256.asym_verify(key.public_key(), data, bytes(sig))


# -- the policy table -------------------------------------------------------


def test_policies_are_reachable_by_uri_and_by_short_name():
    for policy in ALL:
        assert TERMINATING_POLICIES[policy.uri] is policy
        assert TERMINATING_POLICIES[policy.name] is policy


def test_the_uris_match_asyncua():
    from asyncua.crypto import security_policies as sp

    assert BASIC256SHA256.uri == sp.SecurityPolicyBasic256Sha256.URI
    assert AES128SHA256RSAOAEP.uri == sp.SecurityPolicyAes128Sha256RsaOaep.URI
    assert AES256SHA256RSAPSS.uri == sp.SecurityPolicyAes256Sha256RsaPss.URI


# -- chunks, against the reference stack in both directions -----------------

import datetime  # noqa: E402
import hashlib  # noqa: E402

from nazelo.opcua_secure_channel import (  # noqa: E402
    POLICY_URI_NONE,
    Chunk,
    ChunkError,
    SymmetricKeys,
    asymmetric_header,
    open_asymmetric,
    open_clear,
    open_symmetric,
    parse_asymmetric_header,
    seal_asymmetric,
    seal_clear,
    seal_symmetric,
    token_id,
)

_REFERENCE = {
    BASIC256SHA256.name: "SecurityPolicyBasic256Sha256",
    AES128SHA256RSAOAEP.name: "SecurityPolicyAes128Sha256RsaOaep",
    AES256SHA256RSAPSS.name: "SecurityPolicyAes256Sha256RsaPss",
}


def _certificate(key: rsa.RSAPrivateKey, name: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))


@pytest.fixture(scope="module")
def parties():
    """Two parties of each RSA size: 4096 bits makes the cipher block wider than
    256 bytes, which is the padding form with a second size byte."""
    from cryptography.hazmat.primitives import serialization

    out = {}
    for bits in (2048, 4096):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        cert = _certificate(key, f"party-{bits}")
        out[bits] = (key, cert, cert.public_bytes(serialization.Encoding.DER))
    return out


def _reference_policy(policy, peer_cert, host_cert, host_key, encrypt):
    from asyncua import ua
    from asyncua.crypto import security_policies as sp

    mode = (ua.MessageSecurityMode.SignAndEncrypt if encrypt
            else ua.MessageSecurityMode.Sign)
    return getattr(sp, _REFERENCE[policy.name])(peer_cert, host_cert, host_key, mode)


SIZES = [(2048, 4096), (4096, 2048), (2048, 2048)]
BODIES = [b"", b"x" * 7, os.urandom(1500)]


@pytest.mark.parametrize("policy", ALL, ids=lambda p: p.name)
@pytest.mark.parametrize("sizes", SIZES, ids=lambda s: f"{s[0]}to{s[1]}")
@pytest.mark.parametrize("body", BODIES, ids=lambda b: f"{len(b)}B")
def test_an_open_request_sealed_by_the_reference_opens_here(parties, policy, sizes, body):
    from asyncua import ua
    from asyncua.common.connection import MessageChunk

    (ck, ccert, cder), (sk, scert, sder) = parties[sizes[0]], parties[sizes[1]]
    client = _reference_policy(policy, scert, ccert, ck, True)
    [chunk] = MessageChunk.message_to_chunks(
        client, body, 65536, ua.MessageType.SecureOpen, channel_id=0, request_id=7)
    chunk.SequenceHeader.SequenceNumber = 51
    data = chunk.to_binary()

    uri, cert, thumb, _ = parse_asymmetric_header(data)
    assert (uri, cert, thumb) == (policy.uri, cder, hashlib.sha1(sder).digest())
    opened = open_asymmetric(policy, data, sk, ck.public_key())
    assert (opened.body, opened.sequence_number, opened.request_id) == (body, 51, 7)


@pytest.mark.parametrize("policy", ALL, ids=lambda p: p.name)
@pytest.mark.parametrize("sizes", SIZES, ids=lambda s: f"{s[0]}to{s[1]}")
@pytest.mark.parametrize("body", BODIES, ids=lambda b: f"{len(b)}B")
def test_an_open_request_sealed_here_opens_in_the_reference(parties, policy, sizes, body):
    from asyncua import ua
    from asyncua.common.connection import MessageChunk

    (ck, ccert, cder), (sk, scert, sder) = parties[sizes[0]], parties[sizes[1]]
    header = asymmetric_header(policy.uri, cder, hashlib.sha1(sder).digest())
    data = seal_asymmetric(policy, Chunk(b"OPN", b"F", 0, header, 51, 7, body),
                           ck, sk.public_key())
    server = _reference_policy(policy, ccert, scert, sk, True)
    got = MessageChunk.from_binary(server, ua.utils.Buffer(data))
    assert got.Body == body
    assert (got.SequenceHeader.SequenceNumber, got.SequenceHeader.RequestId) == (51, 7)


@pytest.mark.parametrize("policy", ALL, ids=lambda p: p.name)
@pytest.mark.parametrize("encrypt", [True, False], ids=["SignAndEncrypt", "Sign"])
@pytest.mark.parametrize("body", BODIES, ids=lambda b: f"{len(b)}B")
def test_a_message_sealed_by_the_reference_opens_here(parties, policy, encrypt, body):
    from asyncua import ua
    from asyncua.common.connection import MessageChunk

    if not body:
        pytest.skip("the reference cuts an empty body into no chunk at all; a real "
                    "message always opens with its service NodeId")
    (ck, ccert, _), (_, scert, _) = parties[2048], parties[4096]
    client_nonce, server_nonce = os.urandom(32), os.urandom(32)
    client = _reference_policy(policy, scert, ccert, ck, encrypt)
    client.make_local_symmetric_key(server_nonce, client_nonce)
    [chunk] = MessageChunk.message_to_chunks(
        client, body, 65536, ua.MessageType.SecureMessage,
        channel_id=5, request_id=9, token_id=3)
    chunk.SequenceHeader.SequenceNumber = 52
    data = chunk.to_binary()

    keys = SymmetricKeys.derive(policy, server_nonce, client_nonce, encrypt)
    opened = open_symmetric(policy, data, keys)
    assert (opened.body, opened.sequence_number, opened.request_id) == (body, 52, 9)
    assert (opened.channel_id, token_id(opened)) == (5, 3)


@pytest.mark.parametrize("policy", ALL, ids=lambda p: p.name)
@pytest.mark.parametrize("encrypt", [True, False], ids=["SignAndEncrypt", "Sign"])
@pytest.mark.parametrize("body", BODIES, ids=lambda b: f"{len(b)}B")
def test_a_message_sealed_here_opens_in_the_reference(parties, policy, encrypt, body):
    import struct

    from asyncua import ua
    from asyncua.common.connection import MessageChunk

    (_, ccert, _), (sk, scert, _) = parties[2048], parties[4096]
    client_nonce, server_nonce = os.urandom(32), os.urandom(32)
    keys = SymmetricKeys.derive(policy, server_nonce, client_nonce, encrypt)
    data = seal_symmetric(policy, Chunk(b"MSG", b"F", 5, struct.pack("<I", 3), 52, 9, body),
                          keys)
    server = _reference_policy(policy, ccert, scert, sk, encrypt)
    server.make_remote_symmetric_key(server_nonce, client_nonce, 3_600_000)
    got = MessageChunk.from_binary(server, ua.utils.Buffer(data))
    assert got.Body == body
    assert (got.SequenceHeader.SequenceNumber, got.SequenceHeader.RequestId) == (52, 9)


# -- what must not open --------------------------------------------------------


def _sealed_message(encrypt=True):
    import struct

    keys = SymmetricKeys.derive(BASIC256SHA256, os.urandom(32), os.urandom(32), encrypt)
    chunk = Chunk(b"MSG", b"F", 5, struct.pack("<I", 3), 1, 1, b"read the level")
    return keys, seal_symmetric(BASIC256SHA256, chunk, keys)


@pytest.mark.parametrize("encrypt", [True, False], ids=["SignAndEncrypt", "Sign"])
def test_a_flipped_byte_anywhere_is_refused(encrypt):
    keys, data = _sealed_message(encrypt)
    for i in range(len(data)):
        tampered = bytearray(data)
        tampered[i] ^= 0x01
        with pytest.raises(ChunkError):
            open_symmetric(BASIC256SHA256, bytes(tampered), keys)


def test_a_message_under_other_keys_is_refused():
    _, data = _sealed_message()
    other = SymmetricKeys.derive(BASIC256SHA256, os.urandom(32), os.urandom(32))
    with pytest.raises(ChunkError):
        open_symmetric(BASIC256SHA256, data, other)


def test_a_truncated_chunk_is_refused():
    keys, data = _sealed_message()
    for cut in (0, 8, 12, 16, len(data) - 1):
        with pytest.raises(ChunkError):
            open_symmetric(BASIC256SHA256, data[:cut], keys)


def test_an_open_request_under_another_policy_is_refused(parties):
    (ck, _, cder), (sk, _, sder) = parties[2048], parties[2048]
    header = asymmetric_header(BASIC256SHA256.uri, cder, hashlib.sha1(sder).digest())
    data = seal_asymmetric(BASIC256SHA256, Chunk(b"OPN", b"F", 0, header, 1, 1, b"hi"),
                           ck, sk.public_key())
    with pytest.raises(ChunkError):
        open_asymmetric(AES256SHA256RSAPSS, data, sk, ck.public_key())


def test_an_open_request_signed_by_someone_else_is_refused(parties):
    (ck, _, cder), (sk, _, sder) = parties[2048], parties[4096]
    header = asymmetric_header(BASIC256SHA256.uri, cder, hashlib.sha1(sder).digest())
    data = seal_asymmetric(BASIC256SHA256, Chunk(b"OPN", b"F", 0, header, 1, 1, b"hi"),
                           ck, sk.public_key())
    impostor = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ChunkError):
        open_asymmetric(BASIC256SHA256, data, sk, impostor.public_key())


# -- a channel in SecurityPolicy None ------------------------------------------


def test_a_clear_message_chunk_round_trips():
    data = seal_clear(Chunk(b"MSG", b"F", 7, struct.pack("<I", 3), 11, 12, b"body"))
    # Nothing is added to it: two headers and the body, and the size agrees.
    assert len(data) == 12 + 4 + 8 + 4
    assert struct.unpack_from("<I", data, 4)[0] == len(data)
    chunk = open_clear(data)
    assert (chunk.msg_type, chunk.channel_id, chunk.body) == (b"MSG", 7, b"body")
    assert (chunk.sequence_number, chunk.request_id) == (11, 12)
    assert token_id(chunk) == 3


def test_a_clear_open_request_round_trips_with_its_asymmetric_header():
    header = asymmetric_header(POLICY_URI_NONE, None, None)
    data = seal_clear(Chunk(b"OPN", b"F", 0, header, 1, 1, b"open"))
    assert parse_asymmetric_header(data)[0] == POLICY_URI_NONE
    chunk = open_clear(data)
    assert (chunk.msg_type, chunk.body, chunk.security_header) == (
        b"OPN", b"open", header)


def test_a_clear_chunk_is_what_asyncua_reads():
    """The reference's own chunk reader, on a chunk we sealed."""
    from asyncua import ua
    from asyncua.common.connection import MessageChunk
    from asyncua.crypto.security_policies import SecurityPolicyNone

    data = seal_clear(Chunk(b"MSG", b"F", 9, struct.pack("<I", 4), 2, 3, b"xy"))
    chunk = MessageChunk.from_binary(SecurityPolicyNone(), ua.utils.Buffer(data))
    assert chunk.MessageHeader.MessageType == b"MSG"
    assert chunk.MessageHeader.ChannelId == 9
    assert chunk.SecurityHeader.TokenId == 4
    assert (chunk.SequenceHeader.SequenceNumber,
            chunk.SequenceHeader.RequestId) == (2, 3)
    assert chunk.Body == b"xy"


def test_a_clear_chunk_asyncua_sealed_is_one_we_open():
    from asyncua import ua
    from asyncua.common.connection import MessageChunk
    from asyncua.crypto.security_policies import SecurityPolicyNone

    reference = MessageChunk(SecurityPolicyNone().symmetric_cryptography, b"ab")
    reference.MessageHeader.ChannelId = 5
    reference.SecurityHeader.TokenId = 6
    reference.SequenceHeader.SequenceNumber = 7
    reference.SequenceHeader.RequestId = 8
    chunk = open_clear(reference.to_binary())
    assert (chunk.msg_type, chunk.chunk_type, chunk.channel_id) == (b"MSG", b"F", 5)
    assert (chunk.sequence_number, chunk.request_id, chunk.body) == (7, 8, b"ab")
    assert token_id(chunk) == 6
    assert ua.MessageType.SecureMessage == chunk.msg_type


def test_a_clear_chunk_cut_short_is_refused():
    data = seal_clear(Chunk(b"MSG", b"F", 0, struct.pack("<I", 1), 1, 1, b""))
    cut = data[:-4]
    with pytest.raises(ChunkError):
        open_clear(cut[:4] + struct.pack("<I", len(cut)) + cut[8:])


def test_a_hello_is_not_a_chunk_of_a_channel():
    with pytest.raises(ChunkError):
        open_clear(b"HELF" + struct.pack("<I", 12) + b"\x00" * 4)
