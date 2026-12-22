"""The walker that finds the fields a terminated OPC UA channel must splice.

It reads a body only as far as the field it replaces, so what it must get right
is where each structure ends. Every layout here is checked against a message
the reference stack encoded, and every truncation is checked to raise rather
than to return a plausible offset — an offset that is wrong by two bytes would
splice a certificate into the middle of another field.
"""

from __future__ import annotations

import pytest

from nazelo import opcua_binary as uab

asyncua = pytest.importorskip("asyncua")


# -- the primitives ------------------------------------------------------------


def test_a_string_round_trips_and_a_null_is_not_an_empty_one():
    assert uab.read_bytes(uab.encode_bytes(b"level"), 0) == (b"level", 9)
    assert uab.read_bytes(uab.encode_bytes(b""), 0) == (b"", 4)
    assert uab.read_bytes(uab.encode_bytes(None), 0) == (None, 4)


def test_a_length_past_the_body_is_refused():
    for data in (b"", b"\x05", b"\x05\x00\x00\x00abc"):
        with pytest.raises(uab.BodyError):
            uab.read_bytes(data, 0)


def test_a_negative_length_that_is_not_null_is_refused():
    with pytest.raises(uab.BodyError):
        uab.read_bytes((-7).to_bytes(4, "little", signed=True), 0)


def test_every_node_id_encoding_is_walked_to_its_end():
    import uuid

    from asyncua import ua
    from asyncua.ua.ua_binary import nodeid_to_binary

    for node in (ua.NodeId(42), ua.NodeId(42, 3), ua.NodeId(70000, 300),
                 ua.NodeId("tag", 2), ua.NodeId(b"\x01\x02\x03", 4),
                 ua.NodeId(uuid.uuid4(), 5)):
        data = nodeid_to_binary(node)
        assert uab.skip_node_id(data + b"tail", 0) == len(data), node


def test_a_truncated_node_id_is_refused():
    from asyncua import ua
    from asyncua.ua.ua_binary import nodeid_to_binary

    data = nodeid_to_binary(ua.NodeId("a-long-string-identifier", 7))
    for cut in range(1, len(data)):
        with pytest.raises(uab.BodyError):
            uab.skip_node_id(data[:cut], 0)


def test_a_node_id_encoding_the_standard_does_not_define_is_refused():
    with pytest.raises(uab.BodyError):
        uab.skip_node_id(b"\x09\x00\x00", 0)


# -- the structures, against bodies the reference encoded ----------------------


def _binary(value) -> bytes:
    from asyncua.ua.ua_binary import struct_to_binary

    return struct_to_binary(value)


def test_a_request_header_is_walked_to_its_end():
    from asyncua import ua

    header = ua.RequestHeader()
    header.AuthenticationToken = ua.NodeId(b"\x07" * 16, 1)
    header.RequestHandle = 9
    header.AuditEntryId = "an-audit-entry"
    data = _binary(header)
    assert uab.skip_request_header(data + b"tail", 0) == len(data)
    assert uab.request_handle(data, 0) == 9


def test_a_response_header_is_walked_to_its_end():
    from asyncua import ua

    header = ua.ResponseHeader()
    header.ServiceResult = ua.StatusCode(ua.StatusCodes.BadUserAccessDenied)
    header.StringTable = ["one", "two"]
    data = _binary(header)
    assert uab.skip_response_header(data + b"tail", 0) == len(data)


def test_a_diagnostic_info_is_walked_through_its_nested_one():
    """Its fields are whichever its mask names, an inner diagnostic info among
    them — so this structure's length hangs on one byte."""
    from asyncua import ua

    nested = ua.DiagnosticInfo(AdditionalInfo="deeper")
    for data in (
        _binary(ua.DiagnosticInfo()),
        _binary(ua.DiagnosticInfo(AdditionalInfo="why")),
        _binary(ua.DiagnosticInfo(AdditionalInfo="why",
                                  InnerStatusCode=ua.StatusCode(0x80010000))),
        # The reference derives the mask from the fields it was given and
        # cannot encode a nested one at all, so the outer mask (0x40: an inner
        # diagnostic info and nothing else) is the one byte written here.
        b"\x40" + _binary(nested),
    ):
        assert uab.skip_diagnostic_info(data + b"tail", 0) == len(data), data


def test_an_application_description_is_walked_to_its_end():
    from asyncua import ua

    desc = ua.ApplicationDescription()
    desc.ApplicationUri = "urn:nazelo:test"
    desc.ApplicationName = ua.LocalizedText("A server", "en")
    desc.DiscoveryUrls = ["opc.tcp://a:4840", "opc.tcp://b:4840"]
    data = _binary(desc)
    assert uab.skip_application_description(data + b"tail", 0) == len(data)


def test_an_endpoint_description_names_where_its_certificate_sits():
    from asyncua import ua

    endpoint = ua.EndpointDescription()
    endpoint.EndpointUrl = "opc.tcp://127.0.0.1:4840/plc"
    endpoint.Server = ua.ApplicationDescription(ApplicationUri="urn:nazelo:test")
    endpoint.ServerCertificate = b"\x30\x82DER"
    endpoint.SecurityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#Sign"
    endpoint.UserIdentityTokens = [
        ua.UserTokenPolicy(PolicyId="anonymous"),
        ua.UserTokenPolicy(PolicyId="username", IssuedTokenType="t"),
    ]
    data = _binary(endpoint)
    cert_at, cert_end, end = uab.endpoint_description(data + b"tail", 0)
    assert end == len(data)
    assert uab.read_bytes(data, cert_at)[0] == endpoint.ServerCertificate
    assert cert_end == cert_at + 4 + len(endpoint.ServerCertificate)


def test_an_endpoint_description_is_also_read_for_its_terms():
    """What a ``GetEndpoints`` answer is read for: the certificate and the
    security it goes with, rather than where they sit."""
    from asyncua import ua

    endpoint = ua.EndpointDescription()
    endpoint.EndpointUrl = "opc.tcp://127.0.0.1:4840/plc"
    endpoint.Server = ua.ApplicationDescription(ApplicationUri="urn:nazelo:test")
    endpoint.ServerCertificate = b"\x30\x82DER"
    endpoint.SecurityMode = ua.MessageSecurityMode.SignAndEncrypt
    endpoint.SecurityPolicyUri = \
        "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
    data = _binary(endpoint)
    certificate, mode, policy_uri, end = uab.endpoint_terms(data + b"tail", 0)
    assert certificate == endpoint.ServerCertificate
    assert mode == ua.MessageSecurityMode.SignAndEncrypt.value
    assert policy_uri == endpoint.SecurityPolicyUri.encode()
    assert end == len(data)


def test_an_endpoint_with_no_certificate_reads_as_none():
    from asyncua import ua

    data = _binary(ua.EndpointDescription(EndpointUrl="opc.tcp://a"))
    certificate, _mode, _uri, end = uab.endpoint_terms(data, 0)
    assert certificate is None
    assert end == len(data)


def test_a_response_header_is_read_for_its_service_result():
    from asyncua import ua

    header = ua.ResponseHeader(ServiceResult=ua.StatusCode(0x80070000))
    data = _binary(header)
    result, end = uab.response_header(data + b"tail", 0)
    assert result == 0x80070000
    assert end == len(data) == uab.skip_response_header(data, 0)


def test_an_extension_object_is_walked_with_a_body_and_without_one():
    from asyncua import ua
    from asyncua.ua.ua_binary import extensionobject_to_binary

    for body in (None, ua.AnonymousIdentityToken(PolicyId="x"),
                 ua.UserNameIdentityToken(UserName="operator", Password=b"pw")):
        data = extensionobject_to_binary(body)
        assert uab.skip_extension_object(data + b"tail", 0) == len(data), body


def test_a_create_session_response_is_walked_down_to_its_signature():
    """The field the proxy re-signs sits behind two arrays of structures, which
    is why the walker has to know every one of them."""
    from asyncua import ua

    params = ua.CreateSessionResult()
    params.SessionId = ua.NodeId(7, 1)
    params.AuthenticationToken = ua.NodeId(b"\x01" * 32, 1)
    params.ServerNonce = b"\x02" * 32
    params.ServerCertificate = b"\x30\x82server"
    params.ServerEndpoints = [
        ua.EndpointDescription(EndpointUrl="opc.tcp://a", ServerCertificate=b"\x30one"),
        ua.EndpointDescription(EndpointUrl="opc.tcp://b", ServerCertificate=b"\x30two"),
    ]
    params.ServerSoftwareCertificates = [
        ua.SignedSoftwareCertificate(CertificateData=b"c", Signature=b"s")]
    params.ServerSignature = ua.SignatureData(Algorithm="an-algorithm",
                                              Signature=b"a-signature")
    data = _binary(params)

    at = 0                                                 # no node id: the body
    at = uab.skip_node_id(data, at)                        # session id
    at = uab.skip_node_id(data, at)                        # authentication token
    at = uab.skip(data, at, 8, "a session timeout")
    nonce, at = uab.read_bytes(data, at)
    assert nonce == params.ServerNonce
    cert_at = at
    cert, at = uab.read_bytes(data, at)
    assert cert == params.ServerCertificate
    count, at = uab.array_count(data, at)
    assert count == 2
    for expected in (b"\x30one", b"\x30two"):
        ep_at, _ep_end, at = uab.endpoint_description(data, at)
        assert uab.read_bytes(data, ep_at)[0] == expected
    at = uab.skip_signed_software_certificates(data, at)
    algorithm, signature, at = uab.signature_data(data, at)
    assert (algorithm, signature) == (b"an-algorithm", b"a-signature")
    assert at == len(data) - 4                             # the max message size
    assert cert_at < at


# -- splicing ------------------------------------------------------------------


def test_a_splice_replaces_only_what_it_was_given():
    body = b"....XXXX....YY...."
    splice = uab.Splice(body)
    splice.replace(4, 8, b"a")
    splice.replace(12, 14, b"bb")
    assert splice.apply() == b"....a....bb...."


def test_two_splices_over_the_same_bytes_are_refused():
    splice = uab.Splice(b"0123456789")
    splice.replace(2, 6, b"x")
    splice.replace(4, 8, b"y")
    with pytest.raises(uab.BodyError):
        splice.apply()
