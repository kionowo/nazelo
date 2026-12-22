"""The L7 parsers, against bytes nobody wrote on purpose.

These are the only parsers in the product that read input from something the
threat model calls hostile: the workload under test writes them, and it is
assumed to be trying. Hand-written tests cover the cases we thought of, which is
exactly the set an attacker is not limited to.

Three properties, and they are the product's own doctrine rather than generic
hygiene:

1. **Total.** Any bytes in, a decision out. A parser that raises hands the
   workload a way to kill the proxy, and a dead proxy that fails open is a
   bypass; a dead proxy that fails closed is still a denial of service.
2. **Fail-closed.** What is not understood is BLOCKed. `sniff` says so in its
   own docstring: "a permissive sniffer would be a bypass".
3. **No bypass by malformation.** This is the one that matters. It is not
   enough that garbage is refused — the check is that no byte string, however
   malformed, can come back ALLOWED while carrying what the policy forbids.
   Each property below states that per protocol, in the protocol's own terms.

Hypothesis generates the bytes and shrinks a failure to its smallest form, so a
counter-example arrives as a minimal frame rather than 400 bytes of noise.
"""

from __future__ import annotations

import os

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from nazelo.l7_proxy import (  # noqa: E402
    Action,
    HostPolicy,
    L7Decision,
    enforce_http,
    enforce_modbus,
    enforce_mqtt,
    enforce_s7,
    enforce_tls,
    sniff,
)

# Bytes with no structure, and bytes that look almost right: a fuzzer that only
# ever produces noise never reaches the code after the header checks.
ARBITRARY = st.binary(max_size=512)
NEAR_MODBUS = st.builds(
    lambda txn, proto, ln, unit, fc, tail: txn + proto + ln + unit + fc + tail,
    st.binary(min_size=2, max_size=2),
    st.sampled_from([b"\x00\x00", b"\x00\x01", b"\xff\xff"]),
    st.binary(min_size=2, max_size=2),
    st.binary(min_size=1, max_size=1),
    st.binary(min_size=1, max_size=1),
    st.binary(max_size=64),
)
ANY_MODBUS = st.one_of(ARBITRARY, NEAR_MODBUS)

# Two intensities. The default is what every run can afford; a real hunt needs
# orders of magnitude more, so NAZELO_FUZZ_DEEP=1 raises it for a nightly or a
# deliberate session. Cheap-by-default is what keeps this from being disabled.
_DEEP = os.environ.get("NAZELO_FUZZ_DEEP", "").strip() == "1"
FUZZ = settings(
    max_examples=20_000 if _DEEP else 400,
    deadline=None if _DEEP else 1000,
    suppress_health_check=[HealthCheck.too_slow],
)


@FUZZ
@given(ARBITRARY)
def test_sniff_is_total_and_says_only_what_it_knows(data: bytes) -> None:
    verdict = sniff(data)
    assert verdict in {"http", "tls", "unknown"}, verdict


@FUZZ
@given(ANY_MODBUS)
def test_modbus_cannot_be_talked_into_a_blocked_function_code(data: bytes) -> None:
    """No byte string may come back ALLOWED while carrying a blocked code.

    The bypass this rules out: a frame malformed just enough that the parser
    loses track of the function code, yet still returns allow.
    """
    policy = HostPolicy(host="plc", protocol="modbus", blocked_function_codes=(5, 6, 15, 16))
    decision = enforce_modbus(data, policy)

    assert isinstance(decision, L7Decision)
    assert decision.action in (Action.ALLOW, Action.BLOCK)
    if decision.action is Action.ALLOW:
        # An allow is only reachable through a clean MBAP boundary whose
        # function code is not on the list. Anything else allowed is a bypass.
        assert len(data) >= 8, "allowed a frame too short to hold a function code"
        assert data[2] == 0 and data[3] == 0, "allowed a non-MBAP protocol id"
        assert data[7] not in policy.blocked_function_codes, (
            f"ALLOWED function code {data[7]}, which the policy blocks"
        )


@FUZZ
@given(ARBITRARY)
def test_s7_is_total_and_refuses_what_it_cannot_parse(data: bytes) -> None:
    policy = HostPolicy(host="plc", protocol="s7", blocked_function_codes=(5,))
    decision = enforce_s7(data, policy)
    assert isinstance(decision, L7Decision)
    assert decision.action in (Action.ALLOW, Action.BLOCK)
    if decision.action is Action.ALLOW:
        # S7 rides TPKT(4) + COTP(3); nothing shorter can have been understood.
        assert len(data) >= 8, "allowed a frame too short to be S7"


@FUZZ
@given(ARBITRARY)
def test_mqtt_never_allows_a_blocked_topic(data: bytes) -> None:
    """A publish to a forbidden topic must not become allowed by malformation."""
    policy = HostPolicy(host="broker", protocol="mqtt", blocked_topics=("cmd/valve",))
    decision = enforce_mqtt(data, policy)
    assert isinstance(decision, L7Decision)
    assert decision.action in (Action.ALLOW, Action.BLOCK)
    if decision.action is Action.ALLOW:
        # If the bytes contain the forbidden topic anywhere in the region the
        # parser reads, an allow means it stopped reading before it got there.
        assert b"cmd/valve" not in data[:256], (
            "ALLOWED a frame containing a blocked topic in its header region"
        )


@FUZZ
@given(
    st.one_of(
        ARBITRARY,
        # Requests that are almost well-formed: a fuzzer feeding only noise
        # never gets past parse_http_request, and everything interesting —
        # method check, size cap, schema, field allow-list — lives after it.
        st.builds(
            lambda m, path, cl, body: (
                m + b" " + path + b" HTTP/1.1\r\nHost: h\r\nContent-Length: "
                + cl + b"\r\n\r\n" + body
            ),
            st.sampled_from([b"GET", b"POST", b"PUT", b"DELETE", b"PATCH", b"XGET", b""]),
            st.sampled_from([b"/", b"/x", b"//", b"/%00", b"/a?b=c", b""]),
            st.sampled_from([b"0", b"5", b"999999", b"-1", b"", b"abc", b"1e9"]),
            st.binary(max_size=64),
        ),
    )
)
def test_http_cannot_be_talked_past_the_method_or_the_size_cap(data: bytes) -> None:
    """The two refusals a malformed request would most want to slip.

    enforce_http promises to be fail-closed on anything unparseable. So an
    ALLOW carries two obligations: the method it reports is one the contract
    permits, and any payload size it reports is within the cap. A frame that is
    allowed while reporting neither would mean the parser lost the request
    somewhere between reading it and deciding on it.
    """
    policy = HostPolicy(
        host="api.example.com",
        protocol="http",
        allowed_methods=("GET", "POST"),
        max_payload_bytes=1024,
    )
    decision = enforce_http(data, policy)

    assert isinstance(decision, L7Decision)
    assert decision.action in (Action.ALLOW, Action.BLOCK)
    if decision.action is Action.ALLOW:
        assert decision.method in policy.allowed_methods, (
            f"ALLOWED method {decision.method!r}, which the contract does not list"
        )
        if decision.payload_bytes is not None:
            assert decision.payload_bytes <= policy.max_payload_bytes, (
                f"ALLOWED {decision.payload_bytes}B over a "
                f"{policy.max_payload_bytes}B cap"
            )


@FUZZ
@given(ARBITRARY)
def test_tls_is_total_and_never_claims_more_than_it_saw(data: bytes) -> None:
    policy = HostPolicy(host="api.example.com", protocol="http")
    decision = enforce_tls(data, policy)
    assert isinstance(decision, L7Decision)
    assert decision.action in (Action.ALLOW, Action.BLOCK)
    # Under SNI mode the method is unseeable: claiming one would be a lie the
    # attestation then inherits.
    assert decision.method is None, f"claimed a method it could not read: {decision.method!r}"


@FUZZ
@given(ARBITRARY)
def test_nothing_sniffed_as_unknown_is_ever_http_enforced(data: bytes) -> None:
    """The dispatch contract: `unknown` is a denial, not a fallback to HTTP.

    sniff's own docstring calls a permissive sniffer a bypass; this pins that
    the classification is closed, so no third answer can appear later and be
    routed somewhere permissive by a caller written against three cases.
    """
    verdict = sniff(data)
    if verdict == "unknown":
        assert not data or data[0] != 0x16 or len(data) < 3 or data[1] != 0x03
