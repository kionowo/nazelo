"""The cooperative action SDK: the gate authorizes an action against the contract
and issues a per-request token; the proxy admits only a request bound to a valid
token. Closes purpose/data_class, which byte-inspection cannot see."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import ed25519

from nazelo.l7_action_sdk import (
    TOKEN_HEADER,
    ActionDenied,
    ActionGate,
    enforce_sdk_http,
    issue_action_token,
    verify_action_token,
)
from nazelo.l7_proxy import Action, HostPolicy

_POLICY = HostPolicy(host="api", allowed_methods=("GET", "POST"),
                     max_payload_bytes=1000, purpose="inference",
                     data_class="public")


def _gate():
    key = ed25519.Ed25519PrivateKey.generate()
    return ActionGate(signing_key=key, policy_for=lambda h: _POLICY), key


def test_gate_authorizes_a_compliant_action_and_the_token_verifies():
    gate, key = _gate()
    token = gate.authorize(host="api", method="GET", purpose="inference",
                           data_class="public", payload_bytes=10, nonce="n1")
    ok, claims = verify_action_token(token, key.public_key(), host="api", method="GET")
    assert ok and claims["purpose"] == "inference"


def test_gate_denies_a_forbidden_method_purpose_or_class():
    gate, _ = _gate()
    for kwargs in (
        dict(method="DELETE", purpose="inference", data_class="public"),
        dict(method="GET", purpose="exfiltration", data_class="public"),
        dict(method="GET", purpose="inference", data_class="secret"),
    ):
        try:
            gate.authorize(host="api", payload_bytes=1, nonce="n", **kwargs)
            assert False, f"should have denied {kwargs}"
        except ActionDenied:
            pass


def test_token_cannot_be_replayed_to_a_different_request():
    _, key = _gate()
    token = issue_action_token(key, host="api", method="GET", purpose="inference",
                               data_class="public", nonce="n1")
    # Bound to GET on api — presenting it for POST, or another host, fails.
    assert not verify_action_token(token, key.public_key(), host="api", method="POST")[0]
    assert not verify_action_token(token, key.public_key(), host="other", method="GET")[0]


def test_token_from_a_foreign_key_or_tampered_is_rejected():
    _, key = _gate()
    token = issue_action_token(key, host="api", method="GET", purpose="p",
                               data_class="c", nonce="n")
    other = ed25519.Ed25519PrivateKey.generate().public_key()
    assert not verify_action_token(token, other, host="api", method="GET")[0]
    body, sig = token.split(".")
    tampered = body + "." + sig[:-2] + ("AA" if not sig.endswith("AA") else "BB")
    assert not verify_action_token(tampered, key.public_key(), host="api", method="GET")[0]


def test_proxy_admits_a_tokened_request_and_blocks_an_untokened_one():
    gate, key = _gate()
    token = gate.authorize(host="api", method="GET", purpose="inference",
                           data_class="public", payload_bytes=1, nonce="n1")
    req = (f"GET /v1 HTTP/1.1\r\nHost: api\r\n{TOKEN_HEADER}: {token}\r\n\r\n").encode()
    assert enforce_sdk_http(req, _POLICY, key.public_key()).action is Action.ALLOW

    no_token = b"GET /v1 HTTP/1.1\r\nHost: api\r\n\r\n"
    d = enforce_sdk_http(no_token, _POLICY, key.public_key())
    assert d.action is Action.BLOCK and "no action token" in d.reason
