"""The agent-action gate: authorise an action class against the permit's declared
contracts (with HITL), issue a per-action token, and admit only a request bound
to a valid token. permit agent-native governance."""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric import ed25519

from nazelo.action_gate import (
    ActionClassGate,
    ActionDenied,
    issue_action_class_token,
    verify_action_class_token,
)


def _gate(allowed=("tool.search", "memory.write"), hitl=("memory.write",)):
    key = ed25519.Ed25519PrivateKey.generate()
    return ActionClassGate(signing_key=key, allowed_classes=frozenset(allowed),
                           hitl_classes=frozenset(hitl)), key


def test_gate_authorizes_a_declared_class_and_the_token_verifies():
    gate, key = _gate()
    tok = gate.authorize(action_class="tool.search", purpose="research", nonce="n1")
    ok, claims = verify_action_class_token(tok, key.public_key(), action_class="tool.search")
    assert ok and claims["purpose"] == "research"


def test_gate_denies_a_class_not_in_the_permit():
    gate, _ = _gate()
    try:
        gate.authorize(action_class="fs.delete", purpose="", nonce="n")
        assert False, "should have denied"
    except ActionDenied:
        pass


def test_a_hitl_class_needs_approval():
    gate, _ = _gate()
    try:
        gate.authorize(action_class="memory.write", purpose="", nonce="n")
        assert False, "HITL class must require approval"
    except ActionDenied:
        pass
    # With approval it is issued.
    tok = gate.authorize(action_class="memory.write", purpose="", nonce="n",
                         hitl_approved=True)
    assert tok


def test_token_cannot_be_replayed_to_another_class():
    _, key = _gate()
    tok = issue_action_class_token(key, action_class="tool.search", purpose="p", nonce="n")
    assert not verify_action_class_token(tok, key.public_key(),
                                         action_class="memory.write")[0]


def test_foreign_key_or_tampered_token_is_rejected():
    _, key = _gate()
    tok = issue_action_class_token(key, action_class="tool.search", purpose="p", nonce="n")
    other = ed25519.Ed25519PrivateKey.generate().public_key()
    assert not verify_action_class_token(tok, other, action_class="tool.search")[0]
    body, sig = tok.split(".")
    # Flip a bit of the signature itself. Rewriting its last base64 characters
    # does not always change it: the final character carries only two bits,
    # and when they already matched the "tampered" token verified.
    raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
    raw[0] ^= 0x01
    tampered = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    assert not verify_action_class_token(body + "." + tampered,
                                         key.public_key(), action_class="tool.search")[0]
