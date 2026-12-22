"""A licence may cover part of a product, and the token says which part.

The engine signs the vendor's words into the token (``"scope": ["medical"]``).
These tests hold what this module does with them: a token without a scope
covers the whole product, as every token did before; a token with one covers
those words and nothing else; two tokens add up; and a scope that cannot be
read is refused rather than read as everything.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nazelo import licensing

PRODUCT = "scope-test-product"
CAP = "scope_test_capability"

_KEY = Ed25519PrivateKey.from_private_bytes(bytes([0x5A] * 32))


@pytest.fixture(autouse=True)
def _test_anchor(monkeypatch):
    public = _KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    monkeypatch.setattr(licensing, "TRUST_ANCHOR_B64", base64.b64encode(public).decode())
    monkeypatch.setitem(licensing._REGISTRY, PRODUCT, frozenset({CAP}))
    monkeypatch.delenv("NAZELO_MOCK_LICENSE", raising=False)


def _token(**extra) -> dict:
    payload = {
        "token_type": licensing.TOKEN_TYPE,
        "product_slug": PRODUCT,
        "plan_slug": "p",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        **extra,
    }
    data = json.dumps(payload).encode()
    return {
        "schema_version": licensing.ENVELOPE_SCHEMA_VERSION,
        "payload_b64": base64.b64encode(data).decode(),
        "signature": base64.b64encode(_KEY.sign(data)).decode(),
    }


def _held(*tokens: dict, tmp_path, monkeypatch) -> licensing.Entitlement:
    paths = []
    for i, t in enumerate(tokens):
        path = tmp_path / f"{i}.token"
        path.write_text(json.dumps(t), encoding="utf-8")
        paths.append(path)
    monkeypatch.setattr(licensing, "token_paths", lambda: paths)
    return licensing.current_entitlement()


def test_a_token_without_a_scope_covers_the_whole_product(tmp_path, monkeypatch):
    held = _held(_token(), tmp_path=tmp_path, monkeypatch=monkeypatch)
    held.require_in(CAP, "medical")
    held.require_in(CAP, "anything")


def test_a_scoped_token_covers_its_words_and_names_them_when_it_refuses(tmp_path, monkeypatch):
    held = _held(_token(scope=["medical"]), tmp_path=tmp_path, monkeypatch=monkeypatch)
    held.require_in(CAP, "medical")
    with pytest.raises(licensing.LicenseError) as exc:
        held.require_in(CAP, "finance")
    assert "'finance'" in str(exc.value) and "medical" in str(exc.value)


def test_two_scoped_tokens_add_up(tmp_path, monkeypatch):
    held = _held(_token(scope=["medical"]), _token(scope=["finance"]),
                 tmp_path=tmp_path, monkeypatch=monkeypatch)
    held.require_in(CAP, "medical")
    held.require_in(CAP, "finance")
    assert not held.allows_in(CAP, "maritime")


def test_a_scope_is_signed_so_editing_it_voids_the_token():
    token = _token(scope=["medical"])
    payload = json.loads(base64.b64decode(token["payload_b64"]))
    payload["scope"] = ["medical", "finance"]
    token["payload_b64"] = base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(licensing.LicenseError, match="not signed by the vendor"):
        licensing.verify_token(token)


@pytest.mark.parametrize("bad", ["medical", [], [""], [1], {"medical": True}])
def test_an_unreadable_scope_is_refused_not_read_as_everything(bad):
    with pytest.raises(licensing.LicenseError, match="scope"):
        licensing.verify_token(_token(scope=bad))


def test_a_development_licence_can_stand_for_a_partial_one(monkeypatch):
    monkeypatch.setenv("NAZELO_MOCK_LICENSE", f"{PRODUCT}:medical+finance")
    monkeypatch.setenv("ENVIRONMENT", "test")       # the mock is a test's only
    held = licensing.current_entitlement()
    held.require_in(CAP, "finance")
    assert not held.allows_in(CAP, "maritime")


def test_a_capability_not_held_is_refused_before_the_scope_is_read():
    with pytest.raises(licensing.LicenseError, match="needs a licence"):
        licensing.NOTHING.require_in(CAP, "medical")
