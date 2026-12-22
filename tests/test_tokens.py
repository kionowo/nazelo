"""Tests for capability token lifecycle (issue, verify, expiry, tampering)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import nazelo.tokens as _tokens_mod
from nazelo.tokens import (
    CapabilityToken,
    SandboxProfile,
    TrustLevel,
    _canonical_payload,
    _get_signing_key,
    authorized_read_deadline,
    issue_token,
    new_execution_profile,
    reset_signing_key,
    set_signing_key,
    verify_token,
)

_TOKEN_TEST_SIGNING_KEY = b"\x01" * 32


@pytest.fixture(autouse=True)
def _set_token_signing_key():
    """Set a deterministic signing key before each test and clear it after.

    Teardown uses :func:`reset_signing_key` so no key bleeds across tests —
    the next test's setup re-installs the deterministic key from scratch.
    """
    set_signing_key(_TOKEN_TEST_SIGNING_KEY)
    yield
    reset_signing_key()


class TestSandboxProfile:
    def test_auto_generates_sandbox_id(self):
        p = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="test",
        )
        assert p.sandbox_id
        assert len(p.sandbox_id) == 32  # uuid4 hex

    def test_explicit_sandbox_id(self):
        p = SandboxProfile(
            trust_level=TrustLevel.CONTAINED,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="test",
            sandbox_id="custom-id",
        )
        assert p.sandbox_id == "custom-id"

    def test_frozen(self):
        p = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="test",
        )
        try:
            p.owner = "hacked"
            assert False, "Should be frozen"
        except AttributeError:
            pass


class TestTrustLevel:
    def test_values(self):
        assert TrustLevel.LOCAL == 1
        assert TrustLevel.CONTAINED == 2
        assert TrustLevel.ISOLATED == 3
        assert TrustLevel.HARDENED == 4

    def test_names(self):
        assert TrustLevel(1).name == "LOCAL"
        assert TrustLevel(4).name == "HARDENED"


class TestNewExecutionProfile:
    def test_creates_fresh_sandbox_id(self):
        template = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec", "fs:read:/tmp"}),
            ttl_seconds=300,
            owner="ci-bot",
        )
        p1 = new_execution_profile(template)
        p2 = new_execution_profile(template)

        assert p1.sandbox_id != template.sandbox_id
        assert p1.sandbox_id != p2.sandbox_id
        assert p1.trust_level == template.trust_level
        assert p1.capabilities == template.capabilities
        assert p1.owner == template.owner
        assert p1.ttl_seconds == template.ttl_seconds


class TestTokenIssueVerify:
    def test_round_trip(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.CONTAINED,
            capabilities=frozenset({"exec", "egress:443"}),
            ttl_seconds=300,
            owner="test-agent",
        )
        token = issue_token(profile)

        assert isinstance(token, CapabilityToken)
        assert token.profile is profile
        assert token.signature
        assert len(token.signature) == 64  # BLAKE3 hex digest
        assert token.issued_at.tzinfo is not None

        assert verify_token(token) is True

    def test_tampered_signature_fails(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        token = issue_token(profile)
        tampered = CapabilityToken(
            profile=token.profile,
            issued_at=token.issued_at,
            signature="0" * 64,
        )
        assert verify_token(tampered) is False

    def test_tampered_profile_fails(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        token = issue_token(profile)

        # Change the owner but keep the same signature
        fake_profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="attacker",
            sandbox_id=profile.sandbox_id,
        )
        tampered = CapabilityToken(
            profile=fake_profile,
            issued_at=token.issued_at,
            signature=token.signature,
        )
        assert verify_token(tampered) is False

    def test_expired_token_fails(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=1,
            owner="test",
        )
        token = issue_token(profile)
        # Create a backdated version with same signature
        expired = CapabilityToken(
            profile=token.profile,
            issued_at=datetime.now(tz=timezone.utc) - timedelta(seconds=10),
            signature=token.signature,
        )
        # Now issued_at is bound to signature, so this should fail on signature mismatch
        assert verify_token(expired) is False

    def test_naive_datetime_treated_as_utc(self):
        """Tokens with naive datetime should still verify (treated as UTC)."""
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        token = issue_token(profile)
        # Force naive datetime
        naive_token = CapabilityToken(
            profile=token.profile,
            issued_at=token.issued_at.replace(tzinfo=None),
            signature=token.signature,
        )
        assert verify_token(naive_token) is True

    def test_different_capabilities_different_signatures(self):
        base = dict(trust_level=TrustLevel.LOCAL, ttl_seconds=300, owner="test")
        p1 = SandboxProfile(capabilities=frozenset({"exec"}), **base)
        p2 = SandboxProfile(capabilities=frozenset({"exec", "egress"}), **base)

        t1 = issue_token(p1)
        t2 = issue_token(p2)
        assert t1.signature != t2.signature


class TestTokenForgeryProtection:
    def test_forged_token_without_key_fails(self):
        """A token signed with a different key must not verify."""
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        token = issue_token(profile)
        assert verify_token(token) is True

        # Switch to a different key -- the old token should no longer verify
        set_signing_key(b"\x02" * 32)
        assert verify_token(token) is False

    def test_plain_hash_cannot_forge_token(self):
        """Computing a plain BLAKE3 hash (no key) should not produce a valid signature."""
        import blake3 as _blake3

        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="attacker",
        )
        issued_at = datetime.now(tz=timezone.utc)
        payload = _canonical_payload(profile, issued_at)
        forged_sig = _blake3.blake3(payload.encode()).hexdigest()
        forged_token = CapabilityToken(
            profile=profile,
            issued_at=issued_at,
            signature=forged_sig,
        )
        assert verify_token(forged_token) is False

    def test_issued_at_bound_to_signature(self):
        """Changing issued_at should invalidate the signature."""
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        token = issue_token(profile)
        assert verify_token(token) is True

        # Tamper with issued_at to extend lifetime
        tampered = CapabilityToken(
            profile=token.profile,
            issued_at=datetime.now(tz=timezone.utc),  # fresh timestamp
            signature=token.signature,
        )
        assert verify_token(tampered) is False


class TestSigningKeyRequirement:
    """Regression: token operations must fail fast without a configured key."""

    def test_no_key_configured_raises_runtime_error(self):
        """Without env var or set_signing_key(), _get_signing_key() must raise."""
        # Clear any previously set key
        _tokens_mod._SIGNING_KEY = None
        # Ensure env var is not set
        import os
        env_backup = os.environ.pop("NAZELO_SIGNING_KEY", None)
        try:
            with pytest.raises(RuntimeError, match="No signing key configured"):
                _get_signing_key()
        finally:
            # Restore
            if env_backup is not None:
                os.environ["NAZELO_SIGNING_KEY"] = env_backup
            set_signing_key(b"\x01" * 32)  # restore test key

    def test_issue_token_fails_without_key(self):
        """issue_token must fail fast when no signing key is available."""
        _tokens_mod._SIGNING_KEY = None
        import os
        env_backup = os.environ.pop("NAZELO_SIGNING_KEY", None)
        try:
            profile = SandboxProfile(
                trust_level=TrustLevel.LOCAL,
                capabilities=frozenset({"exec"}),
                ttl_seconds=300,
                owner="test",
            )
            with pytest.raises(RuntimeError, match="No signing key configured"):
                issue_token(profile)
        finally:
            if env_backup is not None:
                os.environ["NAZELO_SIGNING_KEY"] = env_backup
            set_signing_key(b"\x01" * 32)

    def test_env_var_provides_stable_key(self):
        """NAZELO_SIGNING_KEY env var must produce a stable, reusable key."""
        import os
        stable_key_hex = "aa" * 32  # 64 hex chars = 32 bytes
        _tokens_mod._SIGNING_KEY = None
        old_env = os.environ.get("NAZELO_SIGNING_KEY")
        os.environ["NAZELO_SIGNING_KEY"] = stable_key_hex
        try:
            key = _get_signing_key()
            assert key == bytes.fromhex(stable_key_hex)

            # Issue + verify works with env-derived key
            profile = SandboxProfile(
                trust_level=TrustLevel.LOCAL,
                capabilities=frozenset({"exec"}),
                ttl_seconds=300,
                owner="test",
            )
            token = issue_token(profile)
            assert verify_token(token) is True

            # Simulate a separate process: clear cached key, re-derive from env
            _tokens_mod._SIGNING_KEY = None
            assert verify_token(token) is True
        finally:
            if old_env is not None:
                os.environ["NAZELO_SIGNING_KEY"] = old_env
            else:
                os.environ.pop("NAZELO_SIGNING_KEY", None)
            set_signing_key(b"\x01" * 32)


class TestExtraBindPathsSigning:
    """`extra_bind_paths` must be part of the signed payload so a mutated
    token cannot silently expose arbitrary host paths read-only."""

    def test_round_trip_with_extra_bind_paths(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec", "fs:read:/opt/py"}),
            ttl_seconds=300,
            owner="test",
            extra_bind_paths=frozenset({"/opt/py"}),
        )
        token = issue_token(profile)
        assert verify_token(token) is True

    def test_payload_includes_sorted_extra_bind_paths(self):
        issued_at = datetime.now(tz=timezone.utc)
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
            extra_bind_paths=frozenset({"/b", "/a"}),
        )
        payload = _canonical_payload(profile, issued_at)
        assert '"extra_bind_paths":["/a","/b"]' in payload

    def test_sandbox_id_is_signed(self):
        # It was deliberately left out, while `nazelo token verify` and the
        # docs treated it as signed: any --sandbox-id verified. It is the
        # grant's identity now (tests/test_p2_hardening.py).
        issued_at = datetime.now(tz=timezone.utc)
        base = dict(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        a = SandboxProfile(sandbox_id="id-a", **base)
        b = SandboxProfile(sandbox_id="id-b", **base)
        assert _canonical_payload(a, issued_at) != _canonical_payload(b, issued_at)
        assert '"sandbox_id":"id-a"' in _canonical_payload(a, issued_at)

    def test_empty_extra_bind_paths_absent_from_payload(self):
        issued_at = datetime.now(tz=timezone.utc)
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        payload = _canonical_payload(profile, issued_at)
        assert "extra_bind_paths" not in payload

    def test_mutated_extra_bind_paths_invalidates_token(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
            extra_bind_paths=frozenset({"/opt/py"}),
        )
        token = issue_token(profile)
        # Attacker appends an arbitrary host path, reusing the signature.
        tampered_profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
            sandbox_id=profile.sandbox_id,
            extra_bind_paths=frozenset({"/opt/py", "/etc"}),
        )
        tampered = CapabilityToken(
            profile=tampered_profile,
            issued_at=token.issued_at,
            signature=token.signature,
        )
        assert verify_token(tampered) is False

    def test_adding_extra_bind_paths_to_empty_invalidates_token(self):
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
        )
        token = issue_token(profile)
        tampered_profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=300,
            owner="test",
            sandbox_id=profile.sandbox_id,
            extra_bind_paths=frozenset({"/etc"}),
        )
        tampered = CapabilityToken(
            profile=tampered_profile,
            issued_at=token.issued_at,
            signature=token.signature,
        )
        assert verify_token(tampered) is False


class TestAuthorizedReadDeadline:
    """C4: the guest-command read deadline must be recomputed against the token's
    REMAINING lifetime at dispatch (after setup), never a fresh ``now + timeout``.
    A slow setup that burns the grant must shrink the deadline — and, once no
    authorized time remains, refuse dispatch entirely."""

    def test_uses_timeout_when_token_has_ample_budget(self, monkeypatch):
        monkeypatch.setattr(_tokens_mod, "token_remaining_seconds", lambda t: 100.0)
        d = authorized_read_deadline(object(), 30.0, now_monotonic=1000.0)
        assert d == 1000.0 + 30.0  # min(30, 100) → the command budget

    def test_caps_at_remaining_when_slow_setup_burned_the_budget(self, monkeypatch):
        # Slow setup: only 5s of grant left though the command budget is 30s.
        monkeypatch.setattr(_tokens_mod, "token_remaining_seconds", lambda t: 5.0)
        d = authorized_read_deadline(object(), 30.0, now_monotonic=1000.0)
        assert d == 1000.0 + 5.0  # min(30, 5) → cannot run past the grant's expiry

    def test_refuses_dispatch_when_no_authorized_time_remains(self, monkeypatch):
        monkeypatch.setattr(_tokens_mod, "token_remaining_seconds", lambda t: 0.0)
        with pytest.raises(TimeoutError, match="no authorized token time"):
            authorized_read_deadline(object(), 30.0)
        monkeypatch.setattr(_tokens_mod, "token_remaining_seconds", lambda t: -2.5)
        with pytest.raises(TimeoutError):
            authorized_read_deadline(object(), 30.0)
