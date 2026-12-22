"""The audit's second-priority findings, each held by its reproduction.

* ``--preset untrusted`` exposed the current directory — ``$HOME``, for a user
  following the quickstart from there.
* ``dev`` allowed ``10.0.0.0/8``, which holds naZelo's own anchor pool, and the
  private ranges held the host's own addresses.
* A capability token's ``sandbox_id`` was not signed: ``nazelo token verify``
  passed with any ``--sandbox-id`` (tok.sh).
* Action tokens had no expiry, no run and no replay check: the same token was
  admitted every time, on any path; a signed non-object body raised (ev.sh).
* A licence with no readable ``expires_at`` never expired, and
  ``NAZELO_MOCK_LICENSE`` alone unlocked every product.
"""

from __future__ import annotations

import base64
import dataclasses
import ipaddress
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import blake3
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nazelo import licensing, tokens
from nazelo.action_gate import (
    ActionClassGate,
    NonceLedger,
    issue_action_class_token,
    verify_action_class_token,
)
from nazelo.cli import main
from nazelo.l7_action_sdk import issue_action_token, verify_action_token
from nazelo.network_rules import (
    ANCHOR_POOL,
    EgressClause,
    exclude_host_reach,
    get_preset,
    resolve_rules,
)
from nazelo.protocols import ExecutionResult
from nazelo.tokens import SandboxProfile, TrustLevel, issue_token, verify_token

# --- untrusted gets an empty workspace ------------------------------------------


class _FakeTL3:
    seen: list = []
    backend_name = "fake"

    def __init__(self, workspace_path, **_kw):
        self._run_id = "r"
        _FakeTL3.seen.append(workspace_path)

    def is_available(self):
        return True

    def execute(self, request):
        ws = _FakeTL3.seen[-1]
        listing = sorted(p.name for p in Path(ws).iterdir())
        return ExecutionResult(command="x", exit_code=0, stdout=json.dumps(listing),
                               stderr="", backend_name="fake")


def test_untrusted_does_not_get_the_current_directory(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".ssh").mkdir()
    monkeypatch.chdir(home)
    monkeypatch.setattr("nazelo.backends.GVisorExecutionBackend", _FakeTL3)
    _FakeTL3.seen = []
    result = CliRunner().invoke(main, ["run", "--preset", "untrusted", "ls -a"])
    assert result.exit_code == 0, result.output
    (ws,) = _FakeTL3.seen
    assert Path(ws).resolve() != home.resolve()
    assert '[]' in result.output                 # it was empty…
    assert not Path(ws).exists()                 # …and it is gone


def test_untrusted_still_takes_an_explicit_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr("nazelo.backends.GVisorExecutionBackend", _FakeTL3)
    _FakeTL3.seen = []
    CliRunner().invoke(main, ["run", "--preset", "untrusted", "-w", str(tmp_path), "true"])
    assert _FakeTL3.seen == [tmp_path]


# --- dev cannot reach the host or naZelo's pool ---------------------------------


def _addresses(clauses):
    return [ipaddress.ip_network(c) for cl in clauses for c in cl.cidrs]


def test_the_private_ranges_lose_the_pool_and_the_host():
    host = ipaddress.ip_network("192.168.1.5/32")
    clauses = exclude_host_reach(resolve_rules(get_preset("internal-only")),
                                 [ipaddress.ip_network(ANCHOR_POOL), host])
    nets = _addresses(clauses)
    for probe in ("10.83.0.1", "10.83.255.254", "192.168.1.5"):
        assert not any(ipaddress.ip_address(probe) in n for n in nets), probe
    for probe in ("10.0.0.1", "10.82.255.255", "10.84.0.0", "192.168.1.4", "172.16.0.1"):
        assert any(ipaddress.ip_address(probe) in n for n in nets), probe


def test_an_address_named_on_purpose_is_kept():
    """The L7 proxy's own address is in the pool, and a /32 is a decision."""
    clauses = exclude_host_reach(
        [EgressClause(cidrs=("10.83.0.1/32",), ports=(443,))],
        [ipaddress.ip_network(ANCHOR_POOL)])
    assert clauses[0].cidrs == ("10.83.0.1/32",)


def test_a_port_only_rule_no_longer_means_every_address():
    clauses = exclude_host_reach(
        [EgressClause(ports=(5432,), any_dest=True)],
        [ipaddress.ip_network(ANCHOR_POOL), ipaddress.ip_network("172.17.0.1/32"),
         ipaddress.ip_network("2001:db8::1/128")])
    (clause,) = clauses
    assert not clause.any_dest and clause.ports == (5432,)
    nets = _addresses(clauses)
    assert not any(ipaddress.ip_address("172.17.0.1") in n for n in nets)
    assert not any(ipaddress.ip_address("2001:db8::1") in n for n in nets)
    assert any(ipaddress.ip_address("8.8.8.8") in n for n in nets)
    assert any(ipaddress.ip_address("2001:db8::2") in n for n in nets)


def test_a_range_wholly_excluded_is_dropped_not_widened():
    assert exclude_host_reach([EgressClause(cidrs=("10.83.1.0/24",))],
                              [ipaddress.ip_network(ANCHOR_POOL)]) == []


# --- a capability token's sandbox id is signed -----------------------------------


def _profile():
    return SandboxProfile(trust_level=TrustLevel.CONTAINED, capabilities=frozenset({"exec"}),
                          ttl_seconds=300, owner="ci-bot")


def test_the_sandbox_id_is_part_of_the_signature():
    token = issue_token(_profile())
    assert verify_token(token)
    forged = dataclasses.replace(
        token, profile=dataclasses.replace(token.profile, sandbox_id="anything-else"))
    assert not verify_token(forged)


def test_a_token_signed_without_its_id_is_refused_and_said(caplog):
    profile = _profile()
    issued = datetime.now(tz=timezone.utc)
    legacy = blake3.blake3(tokens._canonical_payload(profile, issued, legacy=True).encode(),
                           key=tokens._get_signing_key()).hexdigest()
    with caplog.at_level(logging.WARNING, logger="nazelo.tokens"):
        assert not verify_token(tokens.CapabilityToken(profile, issued, legacy))
    assert "re-issue" in caplog.text


def test_token_verify_cli_refuses_a_forged_sandbox_id():
    """tok.sh: the same signature, another --sandbox-id."""
    runner = CliRunner()
    issued = json.loads(runner.invoke(main, ["token", "issue", "--owner", "ci-bot", "-t", "2",
                                             "-c", "exec"]).output)
    common = [issued["signature"], "-t", "2", "--owner", "ci-bot", "--ttl", "300",
              "-c", "exec", "--issued-at", issued["issued_at"]]
    assert runner.invoke(main, ["token", "verify", *common,
                                "--sandbox-id", issued["sandbox_id"]]).exit_code == 0
    assert runner.invoke(main, ["token", "verify", *common,
                                "--sandbox-id", "anything-else"]).exit_code == 1


# --- action tokens: exp, run, once ------------------------------------------------


_GATE_KEY = ed25519.Ed25519PrivateKey.generate()


def test_an_action_token_is_admitted_once():
    """ev.sh: the replay was admitted twice."""
    gate = ActionClassGate(_GATE_KEY, frozenset({"tool.call"}), run_id="run-1")
    tok = gate.authorize(action_class="tool.call", purpose=None, nonce="n-once")
    ledger = NonceLedger()
    assert verify_action_class_token(tok, _GATE_KEY.public_key(), action_class="tool.call",
                                     run_id="run-1", nonces=ledger)[0]
    assert not verify_action_class_token(tok, _GATE_KEY.public_key(), action_class="tool.call",
                                         run_id="run-1", nonces=ledger)[0]


def test_a_wrong_class_does_not_spend_the_nonce():
    tok = issue_action_class_token(_GATE_KEY, action_class="tool.call", purpose=None,
                                   nonce="n-spend")
    ledger = NonceLedger()
    assert not verify_action_class_token(tok, _GATE_KEY.public_key(), action_class="other",
                                         nonces=ledger)[0]
    assert verify_action_class_token(tok, _GATE_KEY.public_key(), action_class="tool.call",
                                     nonces=ledger)[0]


def test_an_action_token_from_another_run_or_expired_is_refused():
    tok = issue_action_class_token(_GATE_KEY, action_class="c", purpose=None, nonce="n-run",
                                   run_id="run-A")
    assert not verify_action_class_token(tok, _GATE_KEY.public_key(), action_class="c",
                                         run_id="run-B", nonces=NonceLedger())[0]
    old = issue_action_class_token(_GATE_KEY, action_class="c", purpose=None, nonce="n-old",
                                   ttl_seconds=-1)
    assert not verify_action_class_token(old, _GATE_KEY.public_key(), action_class="c",
                                         nonces=NonceLedger())[0]


def test_an_l7_action_token_is_admitted_once_too():
    tok = issue_action_token(_GATE_KEY, host="api.x", method="POST", purpose="p",
                             data_class="d", nonce="z")
    ledger = NonceLedger()
    assert verify_action_token(tok, _GATE_KEY.public_key(), host="api.x", method="post",
                               nonces=ledger)[0]
    assert not verify_action_token(tok, _GATE_KEY.public_key(), host="api.x", method="post",
                                   nonces=ledger)[0]


def _signed(body: bytes) -> str:
    e = lambda x: base64.urlsafe_b64encode(x).decode().rstrip("=")  # noqa: E731
    return e(body) + "." + e(_GATE_KEY.sign(body))


@pytest.mark.parametrize("token", [
    _signed(b"[1]"), _signed(b'"x"'), _signed(b"null"), "!!!.@@", "no-dot", 42, None,
    # A genuine object without exp: a token from before exp existed.
    _signed(json.dumps({"action_class": "c", "nonce": "n", "run_id": ""}).encode()),
])
def test_a_malformed_action_token_is_refused_not_raised(token):
    assert verify_action_class_token(token, _GATE_KEY.public_key(), action_class="c",
                                     nonces=NonceLedger()) == (False, None)
    assert verify_action_token(token, _GATE_KEY.public_key(), host="h", method="GET",
                               nonces=NonceLedger()) == (False, None)


def test_the_ledger_forgets_an_expired_nonce():
    ledger = NonceLedger()
    now = time.time()
    assert ledger.admit("k", now + 1, now)
    assert not ledger.admit("k", now + 1, now)
    assert ledger.admit("k", now + 10, now + 2)


# --- licences ------------------------------------------------------------------------

_LKEY = Ed25519PrivateKey.from_private_bytes(bytes([0x5B] * 32))
_PRODUCT = "p2-test-product"


@pytest.fixture
def anchor(monkeypatch):
    public = _LKEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    monkeypatch.setattr(licensing, "TRUST_ANCHOR_B64", base64.b64encode(public).decode())
    monkeypatch.setitem(licensing._REGISTRY, _PRODUCT, frozenset({"cap"}))


def _licence(**fields):
    payload = {"token_type": licensing.TOKEN_TYPE, "product_slug": _PRODUCT, **fields}
    data = json.dumps(payload).encode()
    return {"schema_version": licensing.ENVELOPE_SCHEMA_VERSION,
            "payload_b64": base64.b64encode(data).decode(),
            "signature": base64.b64encode(_LKEY.sign(data)).decode()}


@pytest.mark.parametrize("fields", [{}, {"expires_at": ""}, {"expires_at": "soon"},
                                    {"expires_at": 1893456000},
                                    {"expires_at": "2099-01-01T00:00:00"}])
def test_a_licence_without_a_readable_expiry_is_refused(anchor, fields):
    with pytest.raises(licensing.LicenseError, match="expiry"):
        licensing.verify_token(_licence(**fields))


def test_a_licence_with_an_expiry_still_reads(anchor):
    later = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    assert licensing.verify_token(_licence(expires_at=later)).allows("cap")


def test_the_mock_licence_needs_a_test_environment(anchor, monkeypatch, capsys):
    monkeypatch.setattr(licensing, "token_paths", lambda: [])
    monkeypatch.setenv("NAZELO_MOCK_LICENSE", _PRODUCT)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    assert not licensing.current_entitlement().allows("cap")
    assert "ignored" in capsys.readouterr().err
    monkeypatch.setenv("ENVIRONMENT", "production")
    assert not licensing.current_entitlement().allows("cap")
    monkeypatch.setenv("ENVIRONMENT", "test")
    assert licensing.current_entitlement().allows("cap")
