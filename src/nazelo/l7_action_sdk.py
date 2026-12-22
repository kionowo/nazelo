"""The cooperative action SDK for the L7 proxy.

Some contract constraints are not on the wire: a request's PURPOSE and DATA CLASS
are the caller's intent, not a header the proxy can read. The action SDK closes
them. The workload calls a **gate** that judges an action against the contract
and, if allowed, returns a per-request token signed by a per-run key the proxy
trusts. The proxy admits only a request carrying a valid token BOUND to that
request (same host + method) — without one, egress is refused (fail-closed), so
the SDK is cooperative but not bypassable: a workload that skips it reaches
nothing.

This is the same shape as the vsock capability token, applied to actions, and it
is the seam the roadmap's "native agent actions" reuse — the gate authorizes any
action, egress being the first.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import ed25519

from .action_gate import (
    DEFAULT_ACTION_TOKEN_TTL_S,
    NonceLedger,
    _unb64,
    sign_claims,
    verify_signed_claims,
)
from .l7_proxy import Action, HostPolicy, L7Decision, parse_http_request

TOKEN_HEADER = "x-nazelo-action-token"


class ActionDenied(Exception):
    """The gate refused an action against the contract (raised in-workload)."""


def issue_action_token(signing_key: ed25519.Ed25519PrivateKey, *, host: str,
                       method: str, purpose: Optional[str],
                       data_class: Optional[str], nonce: str, run_id: str = "",
                       ttl_seconds: int = DEFAULT_ACTION_TOKEN_TTL_S) -> str:
    """A signed token binding a request's essentials. The nonce makes it
    per-request — the proxy admits it once — ``exp`` bounds how long it can
    wait, and ``run_id`` names the run; the proxy binds it to the host +
    method it actually sees."""
    claims = {"host": host, "method": method.upper(), "purpose": purpose or "",
              "data_class": data_class or "", "nonce": nonce}
    return sign_claims(signing_key, claims, run_id=run_id, ttl_seconds=ttl_seconds)


def verify_action_token(token: str, verify_key: ed25519.Ed25519PublicKey, *,
                        host: str, method: str, run_id: Optional[str] = None,
                        nonces: Optional[NonceLedger] = None,
                        ) -> Tuple[bool, Optional[dict]]:
    """Verify the token's signature, expiry, run (when *run_id* is given) and
    first use, AND that it is bound to THIS request (host + method). A token
    issued for one request cannot admit another, nor the same one twice — it
    was admitted on any path, any number of times. Fail-closed.

    The binding is checked before the nonce is spent, so a token shown for the
    wrong request does not burn its nonce for the right one."""
    try:
        claimed = json.loads(_unb64(token.split(".", 1)[0]))
    except (ValueError, TypeError, AttributeError, IndexError):
        return (False, None)
    if (not isinstance(claimed, dict) or claimed.get("host") != host
            or claimed.get("method") != method.upper()):
        return (False, None)
    claims = verify_signed_claims(token, verify_key, run_id=run_id, nonces=nonces)
    if claims is None or claims.get("host") != host or claims.get("method") != method.upper():
        return (False, None)
    return (True, claims)


@dataclass
class ActionGate:
    """In-workload gate: judge an action against the contract, issue a token if
    it holds. The proxy trusts the gate's public key."""

    signing_key: ed25519.Ed25519PrivateKey
    policy_for: Callable[[str], HostPolicy]
    run_id: str = ""
    ttl_seconds: int = DEFAULT_ACTION_TOKEN_TTL_S

    def authorize(self, *, host: str, method: str, purpose: Optional[str],
                  data_class: Optional[str], payload_bytes: Optional[int],
                  nonce: str) -> str:
        pol = self.policy_for(host)
        method = method.upper()
        if pol.allowed_methods and method not in pol.allowed_methods:
            raise ActionDenied(f"method {method} not in contract")
        if (pol.max_payload_bytes is not None and payload_bytes is not None
                and payload_bytes > pol.max_payload_bytes):
            raise ActionDenied("payload exceeds the contract cap")
        if pol.purpose and purpose != pol.purpose:
            raise ActionDenied(f"purpose {purpose!r} is not the contracted "
                               f"{pol.purpose!r}")
        if pol.data_class and data_class != pol.data_class:
            raise ActionDenied(f"data_class {data_class!r} is not the contracted "
                               f"{pol.data_class!r}")
        return issue_action_token(self.signing_key, host=host, method=method,
                                  purpose=purpose, data_class=data_class, nonce=nonce,
                                  run_id=self.run_id, ttl_seconds=self.ttl_seconds)


def enforce_sdk_http(plaintext: bytes, policy: HostPolicy,
                     verify_key: ed25519.Ed25519PublicKey, *,
                     run_id: Optional[str] = None,
                     nonces: Optional[NonceLedger] = None) -> L7Decision:
    """Proxy-side SDK enforcement: the request must carry a valid action token
    bound to it. The gate already judged purpose/data_class at issue; the proxy
    proves the gate authorized THIS request. No token ⇒ blocked."""
    try:
        method, _path, headers, _cl = parse_http_request(plaintext)
    except ValueError as e:
        return L7Decision(policy.host, "http", Action.BLOCK,
                          f"unparseable http request: {e}")
    token = headers.get(TOKEN_HEADER)
    if not token:
        return L7Decision(policy.host, "http", Action.BLOCK,
                          "SDK mode: no action token on the request", method=method)
    ok, claims = verify_action_token(token, verify_key,
                                     host=policy.host, method=method,
                                     run_id=run_id, nonces=nonces)
    if not ok:
        return L7Decision(policy.host, "http", Action.BLOCK,
                          "SDK mode: invalid or mis-bound action token", method=method)
    return L7Decision(policy.host, "http", Action.ALLOW,
                      f"action authorized (purpose={claims.get('purpose')})",
                      method=method)
