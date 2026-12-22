"""The agent-action gate — permit agent-native governance (decide-model).

Beyond the network: an agent/workload may only invoke the action CLASSES the permit
declares (a tool call, a memory write, an API verb), and some require a
human-in-the-loop (HITL) approval. The gate authorises an action against the
contract and issues a signed per-action token; the action runtime admits only a
validly-tokened action bound to that class. Same doctrine as the vsock and egress
tokens, applied to the action verb — cooperative but not bypassable (no token,
no action).
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

#: How long an action token is good for when the issuer names nothing else. A
#: token authorises one action about to happen, not a standing grant.
DEFAULT_ACTION_TOKEN_TTL_S = 60


class ActionDenied(Exception):
    """The gate refused an action against the permit's action contracts."""


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class NonceLedger:
    """The nonces already admitted, each until its token expires.

    A token said "ONE invocation" and nothing enforced it: the same token was
    admitted on every presentation, for as long as anybody kept it. The ledger
    makes the nonce mean what it says — a token is admitted once — and forgets
    a nonce once its token has expired, when the expiry refuses it anyway.
    """

    def __init__(self) -> None:
        self._seen: Dict[str, float] = {}
        self._lock = threading.Lock()

    def admit(self, key: str, expires_at: float, now: float) -> bool:
        """``True`` the first time *key* is presented, ``False`` after."""
        with self._lock:
            for k in [k for k, exp in self._seen.items() if exp <= now]:
                del self._seen[k]
            if key in self._seen:
                return False
            self._seen[key] = expires_at
            return True


#: The process's own ledger: used when a verifier passes none, so replay
#: protection is on by default rather than something a caller must remember.
DEFAULT_NONCE_LEDGER = NonceLedger()


def sign_claims(signing_key: ed25519.Ed25519PrivateKey, claims: dict, *,
                run_id: str = "", ttl_seconds: int = DEFAULT_ACTION_TOKEN_TTL_S,
                now: Optional[float] = None) -> str:
    """*claims* plus ``run_id`` and ``exp``, signed: ``<body>.<signature>``."""
    issued = time.time() if now is None else now
    body = json.dumps({**claims, "run_id": run_id or "",
                       "exp": int(issued + ttl_seconds)},
                      sort_keys=True, separators=(",", ":")).encode()
    return _b64(body) + "." + _b64(signing_key.sign(body))


def verify_signed_claims(token, verify_key: ed25519.Ed25519PublicKey, *,
                         run_id: Optional[str] = None,
                         nonces: Optional[NonceLedger] = None,
                         now: Optional[float] = None) -> Optional[dict]:
    """The claims of a genuine, unexpired, not-yet-used token, else ``None``.

    Fail-closed on everything: a body that is not a JSON object (``[1]`` used to
    raise instead of answering), no ``exp`` (a token from before it existed
    never expired), an expired one, a ``run_id`` other than the one this run
    expects, and a nonce already admitted.
    """
    try:
        body_b64, sig_b64 = token.split(".", 1)
        body = _unb64(body_b64)
        verify_key.verify(_unb64(sig_b64), body)
        claims = json.loads(body)
    except (ValueError, TypeError, AttributeError, InvalidSignature):
        return None
    if not isinstance(claims, dict):
        return None
    current = time.time() if now is None else now
    exp = claims.get("exp")
    if not isinstance(exp, int) or isinstance(exp, bool) or exp <= current:
        return None
    if not isinstance(claims.get("run_id"), str):
        return None
    if run_id is not None and claims["run_id"] != run_id:
        return None
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        return None
    raw_key = verify_key.public_bytes(serialization.Encoding.Raw,
                                      serialization.PublicFormat.Raw)
    ledger_key = hashlib.sha256(raw_key).hexdigest()[:16] + ":" + nonce
    if not (nonces or DEFAULT_NONCE_LEDGER).admit(ledger_key, float(exp), current):
        return None
    return claims


def issue_action_class_token(signing_key: ed25519.Ed25519PrivateKey, *,
                             action_class: str, purpose: Optional[str],
                             nonce: str, hitl_approved: bool = False,
                             run_id: str = "",
                             ttl_seconds: int = DEFAULT_ACTION_TOKEN_TTL_S) -> str:
    """A signed token authorising ONE invocation of ``action_class``, in run
    *run_id*, until ``ttl_seconds`` from now."""
    claims = {"action_class": action_class, "purpose": purpose or "",
              "nonce": nonce, "hitl_approved": bool(hitl_approved)}
    return sign_claims(signing_key, claims, run_id=run_id, ttl_seconds=ttl_seconds)


def verify_action_class_token(token: str, verify_key: ed25519.Ed25519PublicKey, *,
                              action_class: str, run_id: Optional[str] = None,
                              nonces: Optional[NonceLedger] = None,
                              ) -> Tuple[bool, Optional[dict]]:
    """Verify the token's signature, its expiry, its run (when *run_id* is
    given), that its nonce is presented for the first time, AND that it is
    bound to ``action_class``. Fail-closed: any failure is ``(False, None)``.

    The class is checked before the nonce is spent, so a token presented for
    the wrong class cannot burn its nonce for the right one.
    """
    try:
        claimed = json.loads(_unb64(token.split(".", 1)[0]))
    except (ValueError, TypeError, AttributeError, IndexError):
        return (False, None)
    if not isinstance(claimed, dict) or claimed.get("action_class") != action_class:
        return (False, None)
    claims = verify_signed_claims(token, verify_key, run_id=run_id, nonces=nonces)
    if claims is None or claims.get("action_class") != action_class:
        return (False, None)
    return (True, claims)


@dataclass
class ActionClassGate:
    """In-workload gate: authorise an action class against the permit's declared
    contracts, issuing a token if it holds. The action runtime trusts the gate's
    public key. ``allowed_classes`` and ``hitl_classes`` are projected from the
    permit's ``action_contracts`` section."""

    signing_key: ed25519.Ed25519PrivateKey
    allowed_classes: FrozenSet[str]
    hitl_classes: FrozenSet[str] = frozenset()
    #: The run the tokens belong to, signed into each; a runtime that passes
    #: its own run id to the verifier refuses a token from another run.
    run_id: str = ""
    ttl_seconds: int = DEFAULT_ACTION_TOKEN_TTL_S

    def authorize(self, *, action_class: str, purpose: Optional[str], nonce: str,
                  hitl_approved: bool = False) -> str:
        if action_class not in self.allowed_classes:
            raise ActionDenied(f"action class {action_class!r} is not in the permit")
        if action_class in self.hitl_classes and not hitl_approved:
            raise ActionDenied(f"action class {action_class!r} requires a "
                               f"human-in-the-loop approval")
        return issue_action_class_token(
            self.signing_key, action_class=action_class, purpose=purpose,
            nonce=nonce, hitl_approved=hitl_approved, run_id=self.run_id,
            ttl_seconds=self.ttl_seconds)
