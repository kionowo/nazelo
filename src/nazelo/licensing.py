"""What this installation is entitled to do, for every package in the family.

The sandbox is free and stays free, and so is the composition that runs it
alongside a policy engine and an evidence engine. What is sold sits on top, in
packages that depend on this one: the critical-domain presets and their
simulated peers. Each needs the same answer to the same question — *has this
person bought the thing they are about to use* — so the answer is computed
here, once.

**A customer may hold more than one licence.** A second one adds to the first
rather than replacing it, so this reads every token it finds and merges what
they grant. Dropping another file in the directory is the whole upgrade
procedure.

**A licence may cover part of a product.** The engine signs a ``scope`` into
the token — the vendor's own words, ``["medical"]`` — and a package asks
:meth:`Entitlement.require_in` for the word its act needs. A token with no
scope covers the whole product, which is what every token meant before the
field existed. This module gives the words no meaning; the package that sells
them does.

**Verified offline.** This tool runs commands in a sandbox, often on a machine
with no network — that is the point of it. A check that phones home would fail
exactly where the product is most useful. A token is Ed25519-signed by the
vendor; the public half of that key is pinned below, and checking a signature
with it needs nothing but the file.

**Under `sudo` the obvious place is the wrong place.** Isolating a command needs
the kernel, and `sudo` resets `HOME`, so `~/.config` is root's home rather than
the home of the person who bought the licence. A token placed the way the
documentation says would then be invisible at the exact moment the tool is used
normally. `SUDO_USER` names who invoked it, and their home is searched first.

Where tokens are read from, in order:

1. ``$NAZELO_LICENSE`` — one path, or several separated by ``:``
2. ``~/.config/nazelo/licenses/*.token`` of the user who invoked ``sudo``
3. the same, in the home of whoever the process runs as
4. ``/etc/nazelo/licenses/*.token``, for a machine rather than a person

None is inside a project directory: a licence that lives in a checkout is a
licence a rebuild loses.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

#: The vendor's Ed25519 trust anchor, base64. The same key signs the plan
#: catalogue the SaaS gateways verify. Public by nature: it can check a
#: signature and cannot make one.
TRUST_ANCHOR_B64 = "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo="

#: The shapes this version reads. A token from a newer issuer is refused rather
#: than read loosely — a licence read with the wrong rules is worse than one
#: that will not open.
ENVELOPE_SCHEMA_VERSION = 1
TOKEN_TYPE = "offline_license_token_v1"

#: Product slug → what it grants. Packages add their own on import, so this
#: file does not have to know what will be sold next.
_REGISTRY: Dict[str, FrozenSet[str]] = {}

_BUY = "https://nazelo.dev"


class LicenseError(Exception):
    """A token exists and is not usable. Never raised for a missing one."""


def register_product(slug: str, capabilities: Iterable[str]) -> None:
    """Declare what a product grants. Called once, at import, by its package."""
    _REGISTRY[slug] = frozenset(capabilities)


def known_products() -> Mapping[str, FrozenSet[str]]:
    return dict(_REGISTRY)


@dataclass(frozen=True)
class Grant:
    """One licence held: its product, and what of it the licence covers."""

    product: str
    #: The words the licence covers; ``None`` for the whole product.
    scope: Optional[FrozenSet[str]] = None


@dataclass(frozen=True)
class Entitlement:
    """Everything this installation may do, from every licence it holds."""

    capabilities: FrozenSet[str] = frozenset()
    #: Which products granted them, for a message that names what is held.
    products: FrozenSet[str] = frozenset()
    #: The soonest expiry among the tokens read, for a warning nobody has to hunt for.
    expires_at: Optional[datetime] = None
    #: Each licence held, with its scope. Built from ``products`` when not
    #: given, each covering its whole product.
    grants: FrozenSet[Grant] = frozenset()

    def __post_init__(self) -> None:
        if not self.grants and self.products:
            object.__setattr__(self, "grants", frozenset(Grant(p) for p in self.products))

    def allows(self, capability: str) -> bool:
        return capability in self.capabilities

    def require(self, capability: str) -> None:
        """Raise the sentence a customer can act on, or return."""
        if not self.allows(capability):
            raise LicenseError(refusal(capability, self))

    def allows_in(self, capability: str, word: str) -> bool:
        """Whether a licence granting *capability* covers *word* of its product."""
        return any(
            capability in _REGISTRY.get(g.product, frozenset())
            and (g.scope is None or word in g.scope)
            for g in self.grants
        )

    def require_in(self, capability: str, word: str) -> None:
        """Like :meth:`require`, and the licence must also cover *word*."""
        self.require(capability)
        if not self.allows_in(capability, word):
            raise LicenseError(scope_refusal(capability, word, self))

    def scopes(self) -> List[Tuple[str, Optional[FrozenSet[str]]]]:
        """Each licence held and its scope, for a command that shows them."""
        return sorted(((g.product, g.scope) for g in self.grants),
                      key=lambda pair: (pair[0], sorted(pair[1] or ())))


NOTHING = Entitlement()


# ─── Reading tokens ─────────────────────────────────────────────────────────


def _homes() -> List[Path]:
    out: List[Path] = []
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if sudo_user:
        try:
            import pwd

            out.append(Path(pwd.getpwnam(sudo_user).pw_dir))
        except (KeyError, ImportError):
            pass
    try:
        home = Path.home()
        if home not in out:
            out.append(home)
    except RuntimeError:  # pragma: no cover - no home at all
        pass
    return out


def token_paths() -> List[Path]:
    """Every token file to read, most specific first, existing ones only."""
    explicit = os.environ.get("NAZELO_LICENSE", "").strip()
    if explicit:
        return [Path(p).expanduser() for p in explicit.split(os.pathsep) if p]

    found: List[Path] = []
    directories = [h / ".config" / "nazelo" / "licenses" for h in _homes()]
    directories.append(Path("/etc/nazelo/licenses"))
    for directory in directories:
        try:
            found.extend(sorted(p for p in directory.glob("*.token") if p.is_file()))
        except OSError:
            continue
    return found


def _b64(value: str, what: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise LicenseError(f"the licence token's {what} is not valid base64") from exc


def _parse_time(value: object) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def verify_token(envelope: dict, *, now: Optional[datetime] = None) -> Entitlement:
    """Check one token's signature, shape and date; return what it grants.

    Every failure is a refusal. A token whose signature does not verify, whose
    type is not a licence, or whose date has passed grants nothing — there is no
    partial credit, because a licence that half-verifies is one somebody edited.
    """
    now = now or datetime.now(timezone.utc)

    if envelope.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
        raise LicenseError(
            f"this licence token is version {envelope.get('schema_version')!r}; "
            f"this build reads version {ENVELOPE_SCHEMA_VERSION}. Upgrade the "
            "package, or ask for a token in the version it reads."
        )

    payload_b64 = envelope.get("payload_b64")
    signature = envelope.get("signature")
    if not isinstance(payload_b64, str) or not isinstance(signature, str):
        raise LicenseError("the licence token is missing its payload or signature")

    payload_bytes = _b64(payload_b64, "payload")
    signature_bytes = _b64(signature, "signature")

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = Ed25519PublicKey.from_public_bytes(_b64(TRUST_ANCHOR_B64, "trust anchor"))
    try:
        key.verify(signature_bytes, payload_bytes)
    except InvalidSignature as exc:
        raise LicenseError(
            "this licence token was not signed by the vendor. It grants nothing."
        ) from exc

    try:
        payload = json.loads(payload_bytes)
    except json.JSONDecodeError as exc:
        raise LicenseError("the licence token's payload is not readable") from exc

    if payload.get("token_type") != TOKEN_TYPE:
        raise LicenseError(
            f"this is a {payload.get('token_type')!r}, not a licence token. The "
            "signature is genuine and the artefact is the wrong one."
        )

    expires_at = _parse_time(payload.get("expires_at"))
    if expires_at is None:
        # A missing or unreadable date used to mean "never expires": the
        # generous reading, of a field a typo or a newer issuer can produce. A
        # licence must not become perpetual by accident, so it is refused.
        raise LicenseError(
            "this licence token carries no readable expiry date "
            f"({payload.get('expires_at')!r}). It grants nothing; ask for a new token."
        )
    if expires_at.tzinfo is None:
        raise LicenseError(
            "this licence token's expiry date has no time zone. It grants nothing; "
            "ask for a new token.")
    if expires_at <= now:
        raise LicenseError(
            f"this licence expired on {expires_at.date().isoformat()}. "
            f"Renew it at {_BUY}."
        )

    product = str(payload.get("product_slug") or "")
    capabilities = _REGISTRY.get(product)
    if capabilities is None:
        raise LicenseError(
            f"this licence is for {product!r}, which none of the installed "
            "packages serves. Installed: " + (", ".join(sorted(_REGISTRY)) or "none")
        )

    raw_scope = payload.get("scope")
    if raw_scope is None:
        scope: Optional[FrozenSet[str]] = None
    elif isinstance(raw_scope, list) and raw_scope and all(
        isinstance(w, str) and w for w in raw_scope
    ):
        scope = frozenset(raw_scope)
    else:
        # Signed, so the vendor wrote it; unreadable, so it cannot be honoured
        # either way. Reading it as "the whole product" would be the generous
        # mistake, and it is the one a licence must not make.
        raise LicenseError(
            "this licence token's scope is not a list of words. Ask for a new token."
        )

    return Entitlement(
        capabilities, frozenset({product}), expires_at, frozenset({Grant(product, scope)})
    )


def _mock() -> Optional[Entitlement]:
    """Development escape hatch, and it announces itself.

    `NAZELO_MOCK_LICENSE=nazelo-critical,nazelo-trust-critical` — product
    slugs, comma separated; `nazelo-critical:medical+finance` stands for a
    licence covering those words only. It prints on stderr every time,
    because a gate that can be turned off quietly is one somebody finds off in
    production without knowing since when.

    Honoured only where the environment says it is a test: ``ENVIRONMENT=test``,
    as pimatika-critical gates its own mock. One variable set by mistake on a
    production host — a copied ``.env``, an exported shell — used to unlock
    every paid product; it now takes two, and the second names a test run.
    Set alone, it is ignored, and the stderr line says so.
    """
    raw = os.environ.get("NAZELO_MOCK_LICENSE", "").strip()
    if not raw:
        return None
    if os.environ.get("ENVIRONMENT", "").strip().lower() != "test":
        print(
            "nazelo: NAZELO_MOCK_LICENSE is set but ENVIRONMENT is not 'test' — "
            "ignored; only real licence tokens are read.",
            file=sys.stderr,
        )
        return None
    slugs = [s.strip() for s in raw.split(",") if s.strip()]
    caps: set = set()
    held: set = set()
    grants: set = set()
    for item in slugs:
        slug, _, words = item.partition(":")
        full = slug if slug in _REGISTRY else f"nazelo-{slug}"
        grant = _REGISTRY.get(full)
        if grant is None:
            raise LicenseError(
                f"NAZELO_MOCK_LICENSE={slug!r} names no installed product. "
                "Installed: " + (", ".join(sorted(_REGISTRY)) or "none")
            )
        caps |= grant
        held.add(full)
        scope = frozenset(w for w in words.split("+") if w) if words else None
        grants.add(Grant(full, scope))
    print(
        "nazelo: MOCK LICENCE in use (" + ", ".join(sorted(held))
        + ") — no licence was verified.",
        file=sys.stderr,
    )
    return Entitlement(frozenset(caps), frozenset(held), None, frozenset(grants))


def current_entitlement(*, now: Optional[datetime] = None) -> Entitlement:
    """Everything this installation holds. Never raises for a missing licence."""
    mocked = _mock()
    if mocked is not None:
        return mocked

    caps: set = set()
    products: set = set()
    grants: set = set()
    soonest: Optional[datetime] = None

    for path in token_paths():
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise LicenseError(f"the licence token at {path} could not be read: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LicenseError(f"the licence token at {path} is not JSON") from exc
        one = verify_token(envelope, now=now)
        caps |= one.capabilities
        products |= one.products
        grants |= one.grants
        if one.expires_at and (soonest is None or one.expires_at < soonest):
            soonest = one.expires_at

    return Entitlement(frozenset(caps), frozenset(products), soonest, frozenset(grants))


# ─── What a refusal says ────────────────────────────────────────────────────

#: A capability's name is not a sentence. This is what the customer reads.
_MEANING: Dict[str, str] = {}


def describe_capability(capability: str, sentence: str) -> None:
    """Give a capability the phrase a customer will read in a refusal."""
    _MEANING[capability] = sentence


def refusal(capability: str, entitlement: Entitlement) -> str:
    """Name what is held, what the act needs, and where to get it.

    An operator who reads "not licensed" and nothing else opens a support
    ticket.
    """
    what = _MEANING.get(capability, capability)
    grants = sorted(k for k, v in _REGISTRY.items() if capability in v)
    if entitlement.products:
        head = f"{what} is not covered by " + " or ".join(sorted(entitlement.products))
    else:
        head = f"{what} needs a licence, and this installation holds none"
    tail = " or ".join(grants) if grants else "no installed product"
    return f"{head}. It is granted by {tail}. See {_BUY}."


def scope_refusal(capability: str, word: str, entitlement: Entitlement) -> str:
    """Name the part that is missing and the parts that are held."""
    what = _MEANING.get(capability, capability)
    held = sorted(
        {w for g in entitlement.grants
         if capability in _REGISTRY.get(g.product, frozenset())
         for w in (g.scope or ())}
    )
    return (
        f"{what} for {word!r} is not covered: the licence held covers "
        + (", ".join(held) or "nothing")
        + f". A licence covering {word!r} adds to it. See {_BUY}."
    )


__all__ = [
    "Entitlement",
    "Grant",
    "LicenseError",
    "NOTHING",
    "TRUST_ANCHOR_B64",
    "current_entitlement",
    "describe_capability",
    "known_products",
    "refusal",
    "register_product",
    "scope_refusal",
    "token_paths",
    "verify_token",
]
