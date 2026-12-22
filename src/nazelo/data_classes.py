"""Data-class catalog — which fields carry which class of data.

This CORE module ships the generic, IT-wide classes — PII (GDPR), PHI (HIPAA),
PCI (PCI-DSS), secrets — and the MECHANISM (classify, enforce). It does **not**
hardcode any one vertical's vocabulary: a domain contributes its own classes
through :func:`register_data_class`. naZelo's industrial/critical vertical lives
in the ``nazelo-critical`` package, which registers the ``critical`` class
(control/safety over a physical process — IEC 62443 / NERC CIP);
:func:`load_catalog` imports it best-effort, so ``critical`` is active exactly
when that extension is installed. A deployment overrides everything via
``NAZELO_DATA_CLASSES`` (a JSON ``{class: [patterns]}`` map).

Two detection modes, both deterministic and explainable (the DLP approach):
**by field NAME** (a substring match — :func:`classify_field`) and **by VALUE**
(a regex on the value — :func:`classify_value`), so a classified value in an
exotically-named field is still caught.
"""

from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional, Tuple

PUBLIC = "public"

# Core, IT-wide classes. Patterns are lowercased substrings matched against the
# lowercased field name. A vertical's classes (e.g. `critical`) are NOT here —
# they register from their own package (see register_data_class).
DEFAULT_DATA_CLASSES: Dict[str, List[str]] = {
    # Payment — PCI-DSS
    "pci": ["card_number", "cardnumber", "card_no", "pan", "cvv", "cvc", "cvv2",
            "card_holder", "cardholder", "expiry", "exp_date", "iban", "bic",
            "routing_number", "account_number", "acct_no"],
    # Health — HIPAA
    "phi": ["diagnosis", "icd10", "icd9", "icd_", "mrn", "medical_record",
            "patient_id", "treatment", "prescription", "medication", "allergy",
            "blood_type", "health", "clinical", "lab_result"],
    # Credentials / secrets
    "secret": ["password", "passwd", "pwd", "api_key", "apikey", "secret",
               "private_key", "privatekey", "token", "access_token", "refresh_token",
               "credential", "bearer", "session_id", "client_secret", "otp",
               "ssh_key", "auth_token"],
    # Personal data — GDPR
    "pii": ["email", "e_mail", "phone", "telephone", "mobile", "msisdn",
            "address", "street", "zipcode", "zip_code", "postal_code", "postcode",
            "date_of_birth", "dob", "birth_date", "birthdate", "ssn",
            "social_security", "national_id", "passport", "driver_license",
            "ip_address", "ipaddr", "geolocation", "latitude", "longitude",
            "first_name", "last_name", "full_name", "surname", "gender",
            "nationality", "tax_id"],
}

# Base sensitivity order for the core classes (most sensitive first).
_BASE_PRIORITY = ["pci", "phi", "secret", "pii"]

# Classes contributed by an installed vertical/extension, {name: (patterns, top)}.
_REGISTERED: Dict[str, Tuple[List[str], bool]] = {}
_CATALOG_CACHE: Optional[List[Tuple[str, Tuple[str, ...]]]] = None


def register_data_class(name: str, patterns, *, most_sensitive: bool = False) -> None:
    """Contribute a data class from a vertical/extension package (call at import).
    ``most_sensitive`` puts it ahead of every core class in the sensitivity order —
    a control value outranks PCI. Idempotent; invalidates the cache."""
    global _CATALOG_CACHE
    _REGISTERED[name] = (list(patterns), most_sensitive)
    _CATALOG_CACHE = None


def _load_extensions() -> None:
    """Best-effort import of known vertical registrars, so their classes are active
    when the package is installed and absent when it is not. Never raises."""
    try:
        import nazelo_critical.data_classes  # noqa: F401 — registers `critical`
    except Exception:  # noqa: BLE001 — the extension is optional
        pass


def _order(catalog: Dict[str, List[str]]) -> List[Tuple[str, Tuple[str, ...]]]:
    top = [c for c, (_p, t) in _REGISTERED.items() if t and c in catalog]
    rest_reg = [c for c, (_p, t) in _REGISTERED.items() if not t and c in catalog]
    order = top + [c for c in _BASE_PRIORITY if c in catalog] + rest_reg
    order += [c for c in catalog if c not in order]
    return [(c, tuple(p.lower() for p in catalog[c])) for c in order]


def _merged_default() -> Dict[str, List[str]]:
    merged = dict(DEFAULT_DATA_CLASSES)
    for name, (patterns, _top) in _REGISTERED.items():
        merged[name] = patterns
    return merged


def load_catalog(path: Optional[str] = None) -> List[Tuple[str, Tuple[str, ...]]]:
    """The active catalog, sensitivity-ordered. ``path`` or ``$NAZELO_DATA_CLASSES``
    (a JSON ``{class: [patterns]}``) REPLACES the built-in set when present;
    otherwise the core classes plus any classes an installed extension registered.
    Cached per process; pass a path to force a fresh load."""
    global _CATALOG_CACHE
    src = path or os.environ.get("NAZELO_DATA_CLASSES")
    if src is not None:
        try:
            catalog = json.loads(open(src, encoding="utf-8").read())
            if not isinstance(catalog, dict):
                raise ValueError("data-class catalog must be {class: [patterns]}")
            return _order({str(k): list(v) for k, v in catalog.items()})
        except (OSError, ValueError, json.JSONDecodeError):
            # Fail-safe to the built-in set — a broken override must not silently
            # disable data governance.
            pass
    if _CATALOG_CACHE is None:
        _load_extensions()
        _CATALOG_CACHE = _order(_merged_default())
    return _CATALOG_CACHE


def known_classes(catalog=None) -> frozenset:
    """Every class name this catalog can ever return, field patterns and value
    shapes together.

    A consumer needs this to reject a contract that forbids a class nothing
    detects: `blocked_data_classes: ["financial"]` looks like governance and
    enforces nothing, because no pattern and no value shape ever answers
    "financial". Asking here rather than reading `DEFAULT_DATA_CLASSES` keeps
    the answer right when a vertical has registered its own.
    """
    names = {name for name, _patterns in (catalog or load_catalog())}
    names |= {cls for cls, _rx in _VALUE_MATCHERS}
    names |= {cls for cls, _rx in _REGISTERED_VALUE}
    names.add("public")
    return frozenset(names)


def classify_field(name: str, catalog=None) -> str:
    """The data class of a field NAME (the most sensitive class whose pattern the
    lowercased name contains), or ``public`` if none match."""
    n = name.lower()
    for cls, patterns in (catalog or load_catalog()):
        if any(p in n for p in patterns):
            return cls
    return PUBLIC


# --- value-based detection ---------------------------------------------------
# A classified VALUE in an innocuously-named field ("note", "data", "x") escapes
# name matching; these regexes catch the value itself. Ordered most-sensitive
# first. Deliberately conservative (few false positives) — a customer widens via
# register_value_matcher. `critical` control values have no universal value shape,
# so they stay name-based (or a vertical registers its own matcher).

def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = ord(d) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


_VALUE_MATCHERS: List[Tuple[str, "re.Pattern"]] = [
    # PCI — a 13–19 digit run that passes Luhn (checked below)
    ("pci", re.compile(r"\b\d[\d \-]{11,21}\d\b")),
    # secret — common token shapes (JWT, AWS key, GitHub token, long hex/b64 keys)
    ("secret", re.compile(
        r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"      # JWT
        r"|\bAKIA[0-9A-Z]{16}\b"                                          # AWS key id
        r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"                                # GitHub token
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")),                        # PEM private key
    # pii — email, then a bare SSN-shaped value
    ("pii", re.compile(r"\b[\w.+\-]+@[\w\-]+\.[\w.\-]+\b"
                       r"|\b\d{3}-\d{2}-\d{4}\b")),
]

_REGISTERED_VALUE: List[Tuple[str, "re.Pattern"]] = []


def register_value_matcher(cls: str, pattern: str) -> None:
    """Contribute a value-detection regex from a vertical/extension (call at
    import). Matched before the core matchers, so a vertical's shapes win."""
    _REGISTERED_VALUE.append((cls, re.compile(pattern)))


def classify_value(value) -> str:
    """The data class inferred from a VALUE by regex, or ``public``. Only strings
    (and stringifiable scalars) are inspected; a PCI candidate must also pass the
    Luhn check to keep false positives low."""
    if not isinstance(value, str):
        if isinstance(value, (int, float, bool)) and not isinstance(value, bool):
            value = str(value)
        else:
            return PUBLIC
    _load_extensions()
    for cls, pat in _REGISTERED_VALUE + _VALUE_MATCHERS:
        m = pat.search(value)
        if not m:
            continue
        if cls == "pci":
            digits = re.sub(r"\D", "", m.group(0))
            if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                continue
        return cls
    return PUBLIC
