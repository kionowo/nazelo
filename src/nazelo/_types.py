"""Shared types for nazelo.

``VerificationResult`` is defined here so that the sandbox package has
no circular dependency on the governance layer, which re-exports it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass
class VerificationResult:
    """Result of an evidence verification check."""

    verified: bool
    evidence_type: str
    details: dict
    timestamp: datetime
    error_message: str | None = None
    # For a recorder: whether the entry reached the store. Distinct from
    # ``verified``, which a recorder told not to fail closed answers True for
    # an entry it lost. None where nothing was written.
    persisted: bool | None = None


def entry_persisted(result) -> bool:
    """Whether *result*, a recorder's answer, says its entry is in the store.

    ``persisted`` when the recorder states it. Otherwise an answer carrying an
    error is a tolerated failure, whatever ``verified`` says, and anything
    else is read for its ``verified`` — or its truth, for a recorder that
    answers a bare value."""
    persisted = getattr(result, "persisted", None)
    if persisted is not None:
        return bool(persisted)
    if getattr(result, "error_message", None):
        return False
    return bool(getattr(result, "verified", result))
