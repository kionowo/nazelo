"""Where sandbox evidence goes — one module per destination.

naZelo emits lifecycle events. It does not decide what happens to them: that is
:class:`~nazelo.protocols.EvidenceRecorder`, and these are implementations of it,
not the only ones possible.

| Recorder | What you get | When |
|---|---|---|
| :class:`~nazelo.recorders.litatoli.LitatoliEvidenceRecorder` | A signed, chained, offline-verifiable record | The run may have to be shown to someone who was not there |
| :class:`~nazelo.recorders.plain.PlainEvidenceRecorder` | One JSON object per line, no signature | Development, or feeding a system that does its own attesting |
| :class:`~nazelo.protocols.NullEvidenceRecorder` | Nothing | Evidence is deliberately not wanted |

Writing another is a class with one method. Sigstore, in-toto, a SIEM, an
internal pipeline — the protocol asks for `record_sandbox_event(event, details)`
and nothing else.

Two rules every recorder here follows, and a new one should:

**Never raise.** Aborting a sandbox teardown because its audit trail failed
trades a working sandbox for a missing record and gets both wrong. The outcome
goes in the returned ``VerificationResult``; the caller reads ``verified``.

**Never claim more than happened.** A recorder that cannot record returns
``verified=False``. One that records without tamper-evidence says so in the
record itself, because a file of JSON is very easy to mistake for an audit
trail months later, with this docstring nowhere to hand.
"""

from nazelo.recorders.litatoli import LitatoliEvidenceRecorder, LitatoliUnavailable
from nazelo.recorders.plain import PlainEvidenceRecorder

__all__ = [
    "LitatoliEvidenceRecorder",
    "LitatoliUnavailable",
    "PlainEvidenceRecorder",
]
