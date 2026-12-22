"""A plain recorder — it records, it does not attest.

The counterpart to :class:`~nazelo.recorders.litatoli.LitatoliEvidenceRecorder`,
and it exists for two reasons.

The first is practical: during development you want to see what the sandbox did
without installing a signing tool or managing keys, and a downstream system
(Sigstore, in-toto, a SIEM, your own pipeline) may want the raw events to do its
own thing with them.

The second is that :class:`~nazelo.protocols.EvidenceRecorder` is the extension
point, and a seam with one implementation does not look like a seam. Shipping
only the Litatoli recorder would read as "naZelo's evidence goes to Litatoli",
which is a product statement naZelo does not make: it emits events, and where they
go is yours to choose.

The two are named along the same axis on purpose. `litatoli` and `plain` are
both answers to *what happens to the events* — attested into a verifiable chain,
or written down. Naming this one after its file format would have put a format
beside a product and invited the reader to wonder which kind of thing the other
was.

**What this does NOT give you**, stated here because a file full of JSON is very
easy to mistake for an audit trail:

- **No signature.** Anyone who can write the file can rewrite any line, and
  nothing detects it.
- **No chaining.** Entries do not reference each other, so deleting one from the
  middle leaves no trace at all — not even the gap a sequence number would show.
- **No completeness.** The file is as complete as the last process that touched
  it decided to leave it.

Every one of those is what the Litatoli recorder adds. If a record here ever
needs to be shown to somebody who was not present, it is the wrong recorder.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nazelo._types import VerificationResult

_DEFAULT_LOG = Path(".nazelo/events.jsonl")


class PlainEvidenceRecorder:
    """Append sandbox lifecycle events to a file, as one JSON object per line.

    ``profile`` is included in every record for the same reason the Litatoli
    recorder seals it: "this ran" is not a claim anyone can act on, whereas
    "this ran at TL3, under these limits" is.
    """

    def __init__(
        self,
        log_file: str | Path = _DEFAULT_LOG,
        *,
        profile: dict[str, Any] | None = None,
    ) -> None:
        self._log_file = Path(log_file)
        self._profile = dict(profile or {})

    def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
        """Append one event. Never raises; the result carries the outcome.

        Same contract as every other recorder: losing an audit line must not
        abort a sandbox teardown, so the caller reads ``verified`` rather than
        catching.
        """
        now = datetime.now(tz=timezone.utc)
        record = {
            "event": event,
            "timestamp": now.isoformat(),
            "profile": self._profile,
            "details": details,
            # Said in the record itself, not only in this module's docstring.
            # A consumer reading the file months from now has the docstring
            # nowhere to hand, and "it was in JSON so I assumed it was signed"
            # is exactly how an unsigned log gets shown to an auditor.
            "tamper_evident": False,
        }
        try:
            self._append(json.dumps(record, sort_keys=True, default=str))
        except OSError as exc:
            return VerificationResult(
                verified=False,
                evidence_type=event,
                details=details,
                timestamp=now,
                error_message=f"could not write {self._log_file}: {exc}",
            )
        return VerificationResult(
            verified=True,
            evidence_type=event,
            # Repeated on the result so a caller that only inspects the return
            # value is not left believing more than happened.
            details={**details, "recorded_to": str(self._log_file), "tamper_evident": False},
            timestamp=now,
        )

    def _append(self, line: str) -> None:
        """Append one line, flushed to disk before returning.

        A sandbox teardown is frequently followed by the process exiting, and a
        buffered write would then be lost precisely for the events most worth
        keeping — the ones at the end of a run that crashed.
        """
        self._log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self._log_file, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
