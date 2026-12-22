"""An :class:`~nazelo.protocols.EvidenceRecorder` that seals into a Litatoli chain.

naZelo already produces evidence about what it ran. What it lacked was somewhere
to put it that an auditor can check: the recorder seam existed and nothing was
plugged into it, so every lifecycle event went to :class:`NullEvidenceRecorder`
and vanished.

This records them into an append-only, BLAKE3 + Ed25519 chain that verifies
**offline**, with no server and no naZelo installed. That is the property that
makes a sandbox run usable as evidence months later, by someone who was not
there.

**By subprocess, never by import.** The `litatoli` binary is the one
``LITATOLI_BINARY`` names, else the one on PATH. naZelo therefore gains no
dependency on Litatoli — which matters beyond tidiness: Litatoli defines the
record shape a sandbox emits (`OtRunInput`, read by `attest-ot-run`), so a
library-level dependency here would eventually close a cycle between the two.
A pipe cannot.

**The profile travels inside the signed bytes.** A record saying "this ran" is
worth little; "this ran at TL3, under these limits, allowed to reach only these
hosts" is what an assessor reads. Sealing the event without its profile would
produce a chain that verifies perfectly and answers nothing.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nazelo._types import VerificationResult

_DEFAULT_LOG = Path(".litatoli/evidence/nazelo.jsonl")
_TIMEOUT_S = 15
#: How much of Litatoli's own error a refusal carries: all of any real one,
#: and a bound on a binary that prints without end.
_ERROR_CHARS = 4000

#: What to do when the binary is missing, for whoever reads it: a command-line
#: user as much as a caller of this class.
_INSTALL = ("Install Litatoli (a separate product, not installed with naZelo) and "
            "create its signing key with `litatoli keygen`, or name the binary with "
            "LITATOLI_BINARY.")


class LitatoliUnavailable(RuntimeError):
    """The `litatoli` binary could not be found or could not seal."""


class LitatoliEvidenceRecorder:
    """Seal sandbox lifecycle events into a Litatoli evidence chain.

    ``profile`` is any mapping describing the sandbox the events belong to —
    trust level, resource limits, egress allowlist. It is included in every
    sealed record, because the claim an assessor cares about is the pair
    (what ran, under what constraints) and half of it is useless.

    ``fail_closed`` decides what happens when sealing is impossible. The
    default is ``True``: a recorder that cannot seal returns ``verified=False``
    rather than pretending. Returning ``True`` would be the failure this whole
    product exists to prevent — a green result that established nothing. Set it
    to ``False`` only where losing evidence is genuinely preferable to failing
    a run, and know that you are choosing that.
    """

    def __init__(
        self,
        log_file: str | Path = _DEFAULT_LOG,
        *,
        profile: dict[str, Any] | None = None,
        binary: str | None = None,
        fail_closed: bool = True,
    ) -> None:
        self._log_file = Path(log_file)
        self._profile = dict(profile or {})
        self._binary = binary
        self._fail_closed = fail_closed

    # -- the protocol ------------------------------------------------------

    def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
        """Seal one lifecycle event. Never raises; the result carries the outcome.

        Raising here would abort a sandbox teardown because its *audit trail*
        failed, which trades a working sandbox for a missing record and gets
        both wrong. The caller reads ``verified`` to decide whether to go on,
        and ``persisted`` to know whether the entry is in the chain: with
        ``fail_closed=False`` a lost entry is ``verified`` and not persisted.
        """
        now = datetime.now(tz=timezone.utc)
        try:
            binary = self._resolve()
            self._seal(binary, event, details)
        except LitatoliUnavailable as exc:
            return VerificationResult(
                verified=not self._fail_closed,
                evidence_type=event,
                details=details,
                timestamp=now,
                error_message=str(exc),
                persisted=False,
            )
        return VerificationResult(
            verified=True,
            evidence_type=event,
            details={**details, "sealed_to": str(self._log_file)},
            timestamp=now,
            persisted=True,
        )

    # -- internals ---------------------------------------------------------

    def _resolve(self) -> str:
        binary = (self._binary or os.environ.get("LITATOLI_BINARY", "").strip()
                  or shutil.which("litatoli"))
        if not binary:
            raise LitatoliUnavailable(
                "the `litatoli` binary was not found (LITATOLI_BINARY is unset, and "
                "there is none on PATH). It is what seals and signs the chain; naZelo "
                f"only produces the events. {_INSTALL}"
            )
        if not Path(binary).exists():
            raise LitatoliUnavailable(f"the litatoli binary {binary} does not exist. {_INSTALL}")
        return binary

    def _seal(self, binary: str, event: str, details: dict) -> None:
        self._log_file.parent.mkdir(parents=True, exist_ok=True)

        # `attest` reads a pre-captured command result. A sandbox event is not a
        # command, so it is expressed as one: the event name is the "command",
        # and exit_code carries whether the sandbox itself succeeded — an
        # `ebpf_blocked` teardown is a FAILING record and must read as one in the
        # chain, not as a successful event that happens to mention a block.
        payload = {
            "command": f"[nazelo] {event}",
            "exit_code": self._exit_code_for(event, details),
            "stdout": json.dumps(
                {"event": event, "profile": self._profile, "details": details},
                indent=2,
                sort_keys=True,
                default=str,
            ),
            "stderr": "",
        }
        # Pass the correlation id (ADR-0005) so litatoli lifts it into the
        # entry's structured, signed top-level run_id field — queryable with
        # `litatoli query --run-id`, instead of buried in the payload.
        cmd = [binary, "attest", "--log-file", str(self._log_file)]
        # Fall back to the run_id the profile carries, so events emitted through
        # this recorder by the egress controller (which is handed the recorder
        # directly, not the backend's run-stamped wrapper) are correlated too.
        run_id = details.get("run_id") or self._profile.get("run_id")
        if run_id:
            cmd += ["--run-id", str(run_id)]
        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_S,
            )
        except FileNotFoundError as exc:
            raise LitatoliUnavailable(f"could not run {binary}") from exc
        except subprocess.TimeoutExpired as exc:
            raise LitatoliUnavailable("sealing timed out") from exc

        # `attest` mirrors the attested command's exit code, so a non-zero
        # return means "the recorded event failed", NOT "sealing failed". Only a
        # code it was not given indicates a broken signer.
        if proc.returncode not in (0, payload["exit_code"]):
            said = (proc.stderr or proc.stdout or "").strip()
            if len(said) > _ERROR_CHARS:
                said = said[:_ERROR_CHARS] + " [...]"
            raise LitatoliUnavailable(
                f"`litatoli attest` failed (exit status {proc.returncode}): "
                f"{said or 'it said nothing'}"
                + (". If Litatoli has no signing key yet, create one with "
                   "`litatoli keygen`" if "key" in said.lower() else "")
            )

    @staticmethod
    def _exit_code_for(event: str, details: dict) -> int:
        """Non-zero when the event records something going wrong.

        Read from the outcome the backend reports rather than from the event
        name: a teardown is a teardown whether the run succeeded or was blocked.
        """
        outcome = str(details.get("outcome", "")).lower()
        if outcome and outcome not in {"success", "ok", "completed"}:
            return 1
        if details.get("error") or details.get("blocked"):
            return 1
        return 0
