"""
Execution backend protocol and shared data contracts.

Defines the ``ExecutionBackend`` protocol that all backends must satisfy,
the ``EvidenceRecorder`` protocol for dependency injection, and the
``ExecutionRequest`` / ``ExecutionResult`` dataclasses.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Union, runtime_checkable

from nazelo._types import VerificationResult, entry_persisted  # noqa: F401 — re-exported


class VerificationStatus(enum.Enum):
    """Why an execution is or is not verified — the four cases ``verified:
    bool`` used to collapse into a single ``False``.

    A caller keying a gate on ``verified`` cannot tell "the caller did not ask
    to verify" from "verification ran and the command failed" from "nothing ran
    because setup errored". Those need different handling (retry vs fail vs
    surface the error), so they are distinct values here.
    """

    NOT_REQUESTED = "not_requested"   # request.verify was False
    PASSED = "passed"                 # verification requested, command succeeded
    FAILED = "failed"                 # verification requested, command exited non-zero
    ERROR = "error"                   # could not run to a verifiable state (setup failed)


class RunRefusal(enum.Enum):
    """Why a run produced no exit status of the command's own.

    Every one of these reports ``exit_code -1``, so that number says only
    "not the command's answer" and cannot say which of them it was. A caller
    that must branch — retry a timeout, re-issue a token, give the operator a
    machine more memory, refuse the input — had to match the English sentence,
    which is free to be reworded.

    The values are lowercase with underscores so one can be a JSON key, a
    metric label or a shell comparison. **They are never reworded once
    published**; the sentence beside them may be reworded freely. Each is
    listed in ``docs/REFERENCE.md``, and
    ``tests/test_run_reason_codes_are_published.py`` fails the build when a
    member here is missing from that list or listed there without existing.
    """

    #: The command ran and was killed at the timeout.
    TIMEOUT = "timeout"
    #: The command could not be started, or died in a way the process runtime
    #: reported as an error of its own rather than an exit status. Raised where
    #: the backend catches exactly that: ``SubprocessError`` and ``OSError``.
    SPAWN_FAILED = "spawn_failed"
    #: The run ended on an error of the platform's own, of a kind the backend
    #: does not classify further. Distinct from ``spawn_failed`` because a
    #: backend that catches every exception cannot honestly claim the command
    #: failed to start — and a code that is sometimes wrong is worse than one
    #: that is only vague.
    RUN_ERRORED = "run_errored"
    #: The request's command could not be split into arguments. Nothing ran.
    COMMAND_NOT_TOKENIZABLE = "command_not_tokenizable"
    #: The backend promises resource limits and none could be installed here.
    #: Nothing ran.
    RESOURCE_LIMITS_UNAVAILABLE = "resource_limits_unavailable"
    #: The command's own result is in the fields beside this, but the sandbox
    #: was not fully torn down, so the run is not a success.
    TEARDOWN_DEGRADED = "teardown_degraded"
    #: The isolation runtime could not start a sandbox on this host — gVisor
    #: without the user namespace ``--rootless`` needs, refused by AppArmor or
    #: a container's policy. Nothing of the command ran; ``stderr`` says why
    #: and what would let it start.
    ISOLATION_UNAVAILABLE = "isolation_unavailable"
    #: The evidence recorder could not seal ``sandbox.create``: a run whose
    #: start is not in the chain could never be shown to anyone, so nothing
    #: ran. ``stderr`` carries the recorder's own error.
    EVIDENCE_UNSEALED = "evidence_unsealed"


@runtime_checkable
class EvidenceRecorder(Protocol):
    """Protocol for recording sandbox lifecycle evidence.

    Decouples execution backends from any concrete evidence verifier so
    that callers can inject any recorder (including test stubs or no-ops).
    """

    def record_sandbox_event(
        self, event: str, details: dict
    ) -> VerificationResult:
        """Persist a sandbox lifecycle event (e.g. ``sandbox.create``)."""
        ...


class NullEvidenceRecorder:
    """No-op recorder used when sandbox feature is disabled or no recorder is injected."""

    def record_sandbox_event(
        self, event: str, details: dict
    ) -> VerificationResult:
        return VerificationResult(
            verified=True,
            evidence_type=event,
            details=details,
            # Aware UTC, not naive: a naive datetime.now() is LOCAL time with
            # no offset, so a consumer serializing it (this is the evidence
            # timestamp, read by every consumer of the chain) reads local
            # time as UTC and the audit trail is off by the host's offset.
            timestamp=datetime.now(tz=timezone.utc),
            # Nothing is written: no entry to find in any chain.
            persisted=False,
        )


class SealTrackingRecorder:
    """Wraps an :class:`EvidenceRecorder` and keeps every seal that failed.

    A recorder reports a failed seal in its answer — ``verified=False`` from a
    fail-closed Litatoli recorder — and nothing in the backends read that
    answer: a run whose every event went unsealed ended ``PASSED``, which is
    the green result that established nothing. This keeps the failures where
    the backend reads them back when it builds the result.

    Never raises: a recorder that raises is a seal that failed, recorded as
    one, and the run's teardown still runs.

    ``seal_failures`` holds one ``{"event", "error", "tolerated"}`` per event
    that is not in the chain. ``tolerated`` is ``True`` when the recorder
    itself chose to go on without it (``LitatoliEvidenceRecorder`` with
    ``fail_closed=False``): the loss is still listed on the result, but it
    does not by itself fail the run.
    """

    def __init__(self, inner: "EvidenceRecorder") -> None:
        self._inner = inner
        self.seal_failures: list[dict] = []

    def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
        try:
            result = self._inner.record_sandbox_event(event, details)
        except Exception as exc:  # noqa: BLE001 — a raising recorder is an unsealed event
            self.seal_failures.append({"event": event, "error": f"{type(exc).__name__}: {exc}",
                                       "tolerated": False})
            return VerificationResult(
                verified=False, evidence_type=event, details=details,
                timestamp=datetime.now(tz=timezone.utc),
                error_message=f"the recorder raised: {exc}", persisted=False)
        # A recorder that answers a plain bool (older integrations and test
        # doubles do) is read as that bool; anything else without a true
        # ``verified`` — None, an object with no answer — is an unsealed event.
        ok = result if isinstance(result, bool) else getattr(result, "verified", False)
        if not ok:
            why = getattr(result, "error_message", None) or "the recorder did not verify it"
            self.seal_failures.append({"event": event, "error": why, "tolerated": False})
        elif getattr(result, "error_message", None) and not entry_persisted(result):
            self.seal_failures.append({"event": event, "error": result.error_message,
                                       "tolerated": True})
        return result


@dataclass
class ExecutionRequest:
    """Describes a command to execute via an :class:`ExecutionBackend`."""

    command: Union[str, List[str]]
    timeout: Optional[int] = None
    verify: bool = True
    unsafe_shell: bool = False
    cwd: Optional[Path] = None
    env: Optional[Dict[str, str]] = None
    # Per-run cap on captured stdout/stderr bytes (each). None = use the
    # backend default (NAZELO_MAX_OUTPUT_BYTES). Bounds the ORCHESTRATOR's memory,
    # which sits on the trusted side of the isolation boundary: the sandbox's
    # cgroup caps the workload, but an untrusted command emitting `yes` would
    # otherwise fill the supervisor's heap unbounded.
    max_output_bytes: Optional[int] = None
    # Host services to reach at 127.0.0.1:<port> inside the sandbox, each a
    # port or an object with a ``port``. A backend opens a door for a port
    # only when the profile grants ``service:<port>``, and refuses the run
    # otherwise. See nazelo.service_doors.
    services: tuple = ()


@dataclass
class ExecutionResult:
    """Uniform result returned by every :class:`ExecutionBackend`."""

    command: str
    exit_code: int
    stdout: str
    stderr: str
    backend_name: str
    # The sum type that replaces the old ``verified: bool``: which of the four
    # cases this was. ``verified`` (below) is a pure derivation of it, so the
    # two can never disagree — the bug that a lossy bool invited.
    verification_status: VerificationStatus = VerificationStatus.NOT_REQUESTED
    verification_result: Optional[VerificationResult] = None
    verification_error: Optional[str] = None
    # True when stdout or stderr hit the capture cap and the workload was killed
    # — so a consumer never reads truncated output as if it were complete.
    truncated: bool = False
    # The ACTUAL runtime configuration the backend ran, when it can extract one
    # (a MicroVM knows its VMM version, image digests, NIC, vsock and read-only
    # drives). Sealed by its digest downstream so an attestation binds to what
    # executed, not to the intended config. None when the backend exposes none.
    runtime_config: Optional[dict] = None
    #: Which refusal this was, when ``exit_code`` is not the command's own
    #: answer. ``None`` on a run that reached its own exit status. Set from one
    #: place per backend so a branch cannot report the sentence and drop the
    #: code — see ``refused_run`` in ``nazelo.backends``.
    reason: Optional[RunRefusal] = None
    #: The lifecycle events of this run that are not in the evidence chain,
    #: each ``{"event", "error", "tolerated"}`` (see
    #: :class:`SealTrackingRecorder`). Empty when every event was sealed — or
    #: when the recorder is one that seals nothing by design
    #: (:class:`NullEvidenceRecorder`). One that is not ``tolerated`` makes
    #: ``verification_status`` ``ERROR``: the run cannot be shown to have
    #: happened the way the result says.
    evidence_failures: tuple = ()

    @property
    def evidence_sealed(self) -> bool:
        """``False`` when an event of this run failed to seal and the recorder
        did not choose to tolerate it."""
        return not any(not f.get("tolerated") for f in self.evidence_failures)

    @property
    def verified(self) -> bool:
        """True iff verification was requested and the command passed.

        Kept for callers that only need pass/fail; those that must distinguish
        "not asked" / "failed" / "setup errored" read ``verification_status``.
        """
        return self.verification_status is VerificationStatus.PASSED


@runtime_checkable
class ExecutionBackend(Protocol):
    """Protocol that all execution backends must satisfy."""

    backend_name: str

    def is_available(self) -> bool:
        """Return ``True`` if this backend can accept commands right now."""
        ...

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        """Execute *request* and return an :class:`ExecutionResult`."""
        ...


@runtime_checkable
class OTInspectableBackend(ExecutionBackend, Protocol):
    """Extension of :class:`ExecutionBackend` for OT sandbox backends.

    OT backends run a Ghost PLC inside the network namespace and expose
    the network interface on which the eBPF TC filter must be attached
    for Modbus/TCP traffic inspection.
    """

    def get_inspection_interface(self) -> str:
        """Return the network interface name for eBPF TC filter attachment."""
        ...
