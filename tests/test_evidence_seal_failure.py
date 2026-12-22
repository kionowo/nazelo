"""A run whose evidence does not seal is not a passed run.

The audit's reproduction: a TL1 run with ``LitatoliEvidenceRecorder`` pointed
at a missing ``litatoli`` binary. The recorder, fail-closed, answered
``verified=False`` for every event — and nothing read the answer, so the run
ended ``PASSED`` with an empty chain. ``nazelo run`` was worse: it handed the
backends a ``NullEvidenceRecorder`` and sealed nothing, ever, while the
release notes said it recorded "signed evidence".

Held here: ``sandbox.create`` unsealed refuses the run before anything
exists; any later event unsealed makes the result ``ERROR`` and is listed on
it; and the command line seals when asked, says so when it is not, and exits
non-zero when a seal failed.
"""

from __future__ import annotations

import json
import platform
from datetime import datetime, timezone

import pytest
from click.testing import CliRunner

from nazelo._types import VerificationResult
from nazelo.backends import TrustLevel1Backend, fs_launcher_available
from nazelo.cli import main
from nazelo.protocols import (
    ExecutionRequest,
    RunRefusal,
    SealTrackingRecorder,
    VerificationStatus,
)
from nazelo.recorders.litatoli import LitatoliEvidenceRecorder
from nazelo.tokens import SandboxProfile, TrustLevel, issue_token

_HAS_BWRAP = platform.system() == "Linux" and fs_launcher_available()


def _profile() -> SandboxProfile:
    return SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t",
                          capabilities=frozenset({"exec", "fs:read:workspace"}),
                          ttl_seconds=3600)


class _FailOn:
    """Seals every event but the ones named, which it reports unsealed the
    way a fail-closed Litatoli recorder does."""

    def __init__(self, *events: str, raise_instead: bool = False) -> None:
        self.events, self.raise_instead, self.seen = set(events), raise_instead, []

    def record_sandbox_event(self, event, details):
        self.seen.append(event)
        now = datetime.now(tz=timezone.utc)
        if event in self.events:
            if self.raise_instead:
                raise OSError("disk full")
            return VerificationResult(verified=False, evidence_type=event, details=details,
                                      timestamp=now, error_message="sealing failed",
                                      persisted=False)
        return VerificationResult(verified=True, evidence_type=event, details=details,
                                  timestamp=now, persisted=True)


def test_an_unsealable_create_refuses_the_run(tmp_path):
    """The audit's repro: a missing litatoli binary."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    profile = _profile()
    backend = TrustLevel1Backend(
        workspace_path=workspace, token=issue_token(profile), profile=profile,
        evidence_recorder=LitatoliEvidenceRecorder(tmp_path / "chain.jsonl",
                                                   binary="/nonexistent/litatoli"))
    result = backend.execute(ExecutionRequest(command="touch ran", verify=True))
    assert result.reason is RunRefusal.EVIDENCE_UNSEALED
    assert result.exit_code == -1
    assert result.verification_status is VerificationStatus.ERROR
    assert not result.verified and not result.evidence_sealed
    assert "litatoli" in result.stderr
    assert not (workspace / "ran").exists()
    # Refused before any state was written.
    assert not list(backend._state_dir.glob("*.json"))


def test_a_create_whose_recorder_raises_refuses_the_run(tmp_path):
    profile = _profile()
    backend = TrustLevel1Backend(workspace_path=tmp_path, token=issue_token(profile),
                                 profile=profile,
                                 evidence_recorder=_FailOn("sandbox.create", raise_instead=True))
    result = backend.execute(ExecutionRequest(command="true"))
    assert result.reason is RunRefusal.EVIDENCE_UNSEALED
    assert "disk full" in result.stderr


@pytest.mark.skipif(not _HAS_BWRAP, reason="really launches bwrap")
@pytest.mark.parametrize("event", ["sandbox.exec", "sandbox.destroy"])
@pytest.mark.parametrize("raise_instead", [False, True])
def test_a_later_event_unsealed_is_no_pass(tmp_path, event, raise_instead):
    profile = _profile()
    recorder = _FailOn(event, raise_instead=raise_instead)
    backend = TrustLevel1Backend(workspace_path=tmp_path, token=issue_token(profile),
                                 profile=profile, evidence_recorder=recorder)
    result = backend.execute(ExecutionRequest(command="true", verify=True))
    assert result.exit_code == 0                  # the command's own answer stands…
    assert result.verification_status is VerificationStatus.ERROR   # …but no PASSED
    assert not result.verified and not result.evidence_sealed
    assert [f["event"] for f in result.evidence_failures] == [event]
    assert event in result.verification_error
    assert "sandbox.destroy" in recorder.seen     # the teardown still ran to the end


@pytest.mark.skipif(not _HAS_BWRAP, reason="really launches bwrap")
def test_a_loss_the_recorder_tolerates_is_listed_not_failed(tmp_path):
    """fail_closed=False is the caller's own choice: listed, not fatal."""
    profile = _profile()
    backend = TrustLevel1Backend(
        workspace_path=tmp_path, token=issue_token(profile), profile=profile,
        evidence_recorder=LitatoliEvidenceRecorder(tmp_path / "c.jsonl",
                                                   binary="/nonexistent/litatoli",
                                                   fail_closed=False))
    result = backend.execute(ExecutionRequest(command="true", verify=True))
    assert result.verification_status is VerificationStatus.PASSED
    assert result.evidence_sealed
    assert result.evidence_failures and all(f["tolerated"] for f in result.evidence_failures)


def test_the_tracker_never_raises():
    tracker = SealTrackingRecorder(_FailOn("x", raise_instead=True))
    answer = tracker.record_sandbox_event("x", {})
    assert answer.verified is False
    assert tracker.seal_failures == [{"event": "x", "error": "OSError: disk full",
                                      "tolerated": False}]


@pytest.mark.parametrize("answer, sealed", [(True, True), (False, False), (None, False)])
def test_a_recorder_answering_a_bare_value_is_read_as_that_value(answer, sealed):
    class _Bare:
        def record_sandbox_event(self, event, details):
            return answer

    tracker = SealTrackingRecorder(_Bare())
    tracker.record_sandbox_event("sandbox.exec", {})
    assert (tracker.seal_failures == []) is sealed


@pytest.mark.skipif(not _HAS_BWRAP, reason="really launches bwrap")
def test_the_cli_says_when_nothing_is_sealed(tmp_path, monkeypatch):
    """Without an evidence log, the run says it sealed nothing."""
    monkeypatch.delenv("NAZELO_EVIDENCE_LOG", raising=False)
    result = CliRunner().invoke(main, ["run", "-w", str(tmp_path), "-c", "exec",
                                       "-c", "fs:read:workspace", "true"])
    assert result.exit_code == 0, result.output
    assert "evidence: not sealed" in result.output


@pytest.mark.skipif(not _HAS_BWRAP, reason="TL1 must be available to get as far")
def test_the_cli_refuses_a_run_it_cannot_seal(tmp_path, monkeypatch):
    monkeypatch.setenv("LITATOLI_BINARY", "/nonexistent/litatoli")
    result = CliRunner().invoke(main, ["run", "-w", str(tmp_path), "--json",
                                       "-c", "exec", "-c", "fs:write:workspace",
                                       "--evidence-log", str(tmp_path / "chain.jsonl"),
                                       "touch ran"])
    assert result.exit_code != 0
    payload = json.loads(result.output[result.output.index("{"):])
    assert payload["reason"] == "evidence_unsealed"
    assert payload["evidence"]["sealed"] is False
    assert not (tmp_path / "ran").exists()
