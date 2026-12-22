"""The plain recorder, and the honesty it owes.

Its whole risk is that a file of JSON objects looks exactly like an audit trail.
Someone finds it in eighteen months, sees timestamps and structured events, and
hands it to an assessor. These tests hold the parts that stop that: the record
says of itself that it is not tamper-evident, and so does the result the caller
gets back.
"""

from __future__ import annotations

import json
from pathlib import Path

from nazelo.recorders import PlainEvidenceRecorder


def _lines(log: Path) -> list[dict]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def test_it_records_the_event_and_the_profile(tmp_path):
    """Same reason the Litatoli recorder seals the profile.

    "This ran" is not a claim anyone can act on. "This ran at TL2, capped at
    256 MB" is.
    """
    log = tmp_path / "events.jsonl"
    recorder = PlainEvidenceRecorder(log, profile={"trust_level": "TL2", "memory_mb": 256})

    result = recorder.record_sandbox_event("sandbox.exec", {"sandbox_id": "sb-1"})
    assert result.verified

    (entry,) = _lines(log)
    assert entry["event"] == "sandbox.exec"
    assert entry["profile"]["trust_level"] == "TL2"
    assert entry["details"]["sandbox_id"] == "sb-1"


def test_every_record_says_it_is_not_tamper_evident(tmp_path):
    """The line that stops this file being mistaken for evidence.

    A module docstring is not where the reader will be. Whoever opens this file
    in eighteen months has the record and nothing else, so the record has to
    carry the caveat itself.
    """
    log = tmp_path / "events.jsonl"
    recorder = PlainEvidenceRecorder(log)

    recorder.record_sandbox_event("sandbox.create", {})
    recorder.record_sandbox_event("sandbox.destroy", {})

    assert all(e["tamper_evident"] is False for e in _lines(log))


def test_the_returned_result_says_it_too(tmp_path):
    """A caller that never opens the file must not be left believing more."""
    recorder = PlainEvidenceRecorder(tmp_path / "events.jsonl")

    result = recorder.record_sandbox_event("sandbox.create", {})

    assert result.verified is True
    assert result.details["tamper_evident"] is False


def test_it_appends_rather_than_replaces(tmp_path):
    """Each event is a line; a second run must not erase the first."""
    log = tmp_path / "events.jsonl"
    for i in range(3):
        PlainEvidenceRecorder(log).record_sandbox_event("sandbox.exec", {"n": i})

    assert [e["details"]["n"] for e in _lines(log)] == [0, 1, 2]


def test_a_write_failure_is_reported_not_raised(tmp_path):
    """Losing an audit line must not abort a teardown.

    The path is a file, so treating it as a directory fails — standing in for
    a full disk or a read-only mount, which is when this actually happens.
    """
    blocker = tmp_path / "blocked"
    blocker.write_text("not a directory", encoding="utf-8")
    recorder = PlainEvidenceRecorder(blocker / "events.jsonl")

    result = recorder.record_sandbox_event("sandbox.destroy", {})

    assert result.verified is False
    assert "could not write" in (result.error_message or "")


def test_it_satisfies_the_recorder_protocol(tmp_path):
    """It must be injectable wherever the others are — that is the point of it."""
    from nazelo.protocols import EvidenceRecorder

    recorder: EvidenceRecorder = PlainEvidenceRecorder(tmp_path / "events.jsonl")
    assert recorder.record_sandbox_event("sandbox.create", {}).verified


def test_the_two_recorders_are_interchangeable(tmp_path):
    """The seam is only real if a caller can swap them without knowing which.

    A backend takes an EvidenceRecorder; it must not care whether the events end
    up attested or merely written down.
    """
    from nazelo.recorders import LitatoliEvidenceRecorder

    for recorder in (
        PlainEvidenceRecorder(tmp_path / "plain.jsonl"),
        LitatoliEvidenceRecorder(tmp_path / "chain.jsonl", binary=str(tmp_path / "absent")),
    ):
        result = recorder.record_sandbox_event("sandbox.create", {"sandbox_id": "sb-1"})
        assert result.evidence_type == "sandbox.create"
        assert result.timestamp.tzinfo is not None, "aware UTC, never naive local time"
