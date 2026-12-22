"""The bridge from naZelo's recorder seam to a Litatoli evidence chain.

Built around a fake `litatoli` binary rather than skipping when the real one is
absent. A skipped test reads as green, and that failure mode has already cost
this ecosystem real defects: a default code path calling a function that did
not exist, and a compliance gate writing SARIF to a directory nobody read.
Neither was caught because the only test covering them skipped.

What matters here is the assembly — what gets sealed, what the exit code says,
and what happens when sealing is impossible. None of it needs real signatures.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from nazelo.protocols import NullEvidenceRecorder, entry_persisted
from nazelo.recorders import LitatoliEvidenceRecorder


@pytest.fixture
def fake_litatoli(tmp_path: Path) -> Path:
    """Stands in for the binary: appends the attested payload, mirrors its exit code."""
    script = tmp_path / "litatoli"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        "log = args[args.index('--log-file') + 1]\n"
        "payload = json.loads(sys.stdin.read())\n"
        "with open(log, 'a') as fh:\n"
        "    fh.write(json.dumps(payload) + '\\n')\n"
        "sys.exit(payload['exit_code'])\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def _sealed(log: Path) -> list[dict]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def test_the_profile_travels_inside_the_sealed_record(tmp_path, fake_litatoli):
    """A record saying "this ran" is worth little to an assessor.

    "This ran at TL3, under these limits, allowed to reach only these hosts" is
    the claim. If the profile sits outside the signed bytes, the chain verifies
    perfectly and answers nothing.
    """
    log = tmp_path / "chain.jsonl"
    recorder = LitatoliEvidenceRecorder(
        log,
        profile={"trust_level": "TL3", "memory_mb": 512, "egress_allow": ["pypi.org"]},
        binary=str(fake_litatoli),
    )

    result = recorder.record_sandbox_event("sandbox.exec", {"sandbox_id": "sb-1"})
    assert result.verified

    body = json.loads(_sealed(log)[0]["stdout"])
    assert body["profile"]["trust_level"] == "TL3"
    assert body["profile"]["egress_allow"] == ["pypi.org"]
    assert body["details"]["sandbox_id"] == "sb-1"


def test_a_blocked_run_is_sealed_as_a_failure(tmp_path, fake_litatoli):
    """An egress block is the evidence, and it must read as one.

    Sealing every lifecycle event with exit_code 0 would produce a chain in
    which a blocked run and a clean run are indistinguishable without reading
    the payload — and the whole point of the record is that the outcome is
    legible.
    """
    log = tmp_path / "chain.jsonl"
    recorder = LitatoliEvidenceRecorder(log, binary=str(fake_litatoli))

    recorder.record_sandbox_event("sandbox.destroy", {"outcome": "success"})
    recorder.record_sandbox_event("sandbox.destroy", {"outcome": "ebpf_blocked"})
    recorder.record_sandbox_event("sandbox.destroy", {"blocked": True})

    codes = [e["exit_code"] for e in _sealed(log)]
    assert codes == [0, 1, 1]


def test_a_recorded_failure_is_not_a_sealing_failure(tmp_path, fake_litatoli):
    """The trap this seam sets.

    `litatoli attest` mirrors the attested command's exit code, so sealing a
    blocked run returns non-zero. Reading that as a broken signer would mark
    exactly the runs that matter most as unverified.
    """
    log = tmp_path / "chain.jsonl"
    recorder = LitatoliEvidenceRecorder(log, binary=str(fake_litatoli))

    result = recorder.record_sandbox_event("sandbox.destroy", {"outcome": "crash"})

    assert result.verified, "the event failed; the sealing did not"
    assert result.error_message is None
    assert result.persisted is True


def test_it_fails_closed_when_the_binary_is_missing(tmp_path):
    """A recorder that cannot seal must not report success.

    Returning verified=True here would be the failure this product exists to
    prevent: a green result that established nothing. The message has to name
    the missing piece, because "verification failed" tells an operator nothing
    they can act on.
    """
    recorder = LitatoliEvidenceRecorder(
        tmp_path / "chain.jsonl", binary=str(tmp_path / "absent")
    )

    result = recorder.record_sandbox_event("sandbox.create", {"sandbox_id": "sb-1"})

    assert result.verified is False
    assert result.persisted is False
    assert "litatoli" in (result.error_message or "")


def test_fail_open_is_available_but_must_be_asked_for(tmp_path):
    """Losing evidence is sometimes preferable to failing a run. Sometimes."""
    recorder = LitatoliEvidenceRecorder(
        tmp_path / "chain.jsonl", binary=str(tmp_path / "absent"), fail_closed=False
    )

    result = recorder.record_sandbox_event("sandbox.create", {})

    assert result.verified is True
    # Even fail-open records WHY, or the chain silently loses entries and
    # nothing anywhere says so.
    assert result.error_message
    # And it says the entry is not in the chain: a caller resting a claim on
    # the record reads that, not ``verified``.
    assert result.persisted is False
    assert entry_persisted(result) is False


def test_entry_persisted_reads_what_a_recorder_answers():
    from datetime import datetime, timezone

    from nazelo._types import VerificationResult

    def answer(**kw):
        return VerificationResult(verified=kw.pop("verified", True), evidence_type="e",
                                  details={}, timestamp=datetime.now(tz=timezone.utc), **kw)

    assert entry_persisted(answer(persisted=True))
    assert not entry_persisted(answer(persisted=False))
    # No persistence stated: an error beside verified=True is a tolerated loss.
    assert not entry_persisted(answer(error_message="litatoli could not write"))
    assert entry_persisted(answer())
    assert not entry_persisted(answer(verified=False))
    assert entry_persisted(True) and not entry_persisted(None)
    assert not entry_persisted(NullEvidenceRecorder().record_sandbox_event("e", {}))


def test_recording_never_raises(tmp_path):
    """Sealing must not abort a teardown.

    Raising from the audit trail trades a working sandbox for a missing record
    and gets both wrong. The caller reads `verified`.
    """
    recorder = LitatoliEvidenceRecorder(
        tmp_path / "nested" / "deep" / "chain.jsonl", binary=str(tmp_path / "absent")
    )
    result = recorder.record_sandbox_event("sandbox.destroy", {})
    assert result.verified is False


def test_it_satisfies_the_recorder_protocol(tmp_path, fake_litatoli):
    """It must be injectable wherever NullEvidenceRecorder is."""
    from nazelo.protocols import EvidenceRecorder

    recorder: EvidenceRecorder = LitatoliEvidenceRecorder(
        tmp_path / "chain.jsonl", binary=str(fake_litatoli)
    )
    assert recorder.record_sandbox_event("sandbox.create", {}).verified
