"""Tests for protocols, data contracts, and NullEvidenceRecorder."""

from __future__ import annotations

from datetime import datetime

from nazelo._types import VerificationResult
from nazelo.protocols import (
    EvidenceRecorder,
    ExecutionRequest,
    ExecutionResult,
    NullEvidenceRecorder,
    VerificationStatus,
)


class TestVerificationResult:
    def test_creation(self):
        r = VerificationResult(
            verified=True,
            evidence_type="sandbox.exec",
            details={"exit_code": 0},
            timestamp=datetime.now(),
        )
        assert r.verified is True
        assert r.evidence_type == "sandbox.exec"
        assert r.error_message is None

    def test_with_error(self):
        r = VerificationResult(
            verified=False,
            evidence_type="file_existence",
            details={},
            timestamp=datetime.now(),
            error_message="not found",
        )
        assert r.verified is False
        assert r.error_message == "not found"


class TestExecutionRequest:
    def test_defaults(self):
        req = ExecutionRequest(command="echo hello")
        assert req.command == "echo hello"
        assert req.timeout is None
        assert req.verify is True
        assert req.unsafe_shell is False
        assert req.cwd is None
        assert req.env is None

    def test_custom(self):
        req = ExecutionRequest(
            command="ls -la",
            timeout=60,
            verify=False,
            unsafe_shell=True,
            cwd="/tmp",
            env={"FOO": "bar"},
        )
        assert req.timeout == 60
        assert req.unsafe_shell is True
        assert req.env == {"FOO": "bar"}


class TestExecutionResult:
    def test_creation(self):
        r = ExecutionResult(
            command="echo ok",
            exit_code=0,
            stdout="ok\n",
            stderr="",
            verification_status=VerificationStatus.PASSED,
            backend_name="test",
        )
        assert r.exit_code == 0
        assert r.verified is True
        assert r.verification_result is None
        assert r.verification_error is None

    def test_verified_is_derived_from_status(self):
        # verified is a pure derivation of verification_status — they can never
        # disagree, and only PASSED yields True.
        def result(status):
            return ExecutionResult(
                command="c", exit_code=0, stdout="", stderr="",
                backend_name="t", verification_status=status,
            )
        assert result(VerificationStatus.PASSED).verified is True
        assert result(VerificationStatus.FAILED).verified is False
        assert result(VerificationStatus.NOT_REQUESTED).verified is False
        assert result(VerificationStatus.ERROR).verified is False

    def test_error_status_carries_a_reason(self):
        r = ExecutionResult(
            command="c", exit_code=-1, stdout="", stderr="boom",
            backend_name="t",
            verification_status=VerificationStatus.ERROR,
            verification_error="setup failed: boom",
        )
        # ERROR (nothing ran) is distinguishable from FAILED (ran, failed).
        assert r.verified is False
        assert r.verification_status is VerificationStatus.ERROR
        assert r.verification_error == "setup failed: boom"


class TestNullEvidenceRecorder:
    def test_satisfies_protocol(self):
        recorder = NullEvidenceRecorder()
        assert isinstance(recorder, EvidenceRecorder)

    def test_returns_verified_result(self):
        recorder = NullEvidenceRecorder()
        result = recorder.record_sandbox_event("sandbox.create", {"sandbox_id": "abc"})
        assert isinstance(result, VerificationResult)
        assert result.verified is True
        assert result.evidence_type == "sandbox.create"
        assert result.details == {"sandbox_id": "abc"}

    def test_multiple_calls(self):
        recorder = NullEvidenceRecorder()
        r1 = recorder.record_sandbox_event("sandbox.create", {})
        r2 = recorder.record_sandbox_event("sandbox.exec", {})
        r3 = recorder.record_sandbox_event("sandbox.destroy", {})
        assert r1.evidence_type == "sandbox.create"
        assert r2.evidence_type == "sandbox.exec"
        assert r3.evidence_type == "sandbox.destroy"


class TestProtocolConformance:
    """Verify that protocol runtime checking works."""

    def test_custom_recorder_satisfies_protocol(self):
        class MyRecorder:
            def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
                return VerificationResult(
                    verified=True,
                    evidence_type=event,
                    details=details,
                    timestamp=datetime.now(),
                )

        assert isinstance(MyRecorder(), EvidenceRecorder)

    def test_non_conforming_class_fails(self):
        class NotARecorder:
            pass

        assert not isinstance(NotARecorder(), EvidenceRecorder)
