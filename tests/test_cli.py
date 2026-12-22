"""Smoke tests for the nazelo CLI."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from click.testing import CliRunner

from nazelo.cli import main
from nazelo.tokens import set_signing_key

_CLI_TEST_SIGNING_KEY = b"\x01" * 32


@pytest.fixture(autouse=True)
def _set_cli_signing_key():
    """Set a deterministic signing key before each CLI test and reset after."""
    set_signing_key(_CLI_TEST_SIGNING_KEY)
    yield
    set_signing_key(_CLI_TEST_SIGNING_KEY)


class TestCLIHelp:
    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "naZelo" in result.output
        assert "backends" in result.output
        assert "run" in result.output
        assert "token" in result.output

    def test_version(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        # The version pyproject.toml declares, not a copy of it that a
        # release has to remember to bump.
        import tomllib
        from pathlib import Path

        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        version = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
        assert version in result.output


class TestInfoCommand:
    def test_info(self):
        runner = CliRunner()
        result = runner.invoke(main, ["info"])
        assert result.exit_code == 0
        assert "TL1" in result.output
        assert "TL2" in result.output
        assert "TL3" in result.output
        assert "TL4" in result.output
        assert "LOCAL" in result.output
        assert "HARDENED" in result.output


class TestBackendsCommand:
    def test_backends_text(self):
        runner = CliRunner()
        result = runner.invoke(main, ["backends"])
        assert result.exit_code == 0
        assert "sandbox_tl1" in result.output
        assert "sandbox_tl2" in result.output

    def test_backends_json(self):
        import json

        runner = CliRunner()
        result = runner.invoke(main, ["backends", "--json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert len(data) == 4
        assert data[0]["trust_level"] == 1
        assert data[3]["trust_level"] == 4
        # Backend names should come from instances, not class names
        assert data[0]["backend"] == "sandbox_tl1"
        assert data[1]["backend"] == "sandbox_tl2"
        assert data[2]["backend"] == "sandbox_tl3"
        assert data[3]["backend"] == "sandbox_tl4"


class TestBackendsAvailabilityReflectsTools:
    """Regression: backends command should reflect tool presence, not constructor failures."""

    # Availability means "bwrap runs", not "bwrap is on the PATH" — this test
    # is about the CLI reporting the backends' answer, so it states the answer.
    @patch("nazelo.backends.fs_launcher_status", return_value=(True, ""))
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_bwrap_available_shows_ok(self, _sys, _which, _probe):
        import json

        runner = CliRunner()
        result = runner.invoke(main, ["backends", "--json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        tl1 = data[0]
        assert tl1["available"] is True


class TestTokenCommands:
    def test_token_issue(self):
        import json

        runner = CliRunner()
        result = runner.invoke(main, [
            "token", "issue",
            "--owner", "test-bot",
            "-t", "2",
            "-c", "exec",
            "--ttl", "120",
        ])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["owner"] == "test-bot"
        assert data["trust_level"] == 2
        assert data["trust_level_name"] == "CONTAINED"
        assert data["capabilities"] == ["exec"]
        assert data["ttl_seconds"] == 120
        assert len(data["signature"]) == 64

    def test_token_round_trip(self):
        import json

        runner = CliRunner()

        # Issue
        issue_result = runner.invoke(main, [
            "token", "issue",
            "--owner", "roundtrip",
            "-t", "1",
            "-c", "exec",
            "--ttl", "300",
        ])
        assert issue_result.exit_code == 0
        issued = json.loads(issue_result.output)

        # Verify
        verify_result = runner.invoke(main, [
            "token", "verify",
            issued["signature"],
            "-t", "1",
            "--owner", "roundtrip",
            "--sandbox-id", issued["sandbox_id"],
            "--ttl", "300",
            "-c", "exec",
            "--issued-at", issued["issued_at"],
        ])
        assert verify_result.exit_code == 0
        verified = json.loads(verify_result.output)
        assert verified["valid"] is True

    def test_token_verify_bad_signature(self):
        import json

        runner = CliRunner()
        result = runner.invoke(main, [
            "token", "verify",
            "0" * 64,
            "-t", "1",
            "--owner", "test",
            "--sandbox-id", "fake",
            "--ttl", "300",
            "-c", "exec",
            "--issued-at", "2026-01-01T00:00:00+00:00",
        ])
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["valid"] is False


class TestTokenForgeryViaCLI:
    def test_forged_signature_rejected(self):
        import json

        runner = CliRunner()
        result = runner.invoke(main, [
            "token", "verify",
            "a" * 64,  # not a valid keyed signature
            "-t", "1",
            "--owner", "attacker",
            "--sandbox-id", "fake-id",
            "--ttl", "300",
            "-c", "exec",
            "--issued-at", "2026-01-01T00:00:00+00:00",
        ])
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["valid"] is False


class TestTokenVerifyCrossProcessSemantics:
    """Regression: tokens must verify across invocations with stable configured key."""

    def test_token_issued_with_env_key_verifies_with_same_env_key(self):
        """Simulates cross-process: issue in one CLI call, verify in another."""
        import json
        import os

        import nazelo.tokens as _tokens_mod

        stable_key_hex = "bb" * 32
        os.environ["NAZELO_SIGNING_KEY"] = stable_key_hex
        _tokens_mod._SIGNING_KEY = None  # force re-derive from env

        runner = CliRunner()
        try:
            # Issue
            issue_result = runner.invoke(main, [
                "token", "issue",
                "--owner", "cross-proc",
                "-t", "1",
                "-c", "exec",
                "--ttl", "300",
            ])
            assert issue_result.exit_code == 0
            issued = json.loads(issue_result.output)

            # Simulate second process: clear cached key
            _tokens_mod._SIGNING_KEY = None

            # Verify — should succeed with same env key
            verify_result = runner.invoke(main, [
                "token", "verify",
                issued["signature"],
                "-t", "1",
                "--owner", "cross-proc",
                "--sandbox-id", issued["sandbox_id"],
                "--ttl", "300",
                "-c", "exec",
                "--issued-at", issued["issued_at"],
            ])
            assert verify_result.exit_code == 0
            verified = json.loads(verify_result.output)
            assert verified["valid"] is True
        finally:
            os.environ.pop("NAZELO_SIGNING_KEY", None)
            set_signing_key(b"\x01" * 32)

    def test_token_issued_with_different_key_fails_verification(self):
        """A token issued under one key must not verify under a different key."""
        import json

        runner = CliRunner()

        # Issue with key A
        set_signing_key(b"\xaa" * 32)
        issue_result = runner.invoke(main, [
            "token", "issue",
            "--owner", "key-a",
            "-t", "1",
            "-c", "exec",
            "--ttl", "300",
        ])
        assert issue_result.exit_code == 0
        issued = json.loads(issue_result.output)

        # Verify with key B
        set_signing_key(b"\xbb" * 32)
        verify_result = runner.invoke(main, [
            "token", "verify",
            issued["signature"],
            "-t", "1",
            "--owner", "key-a",
            "--sandbox-id", issued["sandbox_id"],
            "--ttl", "300",
            "-c", "exec",
            "--issued-at", issued["issued_at"],
        ])
        assert verify_result.exit_code == 1
        data = json.loads(verify_result.output)
        assert data["valid"] is False


class TestRunCommand:
    def test_run_no_backend(self):
        """Run should fail gracefully when no backend is available."""
        runner = CliRunner()
        result = runner.invoke(main, ["run", "echo hello"])
        # In CI/devcontainer, bwrap is likely missing
        assert result.exit_code == 1
        assert "not available" in result.output or "Error" in result.output

    def test_run_with_trust_level(self):
        runner = CliRunner()
        result = runner.invoke(main, ["run", "-t", "2", "echo hello"])
        # May succeed (exit 0) if unshare is available, or fail (exit 1) if not
        assert result.exit_code in (0, 1)

    def test_run_with_json_flag(self):
        runner = CliRunner()
        result = runner.invoke(main, ["run", "--json", "echo hello"])
        assert result.exit_code == 1

    def test_run_with_capabilities(self):
        runner = CliRunner()
        result = runner.invoke(
            main, ["run", "-c", "exec", "-c", "fs:read:/tmp", "echo hi"]
        )
        assert result.exit_code == 1

    def test_run_with_timeout(self):
        runner = CliRunner()
        result = runner.invoke(main, ["run", "--timeout", "5", "echo hi"])
        assert result.exit_code == 1


def _fake_backend_capturing(captured, **result_overrides):
    """A drop-in backend that records the egress_controller it was given."""
    from nazelo.protocols import ExecutionResult, VerificationStatus

    class _FakeBackend:
        backend_name = "fake"

        def __init__(self, *, workspace_path=None, token=None, profile=None,
                     egress_controller=None, **_kw):
            captured["egress_controller"] = egress_controller
            captured["profile"] = profile
            captured["run_id"] = _kw.get("run_id")
            self._run_id = _kw.get("run_id") or "fake-run"

        def is_available(self):
            return True

        def execute(self, request):
            captured["command"] = request.command
            return ExecutionResult(**{
                "command": "x", "exit_code": 0, "stdout": "", "stderr": "",
                "verification_status": VerificationStatus.PASSED, "backend_name": "fake",
                **result_overrides,
            })

    return _FakeBackend


def test_run_argv_keeps_arguments_exactly(tmp_path):
    captured = {}
    command = ["program with spaces", "value with spaces", 'quote"x', "trailing\\"]
    with patch("nazelo.backends.TrustLevel1Backend", _fake_backend_capturing(captured)):
        result = CliRunner().invoke(main, ["run", "--argv", "-w", str(tmp_path),
                                          "-c", "exec", "-c", "fs:read:workspace", "--", *command])
    assert result.exit_code == 0, result.output
    assert captured["command"] == command


def test_run_legacy_command_string_remains_a_string():
    captured = {}
    with patch("nazelo.backends.TrustLevel1Backend", _fake_backend_capturing(captured)):
        result = CliRunner().invoke(main, ["run", "echo 'value with spaces'"])
    assert result.exit_code == 0, result.output
    assert captured["command"] == "echo 'value with spaces'"


def test_run_multiple_words_require_explicit_argv():
    result = CliRunner().invoke(main, ["run", "echo", "hello"])
    assert result.exit_code == 2
    assert "--argv" in result.output


def test_windows_native_cli_projects_job_ceilings():
    captured = {}
    with patch("nazelo.cli.platform.system", return_value="Windows"), \
            patch("nazelo.backends.TrustLevel1Backend", _fake_backend_capturing(captured)):
        result = CliRunner().invoke(main, ["run", "--argv", "--memory-max", "128M",
                                          "--cpu", "0.5", "--", "program.exe"])
    assert result.exit_code == 0, result.output
    assert captured["profile"].memory_max_bytes == 128 * 1024**2
    assert captured["profile"].cpu_millicores == 500


def test_zero_exit_with_incomplete_execution_fails_and_keeps_diagnostics():
    import json

    from nazelo.protocols import VerificationStatus

    captured = {}
    with patch("nazelo.backends.TrustLevel1Backend", _fake_backend_capturing(
            captured, truncated=True, verification_status=VerificationStatus.ERROR,
            runtime_config={"disk_limit_bytes": None})):
        result = CliRunner().invoke(main, ["run", "--json", "echo hi"])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.output)
    assert payload["truncated"] and payload["verification_status"] == "error"
    assert payload["runtime_config"] == {"disk_limit_bytes": None}


class TestRunEgressController:
    """Comment 6: the CLI must build an EbpfEgressController for egress profiles."""

    @pytest.mark.parametrize(
        "preset,backend_attr",
        [("dev", "TrustLevel1Backend"), ("ci", "TrustLevel2Backend")],
    )
    def test_preset_passes_egress_controller(self, preset, backend_attr):
        from nazelo.ebpf_egress import EbpfEgressController

        captured: dict = {}
        runner = CliRunner()
        with patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason",
                   return_value=None), \
                patch(f"nazelo.backends.{backend_attr}", _fake_backend_capturing(captured)):
            result = runner.invoke(main, ["run", "--preset", preset, "echo hi"])
        assert result.exit_code == 0, result.output
        assert isinstance(captured["egress_controller"], EbpfEgressController)

    def test_manual_allow_passes_egress_controller(self):
        from nazelo.ebpf_egress import EbpfEgressController

        captured: dict = {}
        runner = CliRunner()
        with patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason",
                   return_value=None), \
                patch("nazelo.backends.TrustLevel1Backend", _fake_backend_capturing(captured)):
            result = runner.invoke(
                main, ["run", "-t", "1", "--allow", "github.com", "echo hi"]
            )
        assert result.exit_code == 0, result.output
        assert "egress" in captured["profile"].capabilities
        assert isinstance(captured["egress_controller"], EbpfEgressController)

    def test_missing_ebpf_tooling_rejected_with_actionable_error(self):
        """Nothing is patched but PATH: the operator must read the real
        sentence, which has to name the binary that is actually absent."""
        runner = CliRunner()
        which = lambda b: None if b == "bpftool" else f"/usr/bin/{b}"  # noqa: E731
        with patch("nazelo.ebpf_egress.shutil.which", side_effect=which), \
                patch("nazelo.ebpf_egress.platform.system", return_value="Linux"):
            result = runner.invoke(main, ["run", "--preset", "dev", "echo hi"])
        assert result.exit_code == 1
        assert "ebpf_tooling_missing" in result.output
        assert "bpftool" in result.output
        assert "--preset untrusted" in result.output

    def test_privilege_refusal_does_not_ask_to_install_what_is_installed(self):
        """Tools present, CAP_SYS_ADMIN absent: the old single sentence told the
        operator to install four binaries that were already there."""
        runner = CliRunner()
        with patch("nazelo.ebpf_egress.shutil.which",
                   side_effect=lambda b: f"/usr/bin/{b}"), \
                patch("nazelo.ebpf_egress.platform.system", return_value="Linux"), \
                patch("nazelo.ebpf_egress.EbpfEgressController._has_namespace_privilege",
                      return_value=False):
            result = runner.invoke(main, ["run", "--preset", "dev", "echo hi"])
        assert result.exit_code == 1
        assert "ebpf_privilege_missing" in result.output
        assert "CAP_SYS_ADMIN" in result.output
        assert "Install" not in result.output

    def test_no_egress_profile_needs_no_controller(self):
        # 'untrusted' has no egress → no controller required; the run must not
        # demand eBPF tooling.
        captured: dict = {}
        runner = CliRunner()
        with patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason",
                   return_value=("ebpf_tooling_missing", "absent in this test.")), \
                patch("nazelo.backends.GVisorExecutionBackend", _fake_backend_capturing(captured)):
            result = runner.invoke(main, ["run", "--preset", "untrusted", "echo hi"])
        assert result.exit_code == 0, result.output
        assert captured["egress_controller"] is None
