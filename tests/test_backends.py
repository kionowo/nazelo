"""Tests for backends.py — helpers, constructors, properties, and execute paths."""

from __future__ import annotations

import json
import os
import platform as _platform
import shutil as _shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from nazelo._types import VerificationResult
from nazelo.backends import (
    GVisorExecutionBackend,
    MicroVMExecutionBackend,
    TrustLevel1Backend,
    TrustLevel2Backend,
    _check_fs_access,
    _emit_evidence,
    _parse_fs_capabilities,
    _remove_state,
    _resolve_state_dir,
    _tokenize_command,
    _write_state,
    build_fs_restricted_argv,
)
from nazelo.backends import fs_launcher_available as _fs_launcher_available
from nazelo.protocols import (
    ExecutionRequest,
    ExecutionResult,
    NullEvidenceRecorder,
)
from nazelo.tokens import SandboxProfile, TrustLevel

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


# Not `which bwrap`: Ubuntu 24.04 restricts unprivileged user namespaces, so a
# runner has bubblewrap installed and fails to run it with "setting up uid map:
# Permission denied". These tests really exec it, so they must gate on whether
# it RUNS.
_HAS_BWRAP = _platform.system() == "Linux" and _fs_launcher_available()


@pytest.fixture(autouse=True)
def _stub_network_anchor():
    """Stand in for the anchor container an egress-granted workload runs in.

    Creating one shells out to `docker run`, and entering it needs
    CAP_SYS_ADMIN — neither is available under a unit test, and several tests
    here really do exec bwrap. So both the creation of the namespace and the
    nsenter that joins it are stubbed; the tests that do run keep exercising
    the launch-gate ordering for real.

    That leaves the anchor *wiring* itself unasserted by this fixture, which is
    exactly the G20 trap ("wired, but does its result change anything?"). It is
    covered explicitly instead — see TestNetworkAnchorWiring below, which pins
    that the argv is nsenter-wrapped with the anchor's pid, that detach uses
    the anchor's pid rather than the reaped child's, and that the anchor is
    always removed. Proving the namespace is genuinely dedicated needs a real
    kernel: tests/integration/test_network_anchor.py, which skips loudly here.
    """
    with patch("nazelo.backends.start_network_anchor",
               return_value=("nazelo_anchor_test", 424242)) as start, \
            patch("nazelo.backends.stop_network_anchor") as stop, \
            patch("nazelo.backends.anchor_confined_argv",
                  side_effect=lambda _pid, argv: argv):
        yield start, stop


@pytest.fixture(autouse=True)
def _bwrap_is_usable(monkeypatch, request):
    """Mocked tests are about wiring, not about the host's packages.

    They patch `shutil.which` to pretend bubblewrap is on the PATH. That was
    enough while availability meant "on the PATH"; it now means "runs", so a
    machine without a usable bwrap failed tests that never touch it.

    The tests that really exec bwrap opt out with the `real_bwrap` marker.
    """
    if request.node.get_closest_marker("real_bwrap"):
        return
    import nazelo.backends as backends

    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))



def _make_profile(
    trust_level=TrustLevel.LOCAL,
    caps=("exec", "fs:read:workspace"),
    ttl_seconds=3600,
):
    # TTL comfortably outlasts the default 300s command timeout so the
    # token-lifecycle guard (token_covers_duration) does not trip in the
    # happy-path tests. Lifecycle-specific tests pass their own ttl_seconds.
    return SandboxProfile(
        trust_level=trust_level,
        capabilities=frozenset(caps),
        ttl_seconds=ttl_seconds,
        owner="test",
    )


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


class TestResolveStateDir:
    # The workspace is tmp_path/ws: the state directory is never under it
    # (tests/test_state_outside_workspace.py holds the refusals).
    def test_creates_directory(self, tmp_path):
        result = _resolve_state_dir(tmp_path / "ws", tmp_path / "state")
        assert result == tmp_path / "state"
        assert result.is_dir()

    def test_existing_directory(self, tmp_path):
        (tmp_path / "sandboxes").mkdir(mode=0o700)
        result = _resolve_state_dir(tmp_path / "ws", tmp_path / "sandboxes")
        assert result.is_dir()

    def test_nested_path(self, tmp_path):
        result = _resolve_state_dir(tmp_path / "ws", tmp_path / "a/b/c/d")
        assert result.is_dir()


class TestWriteAndRemoveState:
    def test_write_creates_json(self, tmp_path):
        state_dir = tmp_path / "state"
        state_dir.mkdir()
        _write_state(state_dir, "sb-001", {"pid": 1234, "status": "running"})
        f = state_dir / "sb-001.json"
        assert f.exists()
        data = json.loads(f.read_text(encoding="utf-8"))
        assert data["pid"] == 1234
        assert data["status"] == "running"

    def test_remove_deletes_file(self, tmp_path):
        state_dir = tmp_path / "state"
        state_dir.mkdir()
        (state_dir / "sb-002.json").write_text("{}", encoding="utf-8")
        _remove_state(state_dir, "sb-002")
        assert not (state_dir / "sb-002.json").exists()

    def test_remove_missing_file_noop(self, tmp_path):
        # Should not raise
        _remove_state(tmp_path, "nonexistent")


class TestTokenizeCommand:
    def test_string_command(self):
        req = ExecutionRequest(command="echo hello world")
        result = _tokenize_command(req)
        assert result == ["echo", "hello", "world"]

    def test_list_command(self):
        req = ExecutionRequest(command=["ls", "-la", "/tmp"])
        result = _tokenize_command(req)
        assert result == ["ls", "-la", "/tmp"]

    def test_unsafe_shell(self):
        req = ExecutionRequest(command="echo $HOME | wc", unsafe_shell=True)
        result = _tokenize_command(req)
        assert result == ["sh", "-c", "echo $HOME | wc"]

    def test_quoted_string(self):
        req = ExecutionRequest(command='echo "hello world"')
        result = _tokenize_command(req)
        assert result == ["echo", "hello world"]


class TestEmitEvidence:
    def test_calls_recorder(self):
        recorder = NullEvidenceRecorder()
        result = _emit_evidence(recorder, "sandbox.create", {"id": "abc"})
        assert isinstance(result, VerificationResult)
        assert result.verified is True
        assert result.evidence_type == "sandbox.create"

    def test_custom_recorder(self):
        events = []

        class TrackingRecorder:
            def record_sandbox_event(self, event, details):
                events.append((event, details))
                from datetime import datetime
                return VerificationResult(
                    verified=True,
                    evidence_type=event,
                    details=details,
                    timestamp=datetime.now(),
                )

        recorder = TrackingRecorder()
        _emit_evidence(recorder, "sandbox.exec", {"exit_code": 0})
        assert len(events) == 1
        assert events[0] == ("sandbox.exec", {"exit_code": 0})


# ---------------------------------------------------------------------------
# Backend constructors and properties
# ---------------------------------------------------------------------------


class TestTrustLevel1BackendConstruction:
    def test_with_profile(self, tmp_path):
        profile = _make_profile()
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        assert backend.backend_name == "sandbox_tl1"
        assert backend._profile_template is profile
        assert backend._cgroup_prefix == "nazelo"
        assert backend._state_dir.exists()

    def test_with_token(self, tmp_path):
        from nazelo.tokens import issue_token
        profile = _make_profile()
        token = issue_token(profile)
        backend = TrustLevel1Backend(workspace_path=tmp_path, token=token)
        assert backend._profile_template is profile

    def test_no_profile_or_token_raises(self, tmp_path):
        with pytest.raises(TypeError, match="Either 'profile' or 'token'"):
            TrustLevel1Backend(workspace_path=tmp_path)

    def test_custom_state_dir(self, tmp_path):
        profile = _make_profile()
        (tmp_path / "ws").mkdir()
        backend = TrustLevel1Backend(
            workspace_path=tmp_path / "ws", profile=profile,
            state_dir=str(tmp_path / "custom-sandboxes"),
        )
        assert backend._state_dir == tmp_path / "custom-sandboxes"

    def test_custom_cgroup_prefix(self, tmp_path):
        profile = _make_profile()
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=profile,
            cgroup_prefix="myprefix",
        )
        assert backend._cgroup_prefix == "myprefix"

    def test_custom_evidence_recorder(self, tmp_path):
        # The recorder is now wrapped to stamp the run_id into every event, so
        # the wrapper — not the raw recorder — is the verifier; the given
        # recorder is inside it.
        from nazelo.backends import _RunStampedRecorder

        profile = _make_profile()
        recorder = NullEvidenceRecorder()
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=profile,
            evidence_recorder=recorder,
        )
        assert isinstance(backend._verifier, _RunStampedRecorder)
        assert backend._verifier._inner is recorder

    def test_default_null_recorder(self, tmp_path):
        profile = _make_profile()
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        assert isinstance(backend._verifier._inner, NullEvidenceRecorder)

    def test_run_id_default_is_generated_and_unique(self, tmp_path):
        profile = _make_profile()
        b1 = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        b2 = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        assert b1._run_id and b2._run_id and b1._run_id != b2._run_id

    def test_run_id_is_stamped_into_every_evidence_event(self, tmp_path):
        # The wrapper injects the run_id, so any lifecycle event a backend emits
        # carries it — the join key with PimaTika/Litatoli (ADR-0005).
        class _Rec:
            def __init__(self):
                self.events = []

            def record_sandbox_event(self, event, details):
                self.events.append((event, details))

        rec = _Rec()
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile(),
            evidence_recorder=rec, run_id="RUN-7",
        )
        assert backend._run_id == "RUN-7"
        backend._verifier.record_sandbox_event("sandbox.create", {"sandbox_id": "s1"})
        assert rec.events[-1][1]["run_id"] == "RUN-7"

    @pytest.mark.real_bwrap
    @patch("nazelo.backends._FS_LAUNCHER_WORKS", False)
    @patch("nazelo.backends.shutil.which", return_value=None)
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_no_bwrap(self, _sys, _which, tmp_path):
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        assert backend.is_available() is False

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_with_bwrap(self, _sys, _which, tmp_path):
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        assert backend.is_available() is True

    @patch("nazelo.backends.platform.system", return_value="Darwin")
    def test_is_available_non_linux(self, _sys, tmp_path):
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        assert backend.is_available() is False


class TestTrustLevel2BackendConstruction:
    def test_with_profile(self, tmp_path):
        profile = _make_profile(TrustLevel.CONTAINED)
        backend = TrustLevel2Backend(workspace_path=tmp_path, profile=profile)
        assert backend.backend_name == "sandbox_tl2"

    def test_no_profile_or_token_raises(self, tmp_path):
        with pytest.raises(TypeError):
            TrustLevel2Backend(workspace_path=tmp_path)

    @pytest.mark.real_bwrap
    @patch("nazelo.backends._FS_LAUNCHER_WORKS", False)
    @patch("nazelo.backends.shutil.which", return_value=None)
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_no_unshare(self, _sys, _which, tmp_path):
        backend = TrustLevel2Backend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.CONTAINED)
        )
        assert backend.is_available() is False

    @pytest.mark.real_bwrap
    @patch("nazelo.backends.fs_launcher_status", return_value=(True, ""))
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/unshare")
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_with_unshare(self, _sys, _which, _bwrap, tmp_path):
        backend = TrustLevel2Backend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.CONTAINED)
        )
        assert backend.is_available() is True


class TestGVisorBackendConstruction:
    def test_with_profile(self, tmp_path):
        profile = _make_profile(TrustLevel.ISOLATED)
        backend = GVisorExecutionBackend(workspace_path=tmp_path, profile=profile)
        assert backend.backend_name == "sandbox_tl3"

    def test_no_profile_or_token_raises(self, tmp_path):
        with pytest.raises(TypeError):
            GVisorExecutionBackend(workspace_path=tmp_path)

    @patch("nazelo.backends.shutil.which", return_value=None)
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_no_runsc(self, _sys, _which, tmp_path):
        backend = GVisorExecutionBackend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.ISOLATED)
        )
        assert backend.is_available() is False

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc")
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_with_runsc(self, _sys, _which, tmp_path):
        backend = GVisorExecutionBackend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.ISOLATED)
        )
        assert backend.is_available() is True


class TestMicroVMBackendConstruction:
    def test_with_profile(self, tmp_path):
        profile = _make_profile(TrustLevel.HARDENED)
        backend = MicroVMExecutionBackend(workspace_path=tmp_path, profile=profile)
        assert backend.backend_name == "sandbox_tl4"

    def test_no_profile_or_token_raises(self, tmp_path):
        with pytest.raises(TypeError):
            MicroVMExecutionBackend(workspace_path=tmp_path)

    @patch("nazelo.backends.shutil.which", return_value=None)
    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_is_available_no_firecracker(self, _sys, _which, tmp_path):
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.HARDENED)
        )
        assert backend.is_available() is False


class TestMicroVMRuntimeConfigDigests:
    def test_image_blake3_is_stable_and_cached(self, tmp_path):
        from nazelo.backends import _image_blake3

        img = tmp_path / "rootfs.img"
        img.write_bytes(b"a read-only image" * 1000)
        d1 = _image_blake3(str(img))
        d2 = _image_blake3(str(img))
        assert d1 is not None and d1.startswith("blake3:")
        assert d1 == d2  # cached, and deterministic

    def test_image_blake3_tracks_content_change(self, tmp_path):
        from nazelo.backends import _image_blake3

        img = tmp_path / "rootfs.img"
        img.write_bytes(b"original")
        first = _image_blake3(str(img))
        # A new size+mtime invalidates the cache; the digest follows the content.
        import os as _os
        img.write_bytes(b"tampered content, longer")
        _os.utime(str(img), (0, 1))  # force a distinct mtime
        assert _image_blake3(str(img)) != first

    def test_image_blake3_missing_file_is_none(self, tmp_path):
        from nazelo.backends import _image_blake3

        assert _image_blake3(str(tmp_path / "nope.img")) is None

    def test_execution_result_carries_runtime_config_field(self):
        # The field exists and defaults to None (a backend that surfaces none).
        r = ExecutionResult(command="c", exit_code=0, stdout="", stderr="",
                            backend_name="sandbox_tl4")
        assert r.runtime_config is None


# ---------------------------------------------------------------------------
# Execute — fail-closed paths (no sandbox tool available)
# ---------------------------------------------------------------------------


class TestTrustLevel1PlatformProbe:
    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("Windows", "Native sandbox could not start"),
            ("Darwin", "Native sandbox could not start"),
            ("FreeBSD", "unsupported on FreeBSD"),
        ],
    )
    def test_non_linux_probe_fails_closed_with_actionable_reason(
        self, host, expected, monkeypatch, tmp_path
    ):
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        monkeypatch.setattr("nazelo.backends.platform.system", lambda: host)

        probe = backend.probe()

        assert probe.ok is False
        assert expected in probe.reason


class TestTrustLevel1Execute:
    # The real probe: TL1 asks it before anything of a run exists, and with no
    # bwrap on the PATH it answers before it would exec anything.
    @pytest.mark.real_bwrap
    @patch("nazelo.backends.shutil.which", return_value=None)
    def test_fails_closed_without_bwrap(self, _which, tmp_path):
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="bwrap.*not installed"):
            backend.execute(req)

    def test_egress_without_controller_fails_closed(self, tmp_path):
        profile = _make_profile(caps=("exec", "egress", "fs:read:workspace"))
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=profile
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="EbpfEgressController"):
            backend.execute(req)

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_successful_execution(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("output\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 12345
        mock_proc.poll.return_value = 0
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(ExecutionRequest(command="echo test"))
        assert result.exit_code == 0
        assert result.stdout == "output\n"
        assert result.backend_name == "sandbox_tl1"
        assert result.verified is True

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_timeout_handling(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.pid = 99
        mock_proc.communicate.side_effect = subprocess.TimeoutExpired(
            cmd="test", timeout=30
        )
        mock_proc.kill.return_value = None
        mock_proc.wait.return_value = None
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(
            ExecutionRequest(command="sleep 999", timeout=1)
        )
        assert result.exit_code == -1
        assert "timed out" in result.stderr.lower()
        mock_proc.kill.assert_called_once()

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_subprocess_error(self, mock_popen, _which, tmp_path):
        mock_popen.side_effect = OSError("bwrap failed to start")

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(ExecutionRequest(command="echo test"))
        assert result.exit_code == -1
        assert "bwrap failed" in result.stderr


class TestTrustLevel2Execute:
    def test_egress_without_controller_fails_closed(self, tmp_path):
        profile = _make_profile(TrustLevel.CONTAINED, caps=("exec", "egress", "fs:read:workspace"))
        backend = TrustLevel2Backend(
            workspace_path=tmp_path, profile=profile,
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="EbpfEgressController"):
            backend.execute(req)

    @patch("nazelo.backends.fs_launcher_status", return_value=(True, ""))
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/unshare")
    @patch("nazelo.backends.subprocess.Popen")
    def test_successful_execution(self, mock_popen, _which, _bwrap, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("hello\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 5678
        mock_proc.poll.return_value = 0
        mock_popen.return_value = mock_proc

        backend = TrustLevel2Backend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.CONTAINED),
        )
        result = backend.execute(ExecutionRequest(command="echo hello"))
        assert result.exit_code == 0
        assert result.backend_name == "sandbox_tl2"

    @patch("nazelo.backends.fs_launcher_status", return_value=(True, ""))
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/unshare")
    @patch("nazelo.backends.subprocess.Popen")
    def test_timeout_with_proc_null_guard(self, mock_popen, _which, _bwrap, tmp_path):
        mock_proc = MagicMock()
        mock_proc.pid = 99
        mock_proc.communicate.side_effect = subprocess.TimeoutExpired(
            cmd="test", timeout=30
        )
        mock_popen.return_value = mock_proc

        backend = TrustLevel2Backend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.CONTAINED),
        )
        result = backend.execute(
            ExecutionRequest(command="sleep 999", timeout=1)
        )
        assert result.exit_code == -1


class TestGVisorExecute:
    @patch("nazelo.backends.shutil.which", return_value=None)
    def test_fails_closed_without_runsc(self, _which, tmp_path):
        backend = GVisorExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.ISOLATED),
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="runsc.*not installed"):
            backend.execute(req)

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc")
    @patch("nazelo.backends.subprocess.Popen")
    @patch("nazelo.backends.subprocess.run")
    def test_successful_execution(
        self, mock_run, mock_popen, _which, tmp_path
    ):
        # Mock runsc run
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("gvisor out\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 9999
        mock_popen.return_value = mock_proc

        # Mock runsc delete (cleanup)
        mock_run.return_value = MagicMock(returncode=0)

        backend = GVisorExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.ISOLATED),
        )
        result = backend.execute(ExecutionRequest(command="echo test"))
        assert result.exit_code == 0
        assert result.backend_name == "sandbox_tl3"


class TestMicroVMExecute:
    def test_fails_closed_without_firecracker(self, tmp_path):
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.HARDENED),
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="firecracker.*not installed"):
            backend.execute(req)

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/firecracker")
    def test_fails_without_kernel_env(self, _which, tmp_path):
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.HARDENED),
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="NAZELO_FIRECRACKER_KERNEL"):
            backend.execute(req)

    def test_egress_is_refused_because_the_guest_has_no_network(self, tmp_path):
        """This tier reaches its guest over vsock and gives it no network
        interface, so 'egress' is a capability it cannot honour. The refusal
        has to say that: it used to name a missing controller, which sent an
        operator to configure one for a guest that can send nothing either
        way."""
        profile = _make_profile(TrustLevel.HARDENED, caps=("exec", "egress", "fs:read:workspace"))
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path, profile=profile,
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="no network interface"):
            backend.execute(req)

    @patch.dict("os.environ", {
        "NAZELO_FIRECRACKER_KERNEL": "/vmlinux",
        "NAZELO_FIRECRACKER_ROOTFS": "/rootfs.ext4",
    })
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/firecracker")
    @patch("nazelo.backends.subprocess.Popen")
    def test_execution_vsock_unavailable(self, mock_popen, _which, tmp_path):
        """MicroVM executes but vsock never connects → RuntimeError."""
        mock_proc = MagicMock()
        mock_proc.pid = 4444
        mock_proc.poll.return_value = None
        mock_proc.terminate.return_value = None
        mock_proc.wait.return_value = None
        mock_popen.return_value = mock_proc

        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.HARDENED),
        )
        # The api_sock won't exist, so vsock is unavailable → fail closed
        with pytest.raises(RuntimeError, match="vsock.*unavailable"):
            backend.execute(ExecutionRequest(command="echo test"))

    @patch.dict("os.environ", {
        "NAZELO_FIRECRACKER_KERNEL": "/vmlinux",
        "NAZELO_FIRECRACKER_ROOTFS": "/rootfs.ext4",
    })
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/firecracker")
    @patch("nazelo.backends.subprocess.Popen")
    def test_execution_popen_failure(self, mock_popen, _which, tmp_path):
        mock_popen.side_effect = OSError("firecracker crashed")

        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.HARDENED),
        )
        result = backend.execute(ExecutionRequest(command="echo test"))
        assert result.exit_code == -1
        assert "firecracker crashed" in result.stderr

    @patch.dict("os.environ", {
        "NAZELO_FIRECRACKER_KERNEL": "/vmlinux",
        "NAZELO_FIRECRACKER_ROOTFS": "/rootfs.ext4",
    })
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/firecracker")
    @patch("nazelo.backends.subprocess.Popen")
    def test_execution_vm_exits_early(self, mock_popen, _which, tmp_path):
        """VM process exits immediately → vsock unavailable → fail closed."""
        mock_proc = MagicMock()
        mock_proc.pid = 5555
        mock_proc.poll.return_value = 1  # VM exits immediately
        mock_proc.terminate.return_value = None
        mock_proc.wait.return_value = None
        mock_proc.kill.return_value = None
        mock_popen.return_value = mock_proc

        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.HARDENED),
        )
        with pytest.raises(RuntimeError, match="vsock.*unavailable"):
            backend.execute(ExecutionRequest(command="echo test", timeout=1))


# ---------------------------------------------------------------------------
# eBPF attach failure → fail closed (TL1)
# ---------------------------------------------------------------------------


class TestEbpfAttachFailClosed:
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_ebpf_attach_failure_kills_child(
        self, mock_popen, _which, tmp_path
    ):
        mock_proc = MagicMock()
        mock_proc.pid = 111
        mock_popen.return_value = mock_proc

        mock_egress = MagicMock()
        mock_egress.attach.side_effect = RuntimeError("bpftool failed")

        profile = _make_profile(caps=("exec", "egress", "fs:read:workspace"))
        backend = TrustLevel1Backend(
            workspace_path=tmp_path,
            profile=profile,
            egress_controller=mock_egress,
        )
        with pytest.raises(RuntimeError, match="eBPF egress attach failed"):
            backend.execute(ExecutionRequest(command="curl example.com"))
        mock_proc.kill.assert_called_once()


# ---------------------------------------------------------------------------
# GVisor execute — deeper paths
# ---------------------------------------------------------------------------


class TestGVisorExecuteDeep:
    def test_egress_without_controller_fails_closed(self, tmp_path):
        profile = _make_profile(TrustLevel.ISOLATED, caps=("exec", "egress", "fs:read:workspace"))
        backend = GVisorExecutionBackend(
            workspace_path=tmp_path, profile=profile,
        )
        req = ExecutionRequest(command="echo test")
        with pytest.raises(RuntimeError, match="EbpfEgressController"):
            backend.execute(req)

    @patch("nazelo.backends.shutil.which")
    def test_command_not_found_fails(self, mock_which, tmp_path):
        def which_side_effect(cmd):
            if cmd == "runsc":
                return "/usr/bin/runsc"
            return None

        mock_which.side_effect = which_side_effect
        backend = GVisorExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.ISOLATED),
        )
        with pytest.raises(RuntimeError, match="cannot be resolved"):
            backend.execute(ExecutionRequest(command="nonexistent_binary"))

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc")
    @patch("nazelo.backends.subprocess.Popen")
    @patch("nazelo.backends.subprocess.run")
    def test_timeout_handling(self, mock_run, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.pid = 7777
        mock_proc.communicate.side_effect = subprocess.TimeoutExpired(
            cmd="runsc", timeout=30
        )
        mock_popen.return_value = mock_proc
        mock_run.return_value = MagicMock(returncode=0)

        backend = GVisorExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.ISOLATED),
        )
        result = backend.execute(
            ExecutionRequest(command="/bin/echo test", timeout=1)
        )
        assert result.exit_code == -1
        assert "timed out" in result.stderr.lower()

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc")
    @patch("nazelo.backends.subprocess.Popen")
    @patch("nazelo.backends.subprocess.run")
    def test_subprocess_error(self, mock_run, mock_popen, _which, tmp_path):
        mock_popen.side_effect = OSError("runsc crashed")
        mock_run.return_value = MagicMock(returncode=0)

        backend = GVisorExecutionBackend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.ISOLATED),
        )
        result = backend.execute(
            ExecutionRequest(command="/bin/echo test")
        )
        assert result.exit_code == -1
        assert "runsc crashed" in result.stderr


# ---------------------------------------------------------------------------
# TrustLevel2Backend cgroup helpers
# ---------------------------------------------------------------------------


class TestTL2CgroupHelpers:
    def test_setup_cgroup_no_cgroup_fs(self, tmp_path):
        backend = TrustLevel2Backend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.CONTAINED),
        )
        # /sys/fs/cgroup may not exist in test env
        result = backend._setup_cgroup("test-sb")
        # Will return None in non-root / no-cgroup environments; as root it is
        # a real cgroup, and it must not outlive the test.
        TrustLevel2Backend._cleanup_cgroup(result)
        assert result is None or isinstance(result, Path)

    def test_cleanup_cgroup_none(self, tmp_path):
        # Should be a no-op
        TrustLevel2Backend._cleanup_cgroup(None)

    def test_cleanup_cgroup_nonexistent(self, tmp_path):
        # Should not raise
        TrustLevel2Backend._cleanup_cgroup(tmp_path / "nonexistent")

    def test_setup_cgroup_permission_denied(self, tmp_path):
        backend = TrustLevel2Backend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.CONTAINED),
        )
        # Patch Path.mkdir only during _setup_cgroup call
        with patch("nazelo.backends.Path.is_dir", return_value=True), \
             patch("nazelo.backends.Path.mkdir", side_effect=OSError("Permission denied")):
            result = backend._setup_cgroup("test-sb")
        assert result is None


# ---------------------------------------------------------------------------
# Backend with list command and env
# ---------------------------------------------------------------------------


class TestBackendRequestVariants:
    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_list_command_input(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 1111
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(
            ExecutionRequest(command=["echo", "test"], env={"FOO": "bar"})
        )
        assert result.exit_code == 0

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_unsafe_shell_mode(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 2222
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(
            ExecutionRequest(
                command="echo $HOME | wc",
                unsafe_shell=True,
                cwd="/tmp",
            )
        )
        assert result.exit_code == 0

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_nonzero_exit_not_verified(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("", "error\n")
        mock_proc.returncode = 1
        mock_proc.pid = 3333

        def _bwrap_ran_the_command(argv, **_kw):
            # What bwrap says once the command it started has exited: the
            # exit status is then the command's own (LauncherStatus).
            fd = int(argv[argv.index("--json-status-fd") + 1])
            os.write(fd, b'{ "exit-code": 1 }\n')
            return mock_proc

        mock_popen.side_effect = _bwrap_ran_the_command

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(ExecutionRequest(command="false"))
        assert result.exit_code == 1
        assert result.verified is False

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_verify_false_always_unverified(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 4444
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        result = backend.execute(
            ExecutionRequest(command="echo ok", verify=False)
        )
        assert result.exit_code == 0
        assert result.verified is False


# ---------------------------------------------------------------------------
# Regression: sandbox command must not be bypassed
# ---------------------------------------------------------------------------


class TestSandboxCommandNotBypassed:
    """Regression: TL1/TL2 must pass the sandbox wrapper to Popen, not raw user input."""

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_tl1_popen_receives_bwrap_string_command(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 7001
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        backend.execute(ExecutionRequest(command="echo hello"))
        popen_cmd = mock_popen.call_args[0][0]
        assert isinstance(popen_cmd, list)
        assert popen_cmd[0] == "bwrap"

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_tl1_popen_receives_bwrap_list_command(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 7002
        mock_popen.return_value = mock_proc

        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=_make_profile()
        )
        backend.execute(ExecutionRequest(command=["ls", "-la"]))
        popen_cmd = mock_popen.call_args[0][0]
        assert isinstance(popen_cmd, list)
        assert popen_cmd[0] == "bwrap"

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_tl2_popen_receives_bwrap_string_command(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 7003
        mock_popen.return_value = mock_proc

        backend = TrustLevel2Backend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.CONTAINED),
        )
        backend.execute(ExecutionRequest(command="echo hello"))
        popen_cmd = mock_popen.call_args[0][0]
        assert isinstance(popen_cmd, list)
        # TL2 now confines the workload in a bwrap restricted mount namespace.
        assert popen_cmd[0] == "bwrap"
        assert popen_cmd[-2:] == ["echo", "hello"]

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_tl2_popen_receives_bwrap_list_command(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 7004
        mock_popen.return_value = mock_proc

        backend = TrustLevel2Backend(
            workspace_path=tmp_path,
            profile=_make_profile(TrustLevel.CONTAINED),
        )
        backend.execute(ExecutionRequest(command=["ls", "-la"]))
        popen_cmd = mock_popen.call_args[0][0]
        assert isinstance(popen_cmd, list)
        assert popen_cmd[0] == "bwrap"
        assert popen_cmd[-2:] == ["ls", "-la"]


# ---------------------------------------------------------------------------
# Filesystem capability enforcement (Comment 2)
# ---------------------------------------------------------------------------


class TestParseCapabilities:
    def test_read_only_workspace(self):
        caps = frozenset({"exec", "fs:read:workspace"})
        can_read, can_write, rp, wp = _parse_fs_capabilities(caps)
        assert can_read is True
        assert can_write is False

    def test_read_write_workspace(self):
        caps = frozenset({"exec", "fs:read:workspace", "fs:write:workspace"})
        can_read, can_write, rp, wp = _parse_fs_capabilities(caps)
        assert can_read is True
        assert can_write is True

    def test_write_implies_read(self):
        caps = frozenset({"exec", "fs:write:workspace"})
        can_read, can_write, _rp, _wp = _parse_fs_capabilities(caps)
        assert can_read is True
        assert can_write is True

    def test_explicit_paths(self):
        caps = frozenset({"exec", "fs:read:/data", "fs:write:/output"})
        _, _, rp, wp = _parse_fs_capabilities(caps)
        assert "/data" in rp
        assert "/output" in wp

    def test_no_fs_caps(self):
        caps = frozenset({"exec"})
        can_read, can_write, rp, wp = _parse_fs_capabilities(caps)
        assert can_read is False
        assert can_write is False
        assert len(rp) == 0
        assert len(wp) == 0


class TestCheckFsAccess:
    def test_no_read_capability_rejected(self, tmp_path):
        caps = frozenset({"exec"})
        req = ExecutionRequest(command="echo test")
        with pytest.raises(PermissionError, match="No filesystem read capability"):
            _check_fs_access(caps, req, tmp_path)

    def test_read_only_allowed(self, tmp_path):
        caps = frozenset({"exec", "fs:read:workspace"})
        req = ExecutionRequest(command="echo test")
        can_r, can_w, ar, aw = _check_fs_access(caps, req, tmp_path)
        assert can_r is True
        assert can_w is False
        assert tmp_path.resolve() in ar
        assert len(aw) == 0

    def test_read_write_allowed(self, tmp_path):
        caps = frozenset({"exec", "fs:read:workspace", "fs:write:workspace"})
        req = ExecutionRequest(command="echo test")
        can_r, can_w, ar, aw = _check_fs_access(caps, req, tmp_path)
        assert can_r is True
        assert can_w is True
        assert tmp_path.resolve() in ar
        assert tmp_path.resolve() in aw

    def test_cwd_outside_workspace_rejected(self, tmp_path):
        """Requesting a cwd outside the granted scope must fail."""
        caps = frozenset({"exec", "fs:read:workspace"})
        req = ExecutionRequest(command="echo test", cwd="/nowhere/invalid")
        with pytest.raises(PermissionError, match="outside granted filesystem read scope"):
            _check_fs_access(caps, req, tmp_path)

    def test_cwd_inside_workspace_allowed(self, tmp_path):
        sub = tmp_path / "subdir"
        sub.mkdir()
        caps = frozenset({"exec", "fs:read:workspace"})
        req = ExecutionRequest(command="echo test", cwd=str(sub))
        _check_fs_access(caps, req, tmp_path)  # should not raise

    def test_explicit_read_path_resolved(self, tmp_path):
        caps = frozenset({"exec", "fs:read:/data/input"})
        req = ExecutionRequest(command="echo test", cwd="/data/input")
        _, _, ar, _ = _check_fs_access(caps, req, tmp_path)
        assert Path("/data/input").resolve() in ar


class TestFsCapabilityEnforcementTL1:
    """TrustLevel1Backend mounts workspace rw or ro based on fs capabilities."""

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_read_only_mounts_ro_bind(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 8001
        mock_popen.return_value = mock_proc

        profile = _make_profile(caps=("exec", "fs:read:workspace"))
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        backend.execute(ExecutionRequest(command="echo test"))

        popen_cmd = mock_popen.call_args[0][0]
        ws = str(tmp_path.resolve())
        # bwrap args: --ro-bind <src> <dst>
        # Find the mount flag preceding the workspace path pair
        idx = popen_cmd.index(ws)
        mount_flag = popen_cmd[idx - 1]
        assert mount_flag == "--ro-bind", f"expected --ro-bind, got {mount_flag}"

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_read_write_mounts_bind(self, mock_popen, _which, tmp_path):
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("ok\n", "")
        mock_proc.returncode = 0
        mock_proc.pid = 8002
        mock_popen.return_value = mock_proc

        profile = _make_profile(caps=("exec", "fs:read:workspace", "fs:write:workspace"))
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        backend.execute(ExecutionRequest(command="echo test"))

        popen_cmd = mock_popen.call_args[0][0]
        ws = str(tmp_path.resolve())
        # bwrap args: --bind <src> <dst>
        idx = popen_cmd.index(ws)
        mount_flag = popen_cmd[idx - 1]
        assert mount_flag == "--bind", f"expected --bind, got {mount_flag}"

    def test_no_fs_capability_rejected(self, tmp_path):
        profile = _make_profile(caps=("exec",))
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(PermissionError, match="No filesystem read capability"):
            backend.execute(ExecutionRequest(command="echo test"))


class TestFsCapabilityEnforcementTL2:
    def test_no_fs_capability_rejected(self, tmp_path):
        profile = _make_profile(TrustLevel.CONTAINED, caps=("exec",))
        backend = TrustLevel2Backend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(PermissionError, match="No filesystem read capability"):
            backend.execute(ExecutionRequest(command="echo test"))

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_tl2_mounts_explicit_read_path(self, mock_popen, _which, tmp_path):
        """TL2 now honors fs:read:/path by mounting it read-only in the ns."""
        extra = tmp_path / "extra"
        extra.mkdir()
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("", "")
        mock_proc.returncode = 0
        mock_proc.pid = 7100
        mock_popen.return_value = mock_proc
        profile = _make_profile(
            TrustLevel.CONTAINED,
            caps=("exec", "fs:read:workspace", f"fs:read:{extra}"),
        )
        backend = TrustLevel2Backend(workspace_path=tmp_path, profile=profile)
        backend.execute(ExecutionRequest(command="echo test"))
        argv = mock_popen.call_args[0][0]
        # The explicit path is mounted read-only (not rejected).
        assert "--ro-bind" in argv
        assert str(extra) in argv

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    @patch("nazelo.backends.subprocess.Popen")
    def test_tl2_mounts_explicit_write_path_rw(self, mock_popen, _which, tmp_path):
        """TL2 honors fs:write:/path by mounting it read-write in the ns."""
        out = tmp_path / "output"
        out.mkdir()
        mock_proc = MagicMock()
        mock_proc.communicate.return_value = ("", "")
        mock_proc.returncode = 0
        mock_proc.pid = 7101
        mock_popen.return_value = mock_proc
        profile = _make_profile(
            TrustLevel.CONTAINED,
            caps=("exec", "fs:read:workspace", f"fs:write:{out}"),
        )
        backend = TrustLevel2Backend(workspace_path=tmp_path, profile=profile)
        backend.execute(ExecutionRequest(command="echo test"))
        argv = mock_popen.call_args[0][0]
        # The write path is bound read-write, from its descriptor: the
        # path checked without a link, never by name (t-grant-no-symlink).
        i = argv.index(str(out))
        assert argv[i - 2] == "--bind-fd" and argv[i - 1].isdigit()


class TestFsCapabilityEnforcementTL3:
    def test_no_fs_capability_rejected(self, tmp_path):
        profile = _make_profile(TrustLevel.ISOLATED, caps=("exec",))
        backend = GVisorExecutionBackend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(PermissionError, match="No filesystem read capability"):
            backend.execute(ExecutionRequest(command="echo test"))


class TestFsCapabilityEnforcementTL4:
    def test_no_fs_capability_rejected(self, tmp_path):
        profile = _make_profile(TrustLevel.HARDENED, caps=("exec",))
        backend = MicroVMExecutionBackend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(PermissionError, match="No filesystem read capability"):
            backend.execute(ExecutionRequest(command="echo test"))

    def test_tl4_rejects_write_caps_fail_closed(self, tmp_path):
        """TL4 refuses write grants until guest-side enforcement exists."""
        profile = _make_profile(
            TrustLevel.HARDENED,
            caps=("exec", "fs:read:workspace", "fs:write:workspace"),
        )
        backend = MicroVMExecutionBackend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(RuntimeError, match="guest-side policy enforcement"):
            backend.execute(ExecutionRequest(command="echo test"))

    def test_tl4_rejects_explicit_path_caps_fail_closed(self, tmp_path):
        """TL4 refuses explicit path grants until guest-side enforcement exists."""
        profile = _make_profile(
            TrustLevel.HARDENED,
            caps=("exec", "fs:read:workspace", "fs:read:/data/extra"),
        )
        backend = MicroVMExecutionBackend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(RuntimeError, match="guest-side policy enforcement"):
            backend.execute(ExecutionRequest(command="echo test"))


# ---------------------------------------------------------------------------
# Malformed command tokenization (Comment 3)
# ---------------------------------------------------------------------------


class TestMalformedCommandTokenization:
    """Malformed command strings must emit failure evidence, clean up state,
    and return a consistent error — never raise tokenization errors after
    state creation."""

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap")
    def test_tl1_malformed_quote_returns_error(self, _which, tmp_path):
        profile = _make_profile(caps=("exec", "fs:read:workspace"))
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        result = backend.execute(ExecutionRequest(command="echo 'unterminated"))
        assert result.exit_code == -1
        assert "tokenization failed" in result.stderr.lower()
        assert result.verified is False
        # State must be cleaned up
        state_files = list(backend._state_dir.glob("*.json"))
        assert len(state_files) == 0

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/unshare")
    def test_tl2_malformed_quote_returns_error(self, _which, tmp_path):
        profile = _make_profile(TrustLevel.CONTAINED, caps=("exec", "fs:read:workspace"))
        backend = TrustLevel2Backend(workspace_path=tmp_path, profile=profile)
        result = backend.execute(ExecutionRequest(command='echo "unterminated'))
        assert result.exit_code == -1
        assert "tokenization failed" in result.stderr.lower()
        assert result.verified is False

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc")
    def test_tl3_malformed_quote_returns_error(self, _which, tmp_path):
        profile = _make_profile(TrustLevel.ISOLATED, caps=("exec", "fs:read:workspace"))
        backend = GVisorExecutionBackend(workspace_path=tmp_path, profile=profile)
        result = backend.execute(ExecutionRequest(command="echo 'unterminated"))
        assert result.exit_code == -1
        assert "tokenization failed" in result.stderr.lower()

    @patch("nazelo.backends.shutil.which", return_value="/usr/bin/firecracker")
    @patch.dict("os.environ", {
        "NAZELO_FIRECRACKER_KERNEL": "/vmlinux",
        "NAZELO_FIRECRACKER_ROOTFS": "/rootfs.ext4",
    })
    def test_tl4_malformed_quote_returns_error(self, _which, tmp_path):
        profile = _make_profile(TrustLevel.HARDENED, caps=("exec", "fs:read:workspace"))
        backend = MicroVMExecutionBackend(workspace_path=tmp_path, profile=profile)
        result = backend.execute(ExecutionRequest(command='echo "unterminated'))
        assert result.exit_code == -1
        assert "tokenization failed" in result.stderr.lower()


class TestTokenizeCommandErrors:
    def test_unterminated_single_quote_raises(self):
        req = ExecutionRequest(command="echo 'bad")
        with pytest.raises(ValueError, match="Malformed command string"):
            _tokenize_command(req)

    def test_unterminated_double_quote_raises(self):
        req = ExecutionRequest(command='echo "bad')
        with pytest.raises(ValueError, match="Malformed command string"):
            _tokenize_command(req)

    def test_valid_string_succeeds(self):
        req = ExecutionRequest(command="echo hello")
        result = _tokenize_command(req)
        assert result == ["echo", "hello"]


# ---------------------------------------------------------------------------
# Token authority enforcement (Comment 1)
# ---------------------------------------------------------------------------


class TestTokenAuthorityEnforcement:
    """Backends must validate the externally-supplied token rather than
    minting a fresh self-issued token per execution."""

    def test_tl1_expired_token_rejected(self, tmp_path):
        from datetime import datetime, timedelta, timezone

        import blake3 as _blake3

        from nazelo.tokens import CapabilityToken, _canonical_payload, _get_signing_key

        profile = _make_profile(caps=("exec", "fs:read:workspace"))
        # Create a token that expired in the past
        issued_at = datetime.now(tz=timezone.utc) - timedelta(seconds=profile.ttl_seconds + 10)
        payload = _canonical_payload(profile, issued_at)
        key = _get_signing_key()
        sig = _blake3.blake3(payload.encode(), key=key).hexdigest()
        expired_token = CapabilityToken(profile=profile, issued_at=issued_at, signature=sig)

        backend = TrustLevel1Backend(workspace_path=tmp_path, token=expired_token)
        with pytest.raises(ValueError, match="invalid or expired"):
            backend.execute(ExecutionRequest(command="echo test"))

    def test_tl2_expired_token_rejected(self, tmp_path):
        from datetime import datetime, timedelta, timezone

        import blake3 as _blake3

        from nazelo.tokens import CapabilityToken, _canonical_payload, _get_signing_key

        profile = _make_profile(TrustLevel.CONTAINED, caps=("exec", "fs:read:workspace"))
        issued_at = datetime.now(tz=timezone.utc) - timedelta(seconds=profile.ttl_seconds + 10)
        payload = _canonical_payload(profile, issued_at)
        key = _get_signing_key()
        sig = _blake3.blake3(payload.encode(), key=key).hexdigest()
        expired_token = CapabilityToken(profile=profile, issued_at=issued_at, signature=sig)

        backend = TrustLevel2Backend(workspace_path=tmp_path, token=expired_token)
        with pytest.raises(ValueError, match="invalid or expired"):
            backend.execute(ExecutionRequest(command="echo test"))

    def test_tl1_tampered_signature_rejected(self, tmp_path):
        from nazelo.tokens import CapabilityToken, issue_token

        profile = _make_profile(caps=("exec", "fs:read:workspace"))
        valid_token = issue_token(profile)
        # Tamper with the signature
        tampered = CapabilityToken(
            profile=valid_token.profile,
            issued_at=valid_token.issued_at,
            signature="0" * 64,
        )
        backend = TrustLevel1Backend(workspace_path=tmp_path, token=tampered)
        with pytest.raises(ValueError, match="invalid or expired"):
            backend.execute(ExecutionRequest(command="echo test"))



# ---------------------------------------------------------------------------
# extra_bind_paths must be covered by a signed fs:read capability (Comment 1)
# ---------------------------------------------------------------------------



from nazelo.backends import _NetworkLaunchGate, _validate_extra_bind_paths  # noqa: E402


class TestExtraBindPathValidation:
    def test_empty_is_noop(self):
        assert _validate_extra_bind_paths(frozenset(), {Path("/x")}) == []

    def test_uncovered_path_rejected(self, tmp_path):
        allowed = {tmp_path.resolve()}
        with pytest.raises(PermissionError, match="not covered"):
            _validate_extra_bind_paths(frozenset({"/etc/shadow"}), allowed)

    def test_covered_nested_path_allowed(self, tmp_path):
        sub = tmp_path / "venv" / "bin"
        result = _validate_extra_bind_paths(frozenset({str(sub)}), {tmp_path.resolve()})
        assert sub.resolve() in result

    def test_exact_match_allowed(self, tmp_path):
        result = _validate_extra_bind_paths(frozenset({str(tmp_path)}), {tmp_path.resolve()})
        assert tmp_path.resolve() in result

    def test_tl1_execute_rejects_uncovered_extra_bind_path(self, tmp_path):
        # A mutated profile that adds an extra mount not backed by an
        # fs:read grant must fail closed before anything executes — proving
        # an unsigned mount cannot be smuggled in even past signature checks.
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec", "fs:read:workspace"}),
            ttl_seconds=3600,
            owner="test",
            extra_bind_paths=frozenset({"/etc"}),
        )
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        with pytest.raises(PermissionError, match="not covered"):
            backend.execute(ExecutionRequest(command="echo hi"))

    def test_tl1_execute_accepts_covered_extra_bind_path(self, tmp_path):
        # Same path, now backed by an explicit fs:read:<path> grant → passes
        # validation. (Mock bwrap+Popen so we exercise the mount path without
        # a real sandbox.)
        extra = tmp_path / "py"
        extra.mkdir()
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec", "fs:read:workspace", f"fs:read:{extra}"}),
            ttl_seconds=3600,
            owner="test",
            extra_bind_paths=frozenset({str(extra)}),
        )
        backend = TrustLevel1Backend(workspace_path=tmp_path, profile=profile)
        with patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
                patch("nazelo.backends.subprocess.Popen") as mock_popen:
            mock_proc = MagicMock()
            mock_proc.pid = 4242
            mock_proc.communicate.return_value = ("", "")
            mock_proc.returncode = 0
            mock_popen.return_value = mock_proc
            result = backend.execute(ExecutionRequest(command="echo hi"))
        # The covered extra path was mounted read-only in the bwrap argv.
        argv = mock_popen.call_args[0][0]
        assert "--ro-bind" in argv
        assert str(extra) in argv
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# No network egress before the eBPF filter is attached (Comment 2)
# ---------------------------------------------------------------------------


class _OrderingProbe:
    """Fake egress controller asserting the workload has not run at attach time."""

    def __init__(self, marker: Path) -> None:
        self._marker = marker
        self.marker_present_at_attach = None
        self.attached = False

    @staticmethod
    def is_available() -> bool:
        return True

    def attach(self, sandbox_id, capabilities, *, netns_pid, network_rules=()):
        # The launch gate must hold the workload until attach() returns, so
        # the marker the command writes must NOT exist yet.
        self.marker_present_at_attach = self._marker.exists()
        self.attached = True

    def detach(self, sandbox_id, *, netns_pid=None):
        pass


class _OrderProbe:
    """Fake egress controller recording attach/release ordering.

    Used where the sandboxed command produces no host-visible side effect
    (no workspace mount): ordering is proven by the recorded event sequence
    rather than by a marker file.
    """

    def __init__(self, events: list) -> None:
        self.events = events
        self.attached = False

    @staticmethod
    def is_available() -> bool:
        return True

    def attach(self, sandbox_id, capabilities, *, netns_pid, network_rules=()):
        self.events.append("attach")
        self.attached = True

    def detach(self, sandbox_id, *, netns_pid=None):
        pass


@pytest.mark.real_bwrap
@pytest.mark.skipif(not _HAS_BWRAP, reason="really launches bwrap")
class TestLaunchGateOrdering:
    def test_gate_command_blocks_until_sentinel(self, tmp_path):
        gate = _NetworkLaunchGate(["echo", "hi"])
        # The gate owns a dedicated private directory (not workspace content).
        assert gate.mount_path.is_dir()
        sentinel = gate.mount_path / "release"
        # The workload is wrapped in an sh prologue that waits on the sentinel.
        assert gate.command[0] == "sh"
        assert str(sentinel) in gate.command
        assert gate.command[-2:] == ["echo", "hi"]
        assert not sentinel.exists()
        gate.release()
        assert sentinel.exists()
        gate.cleanup()
        assert not gate.mount_path.exists()

    @pytest.mark.skipif(
        _shutil.which("unshare") is None, reason="unshare not available"
    )
    def test_no_egress_before_filter_attached_tl2(self, tmp_path):
        marker = tmp_path / "egress_marker"
        probe = _OrderingProbe(marker)
        profile = SandboxProfile(
            trust_level=TrustLevel.CONTAINED,
            capabilities=frozenset(
                {"exec", "fs:read:workspace", "fs:write:workspace", "egress"}
            ),
            ttl_seconds=300,
            owner="test",
        )
        backend = TrustLevel2Backend(
            workspace_path=tmp_path, profile=profile, egress_controller=probe,
        )
        # The command writes the marker the instant it runs — its egress
        # stand-in. With the gate, it must not run before attach() returns.
        req = ExecutionRequest(
            command=["sh", "-c", f"echo ran > {marker}"], timeout=10
        )
        result = backend.execute(req)

        assert probe.attached is True
        assert probe.marker_present_at_attach is False
        assert marker.exists()
        assert result.exit_code == 0

    @pytest.mark.skipif(
        _shutil.which("bwrap") is None, reason="bwrap not available"
    )
    def test_tl1_egress_without_workspace_read_does_not_hang(
        self, tmp_path, monkeypatch
    ):
        # Egress profile with fs:read:/some/path but NOT fs:read:workspace:
        # the gate's private dir is bind-mounted regardless, so the command
        # starts (only after attach) and does not hang on a missing mount.
        allowed = tmp_path / "allowed"
        allowed.mkdir()
        events: list[str] = []
        probe = _OrderProbe(events)
        _orig_release = _NetworkLaunchGate.release

        def _spy_release(self):
            events.append("release")
            _orig_release(self)

        monkeypatch.setattr(_NetworkLaunchGate, "release", _spy_release)

        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec", "egress", f"fs:read:{allowed}"}),
            ttl_seconds=300,
            owner="test",
        )
        backend = TrustLevel1Backend(
            workspace_path=tmp_path, profile=profile, egress_controller=probe,
        )

        # Spy on Popen to capture the bwrap argv (delegating to the real
        # Popen so the command still runs) and prove the gate dir is bound.
        _real_popen = subprocess.Popen
        captured: dict = {}

        def _spy_popen(cmd, **kwargs):
            # The bwrap launch, not a later command (the teardown's records
            # inspect the anchor through the same module).
            if "bwrap" in " ".join(map(str, cmd)):
                captured.setdefault("cmd", cmd)
            return _real_popen(cmd, **kwargs)

        # cwd in /tmp (always mounted + scope-exempt); workspace is NOT
        # mounted because no fs:read:workspace is granted.
        with patch("nazelo.backends.subprocess.Popen", side_effect=_spy_popen):
            result = backend.execute(
                ExecutionRequest(command=["true"], timeout=10, cwd="/tmp")
            )

        assert probe.attached is True
        # The workload is released strictly after the filter is attached.
        assert events == ["attach", "release"]
        # exit_code 0 ⇒ the wrapper got past the sentinel wait ⇒ the gate dir
        # was reachable ⇒ no hang (a missing mount would time out at -1).
        assert result.exit_code == 0
        # The gate's private dir is explicitly bind-mounted into bwrap.
        argv = captured["cmd"]
        assert "--ro-bind" in argv
        assert any("nazelo-gate-" in str(a) for a in argv)

    @pytest.mark.skipif(
        _shutil.which("runsc") is None, reason="runsc not available"
    )
    def test_tl3_egress_without_workspace_read_binds_gate_dir(
        self, tmp_path, monkeypatch
    ):
        # Same scenario for gVisor (TL3): assert the gate's private dir is
        # explicitly bind-mounted into the OCI bundle (so no hang), that the
        # workload is released only after attach, and that no workspace mount
        # is present.
        import json as _json

        allowed = tmp_path / "allowed"
        allowed.mkdir()
        events: list[str] = []
        probe = _OrderProbe(events)
        _orig_release = _NetworkLaunchGate.release

        def _spy_release(self):
            events.append("release")
            _orig_release(self)

        monkeypatch.setattr(_NetworkLaunchGate, "release", _spy_release)

        captured: dict = {}

        def _popen_side_effect(cmd, **kwargs):
            bundle = cmd[cmd.index("--bundle") + 1]
            with open(f"{bundle}/config.json", encoding="utf-8") as fh:
                captured["config"] = _json.load(fh)
            m = MagicMock()
            m.pid = 4321
            m.communicate.return_value = ("", "")
            m.returncode = 0
            return m

        profile = SandboxProfile(
            trust_level=TrustLevel.ISOLATED,
            capabilities=frozenset({"exec", "egress", f"fs:read:{allowed}"}),
            ttl_seconds=300,
            owner="test",
        )
        backend = GVisorExecutionBackend(
            workspace_path=tmp_path, profile=profile, egress_controller=probe,
        )
        with patch(
            "nazelo.backends.subprocess.Popen", side_effect=_popen_side_effect
        ):
            result = backend.execute(
                ExecutionRequest(command=["true"], timeout=10, cwd="/tmp")
            )

        assert probe.attached is True
        assert events == ["attach", "release"]
        assert result.exit_code == 0

        mounts = captured["config"]["mounts"]
        gate_mounts = [m for m in mounts if "nazelo-gate-" in m["destination"]]
        assert len(gate_mounts) == 1
        assert gate_mounts[0]["options"] == ["rbind", "ro"]
        # No workspace mount (no fs:read:workspace granted).
        assert all(m["destination"] != str(tmp_path) for m in mounts)
        # The OCI args are the gated wrapper, not the bare command.
        assert captured["config"]["process"]["args"][0] == "sh"


# ---------------------------------------------------------------------------
# Token lifecycle — the grant must outlast the command it authorises.
# Mirrors the nazelo-critical lifecycle tests (TestTokenLifecycleCoverage) for
# every core backend: TL1 / TL2 / gVisor / microVM.
# ---------------------------------------------------------------------------


def _expired_token(profile):
    """Build a correctly-signed token whose issued_at is already past TTL."""
    from datetime import datetime, timedelta, timezone

    import blake3 as _blake3

    from nazelo.tokens import CapabilityToken, _canonical_payload, _get_signing_key

    issued_at = datetime.now(tz=timezone.utc) - timedelta(
        seconds=profile.ttl_seconds + 10
    )
    payload = _canonical_payload(profile, issued_at)
    sig = _blake3.blake3(payload.encode(), key=_get_signing_key()).hexdigest()
    return CapabilityToken(profile=profile, issued_at=issued_at, signature=sig)


class TestCoreBackendTokenLifecycle:
    _CASES = [
        (TrustLevel1Backend, TrustLevel.LOCAL),
        (TrustLevel2Backend, TrustLevel.CONTAINED),
        (GVisorExecutionBackend, TrustLevel.ISOLATED),
        (MicroVMExecutionBackend, TrustLevel.HARDENED),
    ]

    @pytest.mark.parametrize("backend_cls,trust_level", _CASES)
    def test_expired_token_raises(self, backend_cls, trust_level, tmp_path):
        profile = _make_profile(trust_level, ttl_seconds=60)
        backend = backend_cls(workspace_path=tmp_path, token=_expired_token(profile))
        with pytest.raises(ValueError, match="invalid or expired"):
            backend.execute(ExecutionRequest(command="echo test", timeout=5))

    @pytest.mark.parametrize("backend_cls,trust_level", _CASES)
    def test_ttl_shorter_than_timeout_raises(self, backend_cls, trust_level, tmp_path):
        # Valid (freshly issued) token, but its TTL is far shorter than the
        # requested command timeout — execute() must refuse *before* writing
        # state, starting processes, creating VMs, or attaching eBPF filters.
        profile = _make_profile(trust_level, ttl_seconds=10)
        backend = backend_cls(workspace_path=tmp_path, profile=profile)
        with pytest.raises(
            ValueError, match="will expire before the command's timeout"
        ):
            backend.execute(ExecutionRequest(command="echo test", timeout=3600))


# ---------------------------------------------------------------------------
# Real filesystem-isolation tests (Comment 1) — exercised against a live
# bubblewrap when available. Prove reads/writes outside the granted workspace
# actually fail, not merely that the argv looks right.
# ---------------------------------------------------------------------------



class TestPidNamespaceIsolation:
    """``isolate_pid`` must actually unshare the PID namespace, not just mount
    a fresh procfs over the host's (which would expose host PIDs to the
    same-uid sandbox)."""

    def test_isolate_pid_true_unshares_pid(self, tmp_path):
        argv = build_fs_restricted_argv(
            ["/bin/true"],
            workspace_path=tmp_path,
            can_read_ws=True,
            can_write_ws=False,
            isolate_pid=True,
        )
        assert "--unshare-pid" in argv
        # --proc must follow --unshare-pid so the fresh procfs reflects the
        # new namespace, not the host's.
        assert argv.index("--unshare-pid") < argv.index("--proc")

    def test_isolate_pid_false_no_proc(self, tmp_path):
        argv = build_fs_restricted_argv(
            ["/bin/true"],
            workspace_path=tmp_path,
            can_read_ws=True,
            can_write_ws=False,
            isolate_pid=False,
        )
        assert "--unshare-pid" not in argv
        assert "--proc" not in argv


class TestSandboxEnv:
    """Host secrets (the signing key, cloud creds) must never reach the
    sandbox environment; only allowlisted execution vars are inherited."""

    def _req(self, **kw):
        return ExecutionRequest(command="x", **kw)

    def test_signing_key_and_creds_blocked(self, monkeypatch):
        from nazelo.backends import build_sandbox_env

        monkeypatch.setenv("NAZELO_SIGNING_KEY", "must-not-leak")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-leak-2")
        monkeypatch.delenv("NAZELO_ENV_PASSTHROUGH", raising=False)
        env = build_sandbox_env(self._req())
        assert "NAZELO_SIGNING_KEY" not in env
        assert "AWS_SECRET_ACCESS_KEY" not in env

    def test_path_inherited_and_request_env_wins(self, monkeypatch):
        from nazelo.backends import build_sandbox_env

        monkeypatch.setenv("PATH", "/opt/venv/bin:/usr/bin")
        monkeypatch.delenv("NAZELO_ENV_PASSTHROUGH", raising=False)
        env = build_sandbox_env(self._req(env={"FOO": "bar", "PATH": "/x"}))
        assert env["FOO"] == "bar"
        assert env["PATH"] == "/x"  # request.env overrides host

    def test_operator_passthrough_opt_in(self, monkeypatch):
        from nazelo.backends import build_sandbox_env

        monkeypatch.setenv("MY_CUSTOM_VAR", "value")
        monkeypatch.setenv("NAZELO_ENV_PASSTHROUGH", "MY_CUSTOM_VAR")
        env = build_sandbox_env(self._req())
        assert env["MY_CUSTOM_VAR"] == "value"


@pytest.mark.real_bwrap
@pytest.mark.skipif(not _HAS_BWRAP, reason="requires a bwrap that RUNS on this host")
class TestRealFilesystemIsolation:
    def _probe_script(self, ws: Path, secret: Path) -> list[str]:
        script = (
            f"echo READ_WS=$(cat {ws}/in.txt 2>/dev/null);"
            f"echo READ_SECRET=[$(cat {secret} 2>/dev/null)];"
            f"echo READ_ETC=[$(head -1 /etc/passwd 2>/dev/null)];"
            "if echo x > /usr/evil_probe 2>/dev/null; then echo WROTE_RO=yes;"
            " else echo WROTE_RO=no; fi;"
            f"if echo x > {secret}.evil 2>/dev/null; then echo WROTE_OUT=yes;"
            " else echo WROTE_OUT=no; fi"
        )
        return ["/bin/sh", "-c", script]

    def test_launcher_hides_host_and_blocks_outside_writes(self, tmp_path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "in.txt").write_text("inside", encoding="utf-8")
        secret = tmp_path / "secret.txt"
        secret.write_text("topsecret", encoding="utf-8")

        argv = build_fs_restricted_argv(
            self._probe_script(ws, secret),
            workspace_path=ws,
            can_read_ws=True,
            can_write_ws=True,
            chdir=str(ws),
            isolate_network=True,
        )
        out = subprocess.run(argv, capture_output=True, text=True).stdout
        assert "READ_WS=inside" in out           # workspace readable
        assert "READ_SECRET=[]" in out           # host secret hidden
        assert "topsecret" not in out
        assert "READ_ETC=[]" in out              # host /etc hidden
        assert "root:" not in out
        assert "WROTE_RO=no" in out              # runtime dirs are read-only
        # The host secret file and its sibling are untouched.
        assert secret.read_text(encoding="utf-8") == "topsecret"
        assert not (tmp_path / "secret.txt.evil").exists()

    def test_tl2_backend_confines_to_workspace(self, tmp_path):
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "in.txt").write_text("inside", encoding="utf-8")
        secret = tmp_path / "secret.txt"
        secret.write_text("topsecret", encoding="utf-8")

        profile = _make_profile(
            TrustLevel.CONTAINED,
            caps=("exec", "fs:read:workspace", "fs:write:workspace"),
        )
        backend = TrustLevel2Backend(workspace_path=ws, profile=profile)
        result = backend.execute(
            ExecutionRequest(command=self._probe_script(ws, secret), timeout=30)
        )
        assert "READ_WS=inside" in result.stdout
        assert "READ_SECRET=[]" in result.stdout
        assert "topsecret" not in result.stdout
        assert "root:" not in result.stdout
        assert "WROTE_RO=no" in result.stdout
        assert secret.read_text(encoding="utf-8") == "topsecret"
        assert not (tmp_path / "secret.txt.evil").exists()


class TestMicroVMPrerequisiteProbe:
    """C13: MicroVMExecutionBackend.is_available() must cover the WHOLE execute
    path (firecracker, /dev/kvm, host vsock, readable kernel/rootfs images, and
    eBPF tooling when egress is granted), not just `firecracker` on PATH."""

    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_missing_prereqs_flags_unset_images(self, _sys, tmp_path, monkeypatch):
        monkeypatch.delenv("NAZELO_FIRECRACKER_KERNEL", raising=False)
        monkeypatch.delenv("NAZELO_FIRECRACKER_ROOTFS", raising=False)
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.HARDENED),
        )
        missing = backend.missing_prerequisites()
        assert any("NAZELO_FIRECRACKER_KERNEL" in m for m in missing)
        assert any("NAZELO_FIRECRACKER_ROOTFS" in m for m in missing)
        assert backend.is_available() is False

    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_missing_prereqs_flags_unreadable_images(self, _sys, tmp_path, monkeypatch):
        monkeypatch.setenv("NAZELO_FIRECRACKER_KERNEL", str(tmp_path / "no-kernel"))
        monkeypatch.setenv("NAZELO_FIRECRACKER_ROOTFS", str(tmp_path / "no-rootfs"))
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.HARDENED),
        )
        missing = backend.missing_prerequisites()
        assert any("no-kernel" in m and "unreadable" in m for m in missing)
        assert any("no-rootfs" in m and "unreadable" in m for m in missing)

    @patch("nazelo.backends.platform.system", return_value="Linux")
    def test_missing_prereqs_flags_missing_vsock_device(self, _sys, tmp_path, monkeypatch):
        # Make everything else pass so ONLY the vsock device is the cause.
        k = tmp_path / "vmlinux"
        k.write_bytes(b"x")
        r = tmp_path / "rootfs.ext4"
        r.write_bytes(b"x")
        monkeypatch.setenv("NAZELO_FIRECRACKER_KERNEL", str(k))
        monkeypatch.setenv("NAZELO_FIRECRACKER_ROOTFS", str(r))
        backend = MicroVMExecutionBackend(
            workspace_path=tmp_path, profile=_make_profile(TrustLevel.HARDENED),
        )
        with patch("nazelo.backends.shutil.which", return_value="/usr/bin/firecracker"), \
                patch("nazelo.backends.Path") as MockPath:
            # /dev/kvm present, /dev/vhost-vsock absent.
            MockPath.side_effect = lambda p: MagicMock(
                exists=lambda: p == "/dev/kvm"
            )
            missing = backend.missing_prerequisites()
        assert any("vhost-vsock" in m for m in missing)
        assert not any("kvm" in m for m in missing)


@pytest.mark.real_bwrap
class TestFsLauncherIsMeasuredNotGuessed:
    """`which bwrap` says nothing about whether bwrap can run here.

    A hardened host ships bubblewrap and still refuses it — forbidding user
    namespaces makes an unprivileged bwrap fail at clone(). A backend that only
    checked the PATH called itself available, booted the sandbox, and died deep
    inside execute(). That is the failure mode the prerequisite checks exist to
    prevent, so the check has to run the thing.
    """

    def test_a_bwrap_that_cannot_run_is_not_available(self, monkeypatch):
        import nazelo.backends as b

        monkeypatch.setattr(b, "_FS_LAUNCHER_WORKS", False)
        monkeypatch.setattr(b.shutil, "which", lambda _: "/usr/bin/bwrap")
        monkeypatch.setattr(
            b, "_spawn_and_wait",
            lambda argv: (1, "bwrap: Creating new namespace failed: ... (ENOSPC)"),
        )
        usable, why = b.fs_launcher_status()
        assert usable is False
        assert b.fs_launcher_available() is False
        # The message must name the fix, not just the symptom: an operator told
        # "bwrap missing" installs what is already installed.
        assert "user namespace" in why.lower()
        assert "root" in why and "max_user_namespaces" in why

    def test_only_the_positive_answer_is_cached(self, monkeypatch):
        """A bad moment must not disable the sandbox until the process restarts."""
        import nazelo.backends as b

        monkeypatch.setattr(b, "_FS_LAUNCHER_WORKS", False)
        monkeypatch.setattr(b.shutil, "which", lambda _: "/usr/bin/bwrap")

        calls = []

        def flaky(argv):
            calls.append(argv)
            return (1, "bwrap: No space left on device") if len(calls) == 1 else (0, "")

        monkeypatch.setattr(b, "_spawn_and_wait", flaky)
        assert b.fs_launcher_status()[0] is False
        assert b.fs_launcher_status()[0] is True   # re-probed, not frozen
        assert b.fs_launcher_status()[0] is True
        assert len(calls) == 2, "a success must not be re-probed on every call"

    def test_a_missing_bwrap_is_reported_as_missing(self, monkeypatch):
        import nazelo.backends as b

        monkeypatch.setattr(b, "_FS_LAUNCHER_WORKS", False)
        monkeypatch.setattr(b.shutil, "which", lambda _: None)
        usable, why = b.fs_launcher_status()
        assert usable is False and "not installed" in why

    def test_the_probe_measures_this_host(self):
        """No mock anywhere: whatever this machine answers, it answers itself."""
        import nazelo.backends as b

        rc, _ = b._spawn_and_wait(["/usr/bin/env", "true"])
        assert rc == 0
        rc, _ = b._spawn_and_wait(["/usr/bin/env", "false"])
        assert rc == 1


class TestExecSealOrderInvariant:
    """In every backend's execute(), sandbox.exec must be sealed BEFORE the
    egress teardown (detach → blocked/revoke), so the signed chain's order
    matches causality: create → grant → exec → blocked → revoke → destroy.
    Regressing the seal back after teardown would make the trace read as if the
    command ran after the filter was revoked (Codex #7)."""

    import pytest as _pytest

    @_pytest.mark.parametrize("backend_cls", [
        TrustLevel1Backend, TrustLevel2Backend,
        GVisorExecutionBackend, MicroVMExecutionBackend,
    ])
    def test_exec_sealed_before_detach(self, backend_cls):
        import inspect
        src = inspect.getsource(backend_cls.execute)
        exec_at = src.find('"sandbox.exec"')
        # The backends detach through _verified_teardown, which runs the
        # detach it is handed; its call is where the detach happens.
        detach_at = min((i for i in (src.find(".detach("), src.find("_verified_teardown("))
                         if i != -1), default=-1)
        assert exec_at != -1, f"{backend_cls.__name__}: no sandbox.exec seal"
        assert detach_at != -1, f"{backend_cls.__name__}: no egress detach"
        assert exec_at < detach_at, (
            f"{backend_cls.__name__}: sandbox.exec is sealed AFTER the egress "
            f"detach — the chain order would contradict causality"
        )


class TestTheFilesystemLauncherProbeIsBounded:
    """The probe runs before every sandbox, and it had no way out.

    A hosted CI runner was enough to show it: bwrap started, never wrote and
    never exited, and the unbounded read froze the caller with no message and
    no refusal — neither usable nor fail-closed, which is the one outcome this
    design does not allow.
    """

    def test_a_probe_that_never_answers_returns_instead_of_hanging(self, monkeypatch):
        import time as _time

        from nazelo import backends as _b

        monkeypatch.setattr(_b, "_FS_PROBE_TIMEOUT_S", 2.0)
        started = _time.monotonic()
        rc, stderr = _b._spawn_and_wait(["/bin/sleep", "30"])
        elapsed = _time.monotonic() - started

        assert elapsed < 10, f"took {elapsed:.1f}s — it is still unbounded"
        assert rc != 0
        assert "did not answer" in stderr, stderr

    def test_the_stalled_child_is_not_left_behind(self, monkeypatch):
        """Left alive it holds every pipe it inherited, so whatever waits on
        the caller's output waits for it too — which is how a finished test
        suite kept a CI step running for twenty minutes."""
        import subprocess as _sp
        import time as _time

        from nazelo import backends as _b

        monkeypatch.setattr(_b, "_FS_PROBE_TIMEOUT_S", 1.0)
        _b._spawn_and_wait(["/bin/sleep", "37.531"])
        # A kill is delivered, not applied: give the kernel a moment to reap
        # before concluding, or this asserts on scheduling rather than on the
        # behaviour.
        deadline = _time.monotonic() + 5
        while _time.monotonic() < deadline:
            alive = _sp.run(["pgrep", "-f", "sleep 37.531"], capture_output=True)
            if alive.returncode != 0:
                return
            _time.sleep(0.1)
        raise AssertionError(f"still running: {alive.stdout.decode()}")

    @pytest.mark.real_bwrap  # opt out of the autouse "bwrap works" stand-in
    def test_a_stall_is_reported_as_a_stall_not_as_a_bad_install(self, monkeypatch):
        """"failed to run" sends an operator to reinstall something that is
        installed and starts fine."""
        from nazelo import backends as _b

        monkeypatch.setattr(_b, "_FS_LAUNCHER_WORKS", False)
        monkeypatch.setattr(_b.shutil, "which", lambda _n: "/usr/bin/bwrap")
        monkeypatch.setattr(
            _b, "_spawn_and_wait",
            lambda argv: (-1, "bwrap did not answer within 10s and was killed"),
        )
        usable, reason = _b.fs_launcher_status()
        assert usable is False
        assert "does not answer" in reason, reason
