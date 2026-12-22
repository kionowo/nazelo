"""Tests for the sandbox metrics poller."""

from __future__ import annotations

import json
import time
from pathlib import Path

from nazelo.metrics_poller import (
    DEFAULT_CGROUP_PREFIX,
    DEFAULT_STATE_DIR,
    SandboxMetricsPoller,
    _atomic_write_json,
    resolve_state_dir,
    start_global_poller,
    stop_all_pollers,
    stop_poller,
)


class TestDefaults:
    def test_default_state_dir(self):
        # None: the host directory default_state_dir() names, never a path
        # under the workspace (tests/test_state_outside_workspace.py).
        assert DEFAULT_STATE_DIR is None

    def test_default_cgroup_prefix(self):
        assert DEFAULT_CGROUP_PREFIX == "nazelo"


class TestAtomicWriteJson:
    def test_creates_file(self, tmp_path: Path):
        target = tmp_path / "state.json"
        target.write_text("{}", encoding="utf-8")
        _atomic_write_json(target, {"sandbox_id": "abc", "pid": 1234})
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["sandbox_id"] == "abc"
        assert data["pid"] == 1234

    def test_merges_with_existing(self, tmp_path: Path):
        target = tmp_path / "state.json"
        target.write_text(json.dumps({"sandbox_id": "abc", "existing": True}), encoding="utf-8")
        _atomic_write_json(target, {"new_field": 42})
        data = json.loads(target.read_text(encoding="utf-8"))
        assert data["sandbox_id"] == "abc"
        assert data["existing"] is True
        assert data["new_field"] == 42


class TestSandboxMetricsPoller:
    def test_configurable_state_dir(self, tmp_path: Path):
        poller = SandboxMetricsPoller(
            tmp_path,
            state_dir="custom/state",
            cgroup_prefix="myapp",
        )
        assert poller._state_dir == "custom/state"
        assert poller._cgroup_prefix == "myapp"

    def test_default_state_dir(self, tmp_path: Path):
        poller = SandboxMetricsPoller(tmp_path)
        assert poller._state_dir == DEFAULT_STATE_DIR
        assert poller._cgroup_prefix == DEFAULT_CGROUP_PREFIX

    def test_start_stop(self, tmp_path: Path):
        poller = SandboxMetricsPoller(tmp_path, poll_interval_seconds=0.1)
        poller.start()
        assert poller._thread is not None
        assert poller._thread.is_alive()
        poller.stop()
        assert poller._thread is None

    def test_start_idempotent(self, tmp_path: Path):
        poller = SandboxMetricsPoller(tmp_path, poll_interval_seconds=0.1)
        poller.start()
        thread1 = poller._thread
        poller.start()  # should not create new thread
        assert poller._thread is thread1
        poller.stop()

    def test_poll_skips_missing_state_dir(self, tmp_path: Path):
        """Poller should not crash if state dir doesn't exist."""
        poller = SandboxMetricsPoller(tmp_path, poll_interval_seconds=0.05)
        poller.start()
        time.sleep(0.15)
        poller.stop()
        # No crash = success

    def test_poll_reads_state_files(self, tmp_path: Path):
        """Poller should enrich state files with metrics (null on missing cgroups)."""
        state_dir = resolve_state_dir(tmp_path)

        state_file = state_dir / "test-sandbox.json"
        state_file.write_text(json.dumps({
            "sandbox_id": "test123",
            "pid": None,  # no PID to check
        }), encoding="utf-8")

        poller = SandboxMetricsPoller(tmp_path, poll_interval_seconds=0.05)
        poller.start()
        time.sleep(0.2)
        poller.stop()

        data = json.loads(state_file.read_text(encoding="utf-8"))
        assert "metrics" in data
        metrics = data["metrics"]
        assert "polled_at" in metrics
        # cgroup files don't exist, so values should be null
        assert metrics["cpu_usage_us"] is None
        assert metrics["memory_bytes"] is None


class TestGlobalPollerRegistry:
    def test_start_and_stop(self, tmp_path: Path):
        poller = start_global_poller(tmp_path)
        assert poller._thread is not None
        stop_poller(tmp_path)
        assert poller._thread is None

    def test_returns_same_poller(self, tmp_path: Path):
        p1 = start_global_poller(tmp_path)
        p2 = start_global_poller(tmp_path)
        assert p1 is p2
        stop_poller(tmp_path)

    def test_stop_all(self, tmp_path: Path):
        d1 = tmp_path / "ws1"
        d2 = tmp_path / "ws2"
        d1.mkdir()
        d2.mkdir()
        p1 = start_global_poller(d1)
        p2 = start_global_poller(d2)
        stop_all_pollers()
        assert p1._thread is None
        assert p2._thread is None

    def test_configurable_via_global_start(self, tmp_path: Path):
        poller = start_global_poller(
            tmp_path,
            state_dir="my/state",
            cgroup_prefix="custom",
        )
        assert poller._state_dir == "my/state"
        assert poller._cgroup_prefix == "custom"
        stop_poller(tmp_path)
