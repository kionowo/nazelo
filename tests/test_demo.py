"""First-run demo is isolated from real run and token configuration."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from nazelo.cli import main
from nazelo.tokens import _get_signing_key


@pytest.fixture
def linux_user(monkeypatch):
    monkeypatch.setattr("nazelo.cli.platform.system", lambda: "Linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)


@pytest.mark.parametrize("args,expected", [
    ([], ["--preset", "untrusted"]),
    (["--backend", "bubblewrap"],
     ["--trust-level", "1", "--capability", "exec", "--capability", "fs:read:workspace"]),
])
def test_demo_has_fixed_policy_fresh_key_and_empty_workspace(
    linux_user, monkeypatch, tmp_path, args, expected
):
    monkeypatch.setenv("NAZELO_SIGNING_KEY", "a" * 64)
    monkeypatch.setenv("NAZELO_EVIDENCE_LOG", str(tmp_path / "existing.jsonl"))
    monkeypatch.setenv("NAZELO_ENV_PASSTHROUGH", "NAZELO_SIGNING_KEY,DEMO_TEST_SENTINEL")
    monkeypatch.setenv("DEMO_TEST_SENTINEL", "dummy-secret-not-for-child")
    monkeypatch.setenv("NAZELO_STATE_DIR", str(tmp_path / "custom-state"))
    monkeypatch.setenv("LITATOLI_BINARY", "not-a-demo-config")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "custom-python"))
    stable = _get_signing_key()
    keys = []
    directories = []

    def child(argv, *, cwd, env, check):
        assert argv[1:4] == ["-I", "-c", "from nazelo.cli import main; main()"]
        assert argv[4:5] == ["run"]
        assert argv[5:5 + len(expected)] == expected
        directory = Path(argv[argv.index("--workspace") + 1])
        assert directory.is_dir() and not list(directory.iterdir())
        assert Path(cwd) == directory
        directories.append(directory)
        assert argv[-4:] == ["--argv", "--", "/usr/bin/echo", "hello from the sandbox"]
        assert not {"NAZELO_EVIDENCE_LOG", "NAZELO_ENV_PASSTHROUGH",
                    "DEMO_TEST_SENTINEL", "NAZELO_STATE_DIR", "LITATOLI_BINARY",
                    "PYTHONPATH"} & env.keys()
        assert len(bytes.fromhex(env["NAZELO_SIGNING_KEY"])) == 32
        assert env["NAZELO_SIGNING_KEY"] != "a" * 64
        keys.append(env["NAZELO_SIGNING_KEY"])
        assert not check
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("subprocess.run", child)
    for _ in range(2):
        result = CliRunner().invoke(main, ["demo", *args])
        assert result.exit_code == 0, result.output
        assert "Demo completed" in result.output
        assert keys[-1] not in result.output
    assert keys[0] != keys[1]
    assert all(not directory.exists() for directory in directories)
    assert not (tmp_path / "existing.jsonl").exists()
    assert not (tmp_path / "custom-state").exists()
    assert os.environ["NAZELO_SIGNING_KEY"] == "a" * 64
    assert os.environ["NAZELO_EVIDENCE_LOG"] == str(tmp_path / "existing.jsonl")
    assert _get_signing_key() == stable


@pytest.mark.parametrize("code", [1, 255, -9])
def test_demo_propagates_refusal_without_fallback(linux_user, monkeypatch, code):
    child = Mock(return_value=SimpleNamespace(returncode=code))
    monkeypatch.setattr("subprocess.run", child)
    result = CliRunner().invoke(main, ["demo"])
    assert result.exit_code == (code if code > 0 else 1)
    assert "No fallback attempted" in result.output
    assert "Demo completed" not in result.output
    assert child.call_count == 1


@pytest.mark.parametrize("system,uid,args", [
    ("Windows", 1000, []), ("Darwin", 1000, []), ("Linux", 0, []),
    ("Linux", 1000, ["--backend", "unsafe"]),
    ("Linux", 1000, ["--allow", "example.com"]),
    ("Linux", 1000, ["--workspace", "."]),
    ("Linux", 1000, ["custom command"]),
])
def test_demo_refuses_other_platform_root_and_custom_arguments(monkeypatch, system, uid, args):
    monkeypatch.setattr("nazelo.cli.platform.system", lambda: system)
    monkeypatch.setattr(os, "geteuid", lambda: uid, raising=False)
    child = Mock()
    monkeypatch.setattr("subprocess.run", child)
    result = CliRunner().invoke(main, ["demo", *args])
    assert result.exit_code != 0
    child.assert_not_called()
