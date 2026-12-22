"""What a first-time user meets: errors in a sentence, probes that agree,
and a getting-started page that matches the product.

The audit followed docs/GETTING-STARTED.md as a non-root Ubuntu 24.04 user
(gs.sh, tok.sh) and met: tracebacks for a missing or non-hex
NAZELO_SIGNING_KEY, for ``--allow port:abc`` and for ``--allow example.com/x1``;
``nazelo info`` saying OK where ``nazelo backends`` said why not; a bwrap probe
that hid a /tmp virtualenv's interpreter from itself and then said "Ensure
'bwrap' is installed"; and a quickstart that started with a preset needing root.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from nazelo import backends, tokens
from nazelo.cli import main

_DOCS = Path(__file__).resolve().parents[1] / "docs"


@pytest.fixture
def no_key(monkeypatch):
    tokens.reset_signing_key()
    monkeypatch.delenv("NAZELO_SIGNING_KEY", raising=False)
    yield
    tokens.reset_signing_key()


@pytest.mark.parametrize("argv", [
    ["run", "true"], ["token", "issue"],
    ["token", "verify", "sig", "-t", "1", "--owner", "o", "--sandbox-id", "s",
     "--ttl", "1", "-c", "exec", "--issued-at", "2026-01-01T00:00:00+00:00"],
])
def test_a_missing_signing_key_is_a_sentence(no_key, argv):
    result = CliRunner().invoke(main, argv)
    assert result.exit_code != 0
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "No signing key configured" in result.output
    assert "os.urandom(32).hex()" in result.output


@pytest.mark.parametrize("value, says", [("zz", "not hexadecimal"),
                                         ("ab" * 8, "exactly 32 bytes")])
def test_a_bad_signing_key_is_a_sentence(no_key, monkeypatch, value, says):
    monkeypatch.setenv("NAZELO_SIGNING_KEY", value)
    result = CliRunner().invoke(main, ["token", "issue"])
    assert result.exit_code != 0 and isinstance(result.exception, SystemExit)
    assert says in result.output


@pytest.mark.parametrize("allow, says", [
    ("port:abc", "port number from 1 to 65535"),
    ("port:70000", "port number from 1 to 65535"),
    ("example.com/x1", "neither an IP address or CIDR"),
    ("10.0.0.0/33", "neither an IP address or CIDR"),
    ("example.com:443", "neither an IP address or CIDR"),
    ("preset:nope", "unknown network preset"),
    ("bad domain!", "not a domain name"),
])
def test_a_bad_allow_is_a_usage_error(allow, says):
    result = CliRunner().invoke(main, ["run", "-a", allow, "true"])
    assert result.exit_code == 2, result.output       # click's usage error
    assert says in result.output
    assert "Traceback" not in result.output


@pytest.mark.parametrize("allow", ["github.com", "10.0.0.0/8", "1.2.3.4", "2001:db8::/32",
                                   "port:5432", "preset:ci-pipeline"])
def test_a_good_allow_parses(allow):
    from nazelo.cli import _parse_allow

    assert _parse_allow(allow)


def test_info_and_backends_agree(monkeypatch):
    from nazelo.backends import Probe

    monkeypatch.setattr(backends.TrustLevel1Backend, "probe",
                        lambda self: Probe(False, "bwrap refused: measured"))
    runner = CliRunner()
    info = runner.invoke(main, ["info"]).output
    listing = runner.invoke(main, ["backends"]).output
    for text in (info, listing):
        assert "bwrap refused: measured" in text
    assert re.search(r"TL1 LOCAL\s+\[--\]", info)


def test_run_names_the_probe_reason_not_a_reinstall(monkeypatch, tmp_path):
    from nazelo.backends import Probe

    monkeypatch.setattr(backends.TrustLevel1Backend, "probe",
                        lambda self: Probe(False, "bwrap refused: measured"))
    result = CliRunner().invoke(main, ["run", "-w", str(tmp_path), "true"])
    assert "bwrap refused: measured" in result.output
    assert "Ensure" not in result.output


def test_the_bwrap_probe_does_not_hide_a_tmp_interpreter(monkeypatch):
    seen = []
    monkeypatch.setattr(backends, "_FS_LAUNCHER_WORKS", False)
    monkeypatch.setattr(backends.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(backends, "_spawn_and_wait",
                        lambda argv: seen.append(argv) or (0, ""))
    monkeypatch.setattr(sys, "executable", "/tmp/venv/bin/python")
    assert backends.fs_launcher_status()[0]
    assert "--tmpfs" not in seen[-1]
    monkeypatch.setattr(backends, "_FS_LAUNCHER_WORKS", False)
    monkeypatch.setattr(sys, "executable", "/usr/bin/python3")
    backends.fs_launcher_status()
    assert "--tmpfs" in seen[-1]


def test_getting_started_starts_where_a_user_can():
    text = (_DOCS / "GETTING-STARTED.md").read_text(encoding="utf-8")
    first_run = text[text.index("nazelo run"):]
    assert first_run.startswith("nazelo run --preset untrusted")
    for needed in ("python3 -m venv", "apt-get install -y runsc",
                   "nazelo apparmor-profile", "cryptography", "sh -c",
                   "NAZELO_SIGNING_KEY", "--evidence-log"):
        assert needed in text, needed
    # dev and ci come after, with what they need.
    assert text.index("--preset untrusted") < text.index("--preset dev")
    assert "linux-tools" in text and "sudo" in text[text.index("--preset dev") - 300:]


def test_the_reference_does_not_suggest_a_shell_it_does_not_run():
    text = (_DOCS / "REFERENCE.md").read_text(encoding="utf-8")
    assert '"make build && make test"' not in text
    assert "is not run through a shell" in text
