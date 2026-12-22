"""A recorder that cannot seal says what to do, to whoever reads it, and
gives Litatoli's own words in full.

``nazelo run --evidence-log`` without Litatoli told a command-line user to
"pass binary=..." or "use NullEvidenceRecorder", which a command line cannot
do; and Litatoli's error was cut at 300 characters, past which the fix it
named was lost.
"""

from __future__ import annotations

import os
import stat

from nazelo.recorders.litatoli import LitatoliEvidenceRecorder


def _sealed(tmp_path, monkeypatch, **kw):
    return LitatoliEvidenceRecorder(tmp_path / "chain.jsonl", **kw).record_sandbox_event(
        "sandbox.create", {"sandbox_id": "s"})


def test_without_litatoli_the_advice_is_one_a_command_line_user_can_follow(tmp_path,
                                                                           monkeypatch):
    monkeypatch.delenv("LITATOLI_BINARY", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))          # no litatoli there
    result = _sealed(tmp_path, monkeypatch)
    assert not result.verified and not result.persisted
    said = result.error_message
    assert "litatoli keygen" in said and "LITATOLI_BINARY" in said
    assert "binary=" not in said and "NullEvidenceRecorder" not in said


def test_litatoli_binary_names_the_binary(tmp_path, monkeypatch):
    fake = tmp_path / "my-litatoli"
    fake.write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("LITATOLI_BINARY", str(fake))
    monkeypatch.setenv("PATH", "/nonexistent")
    assert _sealed(tmp_path, monkeypatch).persisted

    monkeypatch.setenv("LITATOLI_BINARY", str(tmp_path / "absent"))
    said = _sealed(tmp_path, monkeypatch).error_message
    assert str(tmp_path / "absent") in said and "litatoli keygen" in said


def test_litatoli_s_error_is_given_in_full(tmp_path, monkeypatch):
    words = ("error: no signing key at /home/u/.config/litatoli/key. "
             + "This explanation is long on purpose. " * 12
             + "Run litatoli keygen to make one.")
    assert len(words) > 300
    fake = tmp_path / "litatoli"
    fake.write_text(f"#!/bin/sh\ncat >/dev/null\necho '{words}' >&2\nexit 7\n",
                    encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("LITATOLI_BINARY", str(fake))
    said = _sealed(tmp_path, monkeypatch).error_message
    assert words in said
    assert "exit status 7" in said
    assert "create one with `litatoli keygen`" in said
    assert os.path.exists(fake)
