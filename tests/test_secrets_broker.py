"""Secrets broker: the sandbox mounts ONLY the permit-declared credential refs."""

from nazelo.backends import _secret_mounts


def test_only_declared_refs_are_mounted(tmp_path, monkeypatch):
    monkeypatch.setenv("NAZELO_SECRETS_DIR", str(tmp_path))
    (tmp_path / "api-key").write_text("k", encoding="utf-8")
    (tmp_path / "other").write_text("x", encoding="utf-8")
    mounts = _secret_mounts(frozenset({"secret:api-key", "proc:governed"}))
    dsts = {d for _h, d in mounts}
    assert dsts == {"/run/secrets/api-key"}          # only the declared ref
    assert all("other" not in d for d in dsts)       # undeclared never mounted


def test_missing_secret_is_skipped_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("NAZELO_SECRETS_DIR", str(tmp_path))
    # declared but absent on the host -> not mounted (workload gets less, not more)
    assert _secret_mounts(frozenset({"secret:ghost"})) == []


def test_file_prefixed_ref_mounts_by_basename(tmp_path, monkeypatch):
    monkeypatch.setenv("NAZELO_SECRETS_DIR", str(tmp_path / "unused"))
    secret = tmp_path / "token.pem"
    secret.write_text("pem", encoding="utf-8")
    mounts = _secret_mounts(frozenset({f"secret:file:{secret}"}))
    assert mounts == [(secret, "/run/secrets/token.pem")]


def test_no_secret_caps_mounts_nothing():
    assert _secret_mounts(frozenset({"fs:read:workspace", "egress"})) == []
