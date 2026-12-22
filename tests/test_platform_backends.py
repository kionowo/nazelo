import pytest

from nazelo.platform_backends import build_macos_seatbelt_profile


def test_seatbelt_profile_is_deny_by_default_and_scopes_write(tmp_path):
    read_root = tmp_path / "read"
    write_root = tmp_path / "write"
    read_root.mkdir()
    write_root.mkdir()
    profile = build_macos_seatbelt_profile({read_root}, {write_root})
    assert "(deny default)" in profile
    assert "(allow file-write* (subpath" in profile
    assert str(write_root.resolve()) in profile
    assert str(read_root.resolve()) not in "\n".join(
        line for line in profile.splitlines() if "file-write*" in line
    )
    assert "network" not in profile


def test_seatbelt_profile_requires_read_grant():
    with pytest.raises(ValueError, match="explicit read grant"):
        build_macos_seatbelt_profile(set(), set())


def test_seatbelt_profile_can_forbid_process_spawn(tmp_path):
    root = tmp_path / "read"
    root.mkdir()
    profile = build_macos_seatbelt_profile(
        {root}, set(), allow_process_spawn=False
    )
    assert "(allow process-fork)" not in profile
