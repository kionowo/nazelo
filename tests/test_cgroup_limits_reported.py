"""A limited sandbox caps its processes too, and says what it was held to.

TL2 and TL3 wrote ``cpu.max`` and ``memory.max`` and read them back; nothing
bounded how many tasks a workload could start, and a result said nothing of
the limits it ran under — so a caller could not attest them for a run. Now
``pids.max`` is written and read back with the other two, and a result's
``runtime_config["limits"]`` is what the kernel kept, never what was asked.
"""

from __future__ import annotations

from pathlib import Path

from nazelo import backends

#: The real one: conftest stands it in for unprivileged runs.
_REAL_SETUP = backends.setup_limited_cgroup


def _root(tmp_path: Path) -> Path:
    root = tmp_path / "cgroup"
    root.mkdir()
    return root


def test_a_limited_cgroup_caps_its_tasks(tmp_path, monkeypatch):
    monkeypatch.setattr(backends, "_CGROUP_PIDS_MAX", 256)
    path, why = backends._create_limited_cgroup(
        "nz", "s1", cgroup_root=_root(tmp_path), memory_max_bytes=1 << 30, cpu_millicores=1500)
    assert why is None
    assert (path / "pids.max").read_text(encoding="utf-8") == "256"
    assert backends.cgroup_limits(path) == {
        "cpu_millicores": 1500, "memory_bytes": 1 << 30, "pids": 256}


def test_the_cgroups_are_made_under_the_delegated_root(tmp_path, monkeypatch):
    """A non-root host's cgroups live in a subtree delegated to its user:
    NAZELO_CGROUP_ROOT names it; the prefix stays a plain name (it names
    temporary directories too)."""
    root = _root(tmp_path)
    monkeypatch.setenv("NAZELO_CGROUP_ROOT", str(root))
    assert backends.default_cgroup_root() == root
    path, why = _REAL_SETUP("nz", "s2", memory_max_bytes=1 << 20, cpu_millicores=500)
    assert why is None and path == root / "nz-s2"
    monkeypatch.delenv("NAZELO_CGROUP_ROOT")
    assert backends.default_cgroup_root() == Path("/sys/fs/cgroup")


def test_no_limit_is_reported_as_none(tmp_path):
    path = _root(tmp_path) / "c"
    path.mkdir()
    assert backends.cgroup_limits(None) is None
    assert backends.cgroup_limits(path) is None  # nothing there
    (path / "cpu.max").write_text("max 100000", encoding="utf-8")
    (path / "memory.max").write_text("536870912", encoding="utf-8")
    (path / "pids.max").write_text("1024", encoding="utf-8")
    assert backends.cgroup_limits(path) is None  # an unbounded CPU is no limit
    (path / "cpu.max").write_text("200000 100000", encoding="utf-8")
    (path / "pids.max").write_text("max", encoding="utf-8")
    assert backends.cgroup_limits(path) is None
    (path / "pids.max").write_text("64", encoding="utf-8")
    assert backends.cgroup_limits(path) == {
        "cpu_millicores": 2000, "memory_bytes": 536870912, "pids": 64}
