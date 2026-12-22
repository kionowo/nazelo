"""Does the sandbox really get a network namespace of its own? (G24)

A guarantee about the *system* — namespaces, tc filters, the kernel — cannot
have a mock for its regression test: mocking `_run_cmd` proves the command
line was built, never that it had the intended effect. Everything here talks
to a real kernel.

These skip wherever the machine cannot host a sandbox in the first place, and
a skip means **coverage absent** — never a success.

The dev container now satisfies the prerequisites: the docker-in-docker feature
supplies a reachable daemon and `privileged: true` puts CAP_SYS_ADMIN in the
bounding set (see .devcontainer/). Capabilities are still empty for the
unprivileged `vscode` user, though, so run pytest as root or these skip:

    sudo /workspace/.venv/bin/pytest tests/integration/test_network_anchor.py -v
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from nazelo.backends import (
    network_anchor_available,
    start_network_anchor,
    stop_network_anchor,
)


def _can_enter_namespaces() -> bool:
    """CAP_SYS_ADMIN is required to nsenter into another netns."""
    try:
        return subprocess.run(
            ["nsenter", "--net=/proc/1/ns/net", "--", "true"],
            capture_output=True, timeout=5,
        ).returncode == 0
    except Exception:
        return False


_WHY_SKIPPED = []
if not shutil.which("docker"):
    _WHY_SKIPPED.append("docker is not on PATH")
elif subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
    _WHY_SKIPPED.append("no reachable docker daemon")
if not shutil.which("nsenter"):
    _WHY_SKIPPED.append("nsenter is not on PATH")
elif not _can_enter_namespaces():
    _WHY_SKIPPED.append("cannot enter a network namespace (CAP_SYS_ADMIN missing)")

_UNVERIFIED = (
    "network-anchor isolation is UNVERIFIED on this machine: "
    + "; ".join(_WHY_SKIPPED)
    + ". This is absent coverage, not a pass."
)

# A skip is invisible, and these tests rotted unnoticed for exactly that reason
# (they referenced a renamed API for months). Where the coverage is *expected* —
# CI, the privileged dev container — set NAZELO_REQUIRE_NETNS_COVERAGE=1 and a
# missing prerequisite becomes a collection error instead of a quiet skip.
if _WHY_SKIPPED and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError(
        _UNVERIFIED + " NAZELO_REQUIRE_NETNS_COVERAGE=1 demands it run here: "
        "grant the prerequisites (root + docker + CAP_SYS_ADMIN) or unset the "
        "variable to accept the gap."
    )

pytestmark = pytest.mark.skipif(bool(_WHY_SKIPPED), reason=_UNVERIFIED)


def _netns_inode(pid_or_self) -> int:
    return os.stat(f"/proc/{pid_or_self}/ns/net").st_ino


@pytest.fixture
def anchor():
    name, pid = start_network_anchor("itest", connected=True)
    try:
        yield name, pid
    finally:
        stop_network_anchor(name)


class TestAnchorIsolation:
    def test_availability_probe_agrees_with_reality(self):
        assert network_anchor_available() is True

    def test_anchor_namespace_is_not_ours(self, anchor):
        _name, pid = anchor
        assert _netns_inode(pid) != _netns_inode("self"), (
            "the anchor shares our namespace — a filter attached here would "
            "govern the whole machine, not the sandbox"
        )

    def test_anchor_loopback_is_its_own(self, anchor):
        """The sandbox's `lo` must not be the host's.

        `lo` is deliberately left unfiltered (container DNS lives on it). That
        is only safe because it is the sandbox's own loopback: a host-local
        service must be unreachable from inside.
        """
        _name, pid = anchor
        with subprocess.Popen(
            ["nc", "-l", "127.0.0.1", "-p", "48231"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as host_service:
            try:
                reached = subprocess.run(
                    ["nsenter", f"--net=/proc/{pid}/ns/net", "--",
                     "timeout", "2", "nc", "-z", "127.0.0.1", "48231"],
                    capture_output=True, timeout=10,
                ).returncode == 0
            finally:
                host_service.kill()
        assert not reached, (
            "a host-local service was reachable from inside the sandbox: the "
            "namespace is not isolated"
        )

    def test_connected_anchor_has_a_route_off_box(self, anchor):
        """`connected=True` must actually connect, else egress is pointless."""
        _name, pid = anchor
        routes = subprocess.run(
            ["nsenter", f"--net=/proc/{pid}/ns/net", "--", "ip", "route"],
            capture_output=True, timeout=10,
        )
        assert b"default" in routes.stdout, (
            f"no default route in the anchor: {routes.stdout!r}"
        )

    def test_isolated_anchor_has_no_route_off_box(self):
        """`connected=False` is what the critical-systems sandboxes use."""
        name, pid = start_network_anchor("itest-isolated", connected=False)
        try:
            routes = subprocess.run(
                ["nsenter", f"--net=/proc/{pid}/ns/net", "--", "ip", "route"],
                capture_output=True, timeout=10,
            )
            assert b"default" not in routes.stdout
        finally:
            stop_network_anchor(name)

    def test_stopping_the_anchor_destroys_the_namespace(self):
        name, pid = start_network_anchor("itest-teardown", connected=True)
        assert _netns_inode(pid)
        stop_network_anchor(name)
        with pytest.raises(OSError):
            _netns_inode(pid)

    def test_stop_is_idempotent(self):
        name, _pid = start_network_anchor("itest-idem", connected=False)
        stop_network_anchor(name)
        stop_network_anchor(name)  # must not raise
