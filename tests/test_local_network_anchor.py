"""An isolated namespace must not need a container runtime.

The anchor exists so the egress filter has a subject: a namespace only this
sandbox uses. For a sandbox that wants a route off-box, a container is a
reasonable way to get one — it brings the bridge and the NAT with it.

For a sandbox that wants NO route — the critical-systems case, where the
simulated PLC lives on the sandbox's own loopback and nothing should leave the
machine — a container brings nothing and costs everything: a daemon that an
air-gapped or OT host often does not run, and that a regulated one often
forbids because access to it is root-equivalent.

`unshare --net` is the whole of it, and the pid it yields is the same shape the
rest of the code already expects.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from nazelo.backends import _LOCAL_ANCHORS, start_network_anchor, stop_network_anchor

needs_privilege = pytest.mark.skipif(
    os.geteuid() != 0 or shutil.which("unshare") is None,
    reason="creating a network namespace needs root and unshare",
)


@needs_privilege
def test_an_isolated_anchor_needs_no_container():
    name, pid = start_network_anchor("test-isolated", connected=False)
    try:
        assert Path(f"/proc/{pid}/ns/net").exists()
        if shutil.which("docker"):
            listed = subprocess.run(
                ["docker", "ps", "-a", "--filter", f"name={name}",
                 "--format", "{{.Names}}"],
                capture_output=True, text=True, timeout=30,
            )
            assert listed.stdout.strip() == "", "an isolated anchor started a container"
    finally:
        stop_network_anchor(name)


@needs_privilege
def test_the_anchor_returns_only_once_its_namespace_is_really_its_own():
    """The two properties every later setup command depends on.

    `/proc/<pid>/ns/net` EXISTS from the moment the process does — pointing at
    the namespace it inherited from us, because `unshare --net sleep infinity`
    only leaves ours when it execs. So existence proves nothing, and the anchor
    used to return on it. Everything after then raced the exec: `ip link set lo
    up` became a no-op on the host's already-up loopback, leaving the sandbox
    with a DOWN one (127.0.0.1 → ENETUNREACH), and an interface moved "into the
    sandbox" never left the host (→ ENODEV). Both failed intermittently in CI
    and passed on every replay.

    The inode is the honest signal, and a loopback that is UP is what the
    caller was promised.
    """
    name, pid = start_network_anchor("test-distinct", connected=False)
    try:
        ours = os.stat("/proc/self/ns/net")
        theirs = os.stat(f"/proc/{pid}/ns/net")
        assert (theirs.st_ino, theirs.st_dev) != (ours.st_ino, ours.st_dev), (
            "the anchor handed back a pid still sharing THIS namespace; every "
            "setup command would run against the host"
        )

        shown = subprocess.run(
            ["nsenter", f"--net=/proc/{pid}/ns/net", "ip", "-br", "link", "show", "lo"],
            capture_output=True, text=True, timeout=30,
        )
        assert shown.returncode == 0, shown.stderr
        assert "UP" in shown.stdout, (
            f"the sandbox's loopback is not up, so 127.0.0.1 is unreachable "
            f"inside it: {shown.stdout.strip()!r}"
        )
    finally:
        stop_network_anchor(name)


@needs_privilege
def test_the_namespace_is_joinable_and_takes_a_filter():
    name, pid = start_network_anchor("test-joinable", connected=False)
    try:
        shown = subprocess.run(
            ["nsenter", f"--net=/proc/{pid}/ns/net", "ip", "-o", "link", "show"],
            capture_output=True, text=True, timeout=30,
        )
        assert shown.returncode == 0
        # loopback only: this is the point of connected=False
        assert "lo:" in shown.stdout
        assert "eth0" not in shown.stdout

        attached = subprocess.run(
            ["nsenter", f"--net=/proc/{pid}/ns/net",
             "tc", "qdisc", "add", "dev", "lo", "clsact"],
            capture_output=True, text=True, timeout=30,
        )
        assert attached.returncode == 0, attached.stderr
    finally:
        stop_network_anchor(name)


@needs_privilege
def test_stopping_destroys_the_namespace_and_is_idempotent():
    name, pid = start_network_anchor("test-teardown", connected=False)
    stop_network_anchor(name)
    assert not Path(f"/proc/{pid}/ns/net").exists()
    assert name not in _LOCAL_ANCHORS
    stop_network_anchor(name)  # twice must be safe: teardown runs in a finally


def test_a_missing_unshare_is_refused_clearly(monkeypatch):
    import nazelo.backends as backends

    monkeypatch.setattr(backends.os, "geteuid", lambda: 0)
    monkeypatch.setattr(backends.shutil, "which", lambda tool: None)
    with pytest.raises(RuntimeError, match="unshare"):
        start_network_anchor("test-missing-tool", connected=False)


# ---------------------------------------------------------------------------
# Connected, still without a container runtime
# ---------------------------------------------------------------------------


def test_the_backend_is_chosen_by_what_the_host_can_do(monkeypatch):
    import nazelo.backends as backends

    monkeypatch.delenv("NAZELO_NETWORK_ANCHOR", raising=False)
    monkeypatch.setattr(backends.shutil, "which", lambda tool: "/usr/bin/" + tool)
    assert backends._anchor_backend() == "local"

    # No iptables → the local path cannot NAT, so the runtime is the fallback.
    monkeypatch.setattr(
        backends.shutil, "which",
        lambda tool: None if tool == "iptables" else "/usr/bin/" + tool,
    )
    assert backends._anchor_backend() == "docker"


def test_an_operator_can_force_either_backend(monkeypatch):
    import nazelo.backends as backends

    monkeypatch.setattr(backends.shutil, "which", lambda tool: "/usr/bin/" + tool)
    monkeypatch.setenv("NAZELO_NETWORK_ANCHOR", "docker")
    assert backends._anchor_backend() == "docker"
    monkeypatch.setenv("NAZELO_NETWORK_ANCHOR", "LOCAL")
    assert backends._anchor_backend() == "local"
    # An unreadable value falls back to detection rather than to a guess
    monkeypatch.setenv("NAZELO_NETWORK_ANCHOR", "podman")
    assert backends._anchor_backend() == "local"


def test_a_subnet_is_not_handed_out_twice(monkeypatch):
    import nazelo.backends as backends

    monkeypatch.setattr(backends, "_addresses_in_use", lambda: {"10.83.0.0/30"})
    assert str(backends._pick_local_subnet()) != "10.83.0.0/30"
    assert backends._pick_local_subnet().subnet_of(
        backends.ipaddress.ip_network(backends._LOCAL_ANCHOR_POOL)
    )


@needs_privilege
def test_a_connected_local_anchor_reaches_the_network_and_cleans_up():
    """veth, /30, default route, one MASQUERADE — what the runtime was doing."""
    import subprocess as sp

    name, pid = start_network_anchor("test-connected", connected=True)
    try:
        routes = sp.run(
            ["nsenter", f"--net=/proc/{pid}/ns/net", "ip", "route"],
            capture_output=True, text=True, timeout=30,
        ).stdout
        assert "default via 10.83." in routes

        nat = sp.run(
            ["iptables", "-t", "nat", "-S", "POSTROUTING"],
            capture_output=True, text=True, timeout=30,
        ).stdout
        assert "10.83." in nat, "no NAT rule for the sandbox link"
    finally:
        stop_network_anchor(name)

    # Nothing left behind: not the namespace, not the rule, not the interface.
    assert not Path(f"/proc/{pid}/ns/net").exists()
    nat_after = sp.run(
        ["iptables", "-t", "nat", "-S", "POSTROUTING"],
        capture_output=True, text=True, timeout=30,
    ).stdout
    assert "10.83." not in nat_after


# ---------------------------------------------------------------------------
# FORWARD: NAT alone is not a route out on a host whose FORWARD policy is DROP
# ---------------------------------------------------------------------------


def test_a_connected_anchor_opens_forward_for_its_own_link_and_closes_it(monkeypatch):
    """On a GitHub runner, Docker sets FORWARD to DROP. The eBPF filter allowed
    the packet, it left the namespace, and FORWARD dropped it: a sandbox with
    no egress at all, whose bypass then looked "blocked" by the filter."""
    import nazelo.backends as backends

    ran: list[list[str]] = []
    monkeypatch.setattr(backends, "_run_net", lambda argv, what: ran.append(argv))
    monkeypatch.setattr(backends, "_pick_local_subnet",
                        lambda: backends.ipaddress.ip_network("10.83.0.4/30"))

    class _Proc:
        pid = os.getpid()

        def poll(self):
            return None

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(backends.subprocess, "Popen", lambda *a, **k: _Proc())
    # The namespace check compares inodes; make the "child" look distinct.
    real_stat = os.stat
    monkeypatch.setattr(backends.os, "stat", lambda p, *a, **k: (
        os.stat_result((0, 1, 2, 0, 0, 0, 0, 0, 0, 0)) if str(p).startswith(f"/proc/{os.getpid()}/")
        else real_stat(p, *a, **k)))

    name, _ = backends._start_local_anchor("t-forward", connected=True)
    veth = backends._LOCAL_ANCHORS[name].host_veth
    inserted = [argv for argv in ran if argv[:2] == ["iptables", "-I"]]
    assert inserted == [
        ["iptables", "-I", "FORWARD", "1", "-i", veth, "-s", "10.83.0.4/30", "-j", "ACCEPT"],
        ["iptables", "-I", "FORWARD", "1", "-o", veth, "-d", "10.83.0.4/30", "-m", "conntrack",
         "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
    ]
    # After the NAT rule: the order teardown undoes.
    nat = next(i for i, a in enumerate(ran) if "MASQUERADE" in a)
    assert all(ran.index(a) > nat for a in inserted)

    deleted: list[list[str]] = []

    def fake_run(argv, **kw):
        deleted.append(argv)
        # One copy of each rule, then "no such rule".
        rc = 1 if argv[:2] == ["iptables", "-D"] and deleted.count(argv) > 1 else 0
        return subprocess.CompletedProcess(argv, rc, b"", b"")

    monkeypatch.setattr(backends.subprocess, "run", fake_run)
    stop_network_anchor(name)
    removed = [a[2:] for a in deleted if a[:2] == ["iptables", "-D"] and a[2] == "FORWARD"]
    assert ["FORWARD", "-i", veth, "-s", "10.83.0.4/30", "-j", "ACCEPT"] in removed
    assert ["FORWARD", "-o", veth, "-d", "10.83.0.4/30", "-m", "conntrack",
            "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"] in removed


def _forward_policy() -> str:
    # `-S` prints the policy as `-P FORWARD ACCEPT`, nothing around it.
    head = subprocess.run(["iptables", "-S", "FORWARD"], capture_output=True,
                          text=True, timeout=30, check=True).stdout.splitlines()[0]
    policy = head.split()[2]
    assert policy in ("ACCEPT", "DROP"), head
    return policy


@needs_privilege
def test_a_connected_anchor_has_its_forward_rules_only_while_it_lives():
    import nazelo.backends as backends

    name, _ = start_network_anchor("test-forward-rules", connected=True)
    anchor = backends._LOCAL_ANCHORS[name]
    veth, subnet = anchor.host_veth, anchor.subnet
    try:
        assert backends._forward_rule_present(veth, subnet)
        for rule in backends._forward_rules(veth, subnet):
            assert subprocess.run(["iptables", "-C", *rule], capture_output=True).returncode == 0
    finally:
        stop_network_anchor(name)
    for rule in backends._forward_rules(veth, subnet):
        assert subprocess.run(["iptables", "-C", *rule], capture_output=True).returncode != 0


@needs_privilege
def test_a_connected_anchor_gets_out_under_a_forward_policy_of_drop():
    """The runner's condition, reproduced: FORWARD policy DROP, as Docker sets it."""
    import socket

    target = ("1.1.1.1", 443)
    try:
        socket.create_connection(target, 5).close()
    except OSError as e:
        pytest.skip(f"this host cannot reach {target} itself: {e}")
    if subprocess.run(["sysctl", "-n", "net.ipv4.ip_forward"], capture_output=True,
                      text=True).stdout.strip() != "1":
        pytest.skip("ip_forward is off on this host")

    before = _forward_policy()
    subprocess.run(["iptables", "-P", "FORWARD", "DROP"], check=True)
    try:
        name, pid = start_network_anchor("test-forward-drop", connected=True)
        try:
            probe = subprocess.run(
                ["nsenter", f"--net=/proc/{pid}/ns/net", "python3", "-c",
                 "import socket; socket.create_connection(('1.1.1.1', 443), 8).close()"],
                capture_output=True, text=True, timeout=60,
            )
            assert probe.returncode == 0, (
                f"no egress from a connected anchor under FORWARD DROP: {probe.stderr}"
            )
        finally:
            stop_network_anchor(name)
    finally:
        subprocess.run(["iptables", "-P", "FORWARD", before], check=True)
