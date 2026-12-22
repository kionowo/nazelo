"""A networked sandbox must be able to resolve a name and verify a certificate.

This defect had been hiding behind the egress policy the whole
time: a sandbox granted egress could open a socket to an IP and nothing else.
`/etc` is deliberately not mounted — that is what keeps host secrets invisible —
so the workload had no resolver configuration, no hosts file, no CA bundle and
no name-service switch. Every request failed, and it failed exactly like a
policy denial. Two evenings were spent concluding "the sandbox has no network".

Four files fix it, and WHERE each comes from is the whole subtlety:

  /etc/ssl/certs      host    — the complete trust store
  /etc/nsswitch.conf  host    — the workload runs host binaries against host
                                glibc, which has no NSS config without it
  /etc/resolv.conf    ANCHOR  — the workload runs in the anchor's network
                                namespace; this host's resolv.conf names
                                127.0.0.11, which one namespace down is a
                                loopback where nothing listens
  /etc/hosts          GATE    — the manifest's names, mapped to the addresses
                                the filter was compiled from

The anchor's file comes from the path Docker exposes on the host
(`.ResolvConfPath`), not from `/proc/<pid>/root/...` — bwrap unshares the PID
namespace before resolving its binds, so the /proc form silently lands on this
host's file instead.

And /etc/hosts comes from the launch gate rather than from anywhere else,
because that is what lets DNS stay CLOSED. A workload that must resolve a name
would otherwise need UDP/53 open to a resolver — a tunnelling channel reopened
to satisfy `getaddrinfo`. Instead the gate hands it the mapping the filter was
built from, before releasing it. One resolution, shared: the workload cannot be
sent to an address its own policy drops, and a name the policy does not allow
simply does not resolve.
"""

from __future__ import annotations

from pathlib import Path

from nazelo.backends import (
    _FS_RESOLVER_FILES,
    _FS_TRUST_FILES,
    build_fs_restricted_argv,
    with_anchor_resolver_files,
)


def _bind_targets(argv: list[str]) -> set[str]:
    """Every path a --ro-bind/--bind maps INTO the sandbox."""
    targets: set[str] = set()
    for i, token in enumerate(argv):
        if token in ("--ro-bind", "--bind") and i + 2 < len(argv):
            targets.add(argv[i + 2])
    return targets


def test_a_networked_sandbox_gets_the_trust_store(tmp_path: Path):
    argv = build_fs_restricted_argv(
        ["/bin/true"],
        workspace_path=tmp_path,
        can_read_ws=True,
        can_write_ws=False,
        isolate_network=False,
    )
    targets = _bind_targets(argv)
    for f in _FS_TRUST_FILES:
        if Path(f).exists():
            assert f in targets, f


def test_an_isolated_sandbox_gets_nothing_from_etc(tmp_path: Path):
    # No network, no reason to mount anything from /etc — the rule that keeps
    # host secrets out of the sandbox is not relaxed for the isolated case.
    argv = build_fs_restricted_argv(
        ["/bin/true"],
        workspace_path=tmp_path,
        can_read_ws=True,
        can_write_ws=False,
        isolate_network=True,
    )
    assert not [t for t in _bind_targets(argv) if t.startswith("/etc/")]


def test_the_builder_never_supplies_the_resolver_files(tmp_path: Path):
    # They are the anchor's, added later. Supplying this host's would be worse
    # than supplying none: the sandbox would look configured and resolve
    # nothing.
    argv = build_fs_restricted_argv(
        ["/bin/true"],
        workspace_path=tmp_path,
        can_read_ws=True,
        can_write_ws=False,
        isolate_network=False,
    )
    targets = _bind_targets(argv)
    for f in _FS_RESOLVER_FILES:
        assert f not in targets, f


def test_resolver_binds_are_prepended_to_bwrap(monkeypatch):
    import subprocess as sp

    import nazelo.backends as backends

    class _Result:
        returncode = 0
        stdout = b"/var/lib/docker/containers/abc/resolv.conf\n/etc/hosts\n"

    monkeypatch.setattr(backends.subprocess, "run", lambda *a, **k: _Result())
    monkeypatch.setattr(backends.Path, "is_file", lambda self: True)

    argv = with_anchor_resolver_files(["bwrap", "--dev", "/dev", "/bin/true"], "anchor")
    assert argv[0] == "bwrap"
    assert "--ro-bind" in argv[1:6]
    assert "/etc/resolv.conf" in argv
    # the original invocation is preserved, in order, after the inserted binds
    assert argv[-3:] == ["--dev", "/dev", "/bin/true"]
    del sp


def test_a_dead_anchor_leaves_the_invocation_alone(monkeypatch):
    import nazelo.backends as backends

    class _Failed:
        returncode = 1
        stdout = b""

    monkeypatch.setattr(backends.subprocess, "run", lambda *a, **k: _Failed())
    original = ["bwrap", "--dev", "/dev", "/bin/true"]
    assert with_anchor_resolver_files(list(original), "gone") == original


def test_a_non_bwrap_invocation_is_not_touched(monkeypatch):
    import nazelo.backends as backends

    class _Result:
        returncode = 0
        stdout = b"/tmp/resolv.conf\n/tmp/hosts\n"

    monkeypatch.setattr(backends.subprocess, "run", lambda *a, **k: _Result())
    monkeypatch.setattr(backends.Path, "is_file", lambda self: True)
    original = ["nsenter", "--net=/proc/1/ns/net", "--", "/bin/true"]
    assert with_anchor_resolver_files(list(original), "anchor") == original


# ---------------------------------------------------------------------------
# Names without DNS
# ---------------------------------------------------------------------------


def test_the_gate_ships_a_usable_hosts_file_from_the_start():
    """The bind needs a source at launch, before any name is known."""
    from nazelo.backends import _NetworkLaunchGate

    gate = _NetworkLaunchGate(["/bin/true"])
    try:
        assert gate.hosts_path.is_file()
        assert "localhost" in gate.hosts_path.read_text(encoding="utf-8")
    finally:
        gate.cleanup()


def test_write_hosts_maps_the_names_the_filter_allows():
    from nazelo.backends import _NetworkLaunchGate

    gate = _NetworkLaunchGate(["/bin/true"])
    try:
        gate.write_hosts({
            "api.example.com": ("203.0.113.10",),
            "two.example.com": ("203.0.113.20", "203.0.113.21"),
        })
        body = gate.hosts_path.read_text(encoding="utf-8")
        assert "203.0.113.10\tapi.example.com" in body
        # every address of a multi-homed name, so a client that retries the
        # second one is still inside the policy
        assert "203.0.113.20\ttwo.example.com" in body
        assert "203.0.113.21\ttwo.example.com" in body
        # loopback survives replacing the system file
        assert "127.0.0.1\tlocalhost" in body
    finally:
        gate.cleanup()


def test_write_hosts_skips_what_is_not_a_hostname_mapping():
    from nazelo.backends import _NetworkLaunchGate

    gate = _NetworkLaunchGate(["/bin/true"])
    try:
        gate.write_hosts({"net": ("10.0.0.0/8",), "v6": ("2001:db8::1",)})
        body = gate.hosts_path.read_text(encoding="utf-8")
        assert "10.0.0.0/8" not in body  # a CIDR is not an address
        assert "2001:db8::1" not in body  # IPv6 literal: not emitted for now
    finally:
        gate.cleanup()


def test_the_controller_reports_the_mapping_it_compiled():
    """One resolution, shared — the workload cannot be sent somewhere the
    filter drops, which is what a second lookup would risk."""
    from nazelo.ebpf_egress import EbpfEgressController
    from nazelo.network_rules import NetworkRule, resolve_rules
    from nazelo.protocols import NullEvidenceRecorder

    controller = EbpfEgressController(NullEvidenceRecorder())
    clauses = resolve_rules([
        NetworkRule.allow_domain("localhost", ports=[443]),
        NetworkRule.allow_cidr("10.0.0.0/8"),
    ])
    controller._resolved_hosts["sbx"] = {
        c.source_host: c.cidrs for c in clauses if c.source_host
    }
    mapping = controller.resolved_hosts("sbx")
    assert "localhost" in mapping
    assert all(addr for addr in mapping["localhost"])
    # a CIDR rule names no host and must not invent one
    assert len(mapping) == 1
    assert controller.resolved_hosts("unknown-sandbox") == {}


# ---------------------------------------------------------------------------
# The privilege egress needs, said before it is needed
# ---------------------------------------------------------------------------


def test_root_can_join_a_namespace(monkeypatch):
    import nazelo.backends as backends

    monkeypatch.setattr(backends.os, "geteuid", lambda: 0)
    ok, why = backends.can_join_network_namespace()
    assert ok and why == ""


def test_cap_sys_admin_without_root_is_enough(monkeypatch, tmp_path):
    """Not a uid test: a process granted the capability joins a namespace
    perfectly well, and refusing it would be wrong."""
    import nazelo.backends as backends

    status = tmp_path / "status"
    status.write_text("Name:\tx\nCapEff:\t0000000000200000\n", encoding="utf-8")  # bit 21
    monkeypatch.setattr(backends.os, "geteuid", lambda: 1000)
    real_open = open
    monkeypatch.setattr(
        "builtins.open",
        lambda f, *a, **k: real_open(status if f == "/proc/self/status" else f, *a, **k),
    )
    ok, _why = backends.can_join_network_namespace()
    assert ok


def test_an_unprivileged_process_is_refused_with_the_reason(monkeypatch, tmp_path):
    import nazelo.backends as backends

    status = tmp_path / "status"
    status.write_text("Name:\tx\nCapEff:\t0000000000000000\n", encoding="utf-8")
    monkeypatch.setattr(backends.os, "geteuid", lambda: 1000)
    real_open = open
    monkeypatch.setattr(
        "builtins.open",
        lambda f, *a, **k: real_open(status if f == "/proc/self/status" else f, *a, **k),
    )
    ok, why = backends.can_join_network_namespace()
    assert not ok
    # the message must carry the WHY, not just the what: this failure used to
    # arrive as a raw nsenter error after a container had already been started
    assert "CAP_SYS_ADMIN" in why
    assert "namespace" in why
