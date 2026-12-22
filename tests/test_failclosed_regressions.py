"""Fail-closed regressions: the paths that silently opened instead of refusing.

Two defects of the same family — the base layer refuses correctly, a layer
bolted on top of it opens:

1. ``_parse_allowed_ports`` swallowed a ``ValueError`` on a malformed
   ``egress:<port>``. The empty port list it produced is exactly how a caller
   spells "bare egress, allow all", so one typo turned "HTTPS only" into
   unrestricted egress — and the recorded policy said ``allow_all``.
2. ``TrustLevel2Backend.execute`` lost the ``proc.kill()`` its TL1/TL3 twins
   kept, so an ``OSError`` left the child alive while the ``finally`` block
   detached its egress filter: a live sandbox with its enforcement removed,
   reported to the caller as terminated.

Both are asserted per-backend where they have siblings: the copy that goes
untested is the one that diverges.
"""

from __future__ import annotations

import io
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch

import pytest

from nazelo.ebpf_egress import EbpfEgressController, _parse_allowed_ports
from nazelo.protocols import ExecutionRequest, NullEvidenceRecorder
from nazelo.tokens import SandboxProfile, TrustLevel

# ---------------------------------------------------------------------------
# 1. Malformed egress:<port> must refuse, never degrade to allow-all
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _bwrap_is_usable(monkeypatch):
    """These tests are about fail-closed wiring, not about the host's packages.

    They patch `shutil.which` to pretend bubblewrap is on the PATH. That used
    to be enough, because the availability check only looked at the PATH — it
    now RUNS bwrap, which is the point of that change, and a machine without
    bubblewrap installed (a CI runner) started failing seventeen tests that
    have nothing to do with it.

    Tests that genuinely assert the refusal patch this back themselves.
    """
    import nazelo.backends as backends

    monkeypatch.setattr(backends, "fs_launcher_status", lambda: (True, ""))



class TestMalformedEgressCapabilityRefuses:
    @pytest.mark.parametrize(
        "bad_cap",
        [
            "egress:https",       # a scheme, not a port — the plausible typo
            "egress:443a",
            "egress:",            # empty
            "egress:-1",
            "egress:0",           # out of range low
            "egress:65536",       # out of range high
        ],
    )
    def test_unparseable_port_raises(self, bad_cap):
        with pytest.raises(ValueError, match="Malformed egress capability"):
            _parse_allowed_ports(frozenset({"egress", bad_cap}))

    def test_valid_ports_still_parse(self):
        assert _parse_allowed_ports(frozenset({"egress:443", "egress:80"})) == [80, 443]

    def test_bare_egress_and_inspect_are_not_ports(self):
        # "egress" alone is the legacy allow-all spelling and must stay
        # parseable; "egress:inspect" is a capability, not a port.
        assert _parse_allowed_ports(frozenset({"egress", "egress:inspect"})) == []


# ---------------------------------------------------------------------------
# 2. A per-sandbox policy is refused on a shared network namespace
# ---------------------------------------------------------------------------


class TestRefusesHostNetns:
    """The classifier has no notion of *which* sandbox a packet came from.

    It is a plain `SEC("classifier/egress")` on `struct __sk_buff` matching on
    packet headers — no cgroup id, no pid, no uid. Attached to an interface of
    the host's namespace, "what this sandbox may reach" silently becomes "what
    this machine may reach": a sandbox allowed only github.com takes the host
    off the network for everything else. There is no correct enforcement from
    inside the host's namespace, so attach must refuse.
    """

    def _controller(self):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        return ctrl

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_attach_refuses_when_sharing_our_netns(self, _avail):
        # Same inode for both = the sandbox runs in our own namespace.
        with patch("nazelo.ebpf_egress._netns_inode", return_value=42):
            with pytest.raises(RuntimeError, match="shares this process's network namespace"):
                self._controller().attach(
                    "sb-host-netns", frozenset({"egress"}), netns_pid=1234,
                )

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_a_tap_named_for_the_sandbox_is_accepted_in_the_host_netns(self, _avail):
        """The TL4 shape: a microVM has no host netns of its own.

        firecracker is an ordinary host process — the guest's isolation is its
        own kernel — so its traffic leaves through ONE tap the sandbox made for
        itself. Filtering that tap governs this sandbox and nothing else, which
        is the property the guard protects. Refusing it made TL4's egress
        attach impossible on every machine, which is why nothing noticed until
        one could run the tier.
        """
        from nazelo.ebpf_egress import _refuse_host_netns
        with patch("nazelo.ebpf_egress._netns_inode", return_value=42), \
                patch("nazelo.ebpf_egress.subprocess.run") as run:
            run.return_value = MagicMock(returncode=0, stdout=b"default via 10.0.0.1 dev eth0\n")
            # tap-ot-<first 8 of the sandbox id>: named for its owner.
            _refuse_host_netns("abcd1234ff", 1234, "tap-ot-abcd1234")

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_an_interface_not_named_for_the_sandbox_is_still_refused(self, _avail):
        """Naming any interface must not be a way out of the guard.

        If a bare name were enough, passing eth0 would put this sandbox's
        allow-list in front of the whole machine — exactly what the guard is
        for. The name has to be tied to the sandbox.
        """
        from nazelo.ebpf_egress import _refuse_host_netns
        with patch("nazelo.ebpf_egress._netns_inode", return_value=42):
            with pytest.raises(RuntimeError, match="does not appear in it"):
                _refuse_host_netns("abcd1234ff", 1234, "eth0")

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_the_default_route_interface_is_refused_even_when_well_named(self, _avail):
        """A correct name is not enough if that interface is the host's way out.

        Filtering it would take the machine off the network, so this is checked
        rather than assumed.
        """
        from nazelo.ebpf_egress import _refuse_host_netns
        with patch("nazelo.ebpf_egress._netns_inode", return_value=42), \
                patch("nazelo.ebpf_egress.subprocess.run") as run:
            run.return_value = MagicMock(
                returncode=0, stdout=b"default via 10.0.0.1 dev tap-ot-abcd1234\n"
            )
            with pytest.raises(RuntimeError, match="carries the host's default route"):
                _refuse_host_netns("abcd1234ff", 1234, "tap-ot-abcd1234")

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_attach_refuses_when_target_netns_is_unknowable(self, _avail):
        # A pid that is gone (or unreadable) means we cannot know what we would
        # be filtering — refuse rather than guess.
        with patch("nazelo.ebpf_egress._netns_inode", side_effect=OSError("no such pid")):
            with pytest.raises(RuntimeError, match="Refusing to attach an egress filter"):
                self._controller().attach(
                    "sb-dead-pid", frozenset({"egress"}), netns_pid=999999,
                )

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_dedicated_netns_passes_the_guard(self, _avail):
        # Distinct inodes = the sandbox owns its namespace: the guard must let
        # it through (it fails later here, on the real tooling — that is fine,
        # what is asserted is that the guard is not what stopped it).
        def fake_inode(target: str) -> int:
            return 1 if target == "/proc/self/ns/net" else 2

        with patch("nazelo.ebpf_egress._netns_inode", side_effect=fake_inode):
            with pytest.raises(RuntimeError) as exc:
                self._controller().attach(
                    "sb-own-netns", frozenset({"egress"}), netns_pid=1234,
                )
        assert "network namespace" not in str(exc.value), (
            "a sandbox with its own netns must not be refused by the netns guard"
        )


# ---------------------------------------------------------------------------
# 3. A CAN attach refuses IP rules it would never enforce
# ---------------------------------------------------------------------------


class TestCanAttachRefusesUnenforceableIpRules:
    """A CAN attach loads the XDP CAN-ID filter and installs no tc classifier.

    The IP allow-list was still resolved, recorded in the grant evidence, and
    then discarded — the evidence asserted a network policy that nothing
    applied.
    """

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_network_rules_with_can_filtering_refuses(self, _avail):
        from nazelo.ebpf_egress import L7InspectionRule
        from nazelo.network_rules import NetworkRule

        def fake_inode(target: str) -> int:
            return 1 if target == "/proc/self/ns/net" else 2

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with patch("nazelo.ebpf_egress._netns_inode", side_effect=fake_inode):
            with pytest.raises(RuntimeError, match="never be enforced"):
                ctrl.attach(
                    "sb-can",
                    frozenset({"egress"}),
                    netns_pid=1234,
                    network_rules=(NetworkRule.allow_domain("plc-hmi.local"),),
                    l7_inspection=L7InspectionRule(
                        protocol="can", blocked_can_ids=(0x7DF,),
                    ),
                )


# ---------------------------------------------------------------------------
# 4. Every backend kills its child before the filter is detached
# ---------------------------------------------------------------------------


def _profile(trust_level: TrustLevel) -> SandboxProfile:
    return SandboxProfile(
        trust_level=trust_level,
        owner="test",
        capabilities=frozenset({"exec", "fs:read:workspace"}),
        ttl_seconds=3600,
    )


_BACKENDS = {
    "tl1": (TrustLevel.LOCAL, "TrustLevel1Backend"),
    "tl2": (TrustLevel.CONTAINED, "TrustLevel2Backend"),
}


@pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
def test_child_is_killed_when_communicate_raises(backend_name, tmp_path):
    """An OSError mid-run must not leave the sandboxed child running.

    The `finally` block detaches the egress filter unconditionally; a child
    that survives this path keeps running with its enforcement removed.
    """
    import nazelo.backends as backends_mod

    trust_level, cls_name = _BACKENDS[backend_name]
    backend_cls = getattr(backends_mod, cls_name)

    mock_proc = MagicMock()
    mock_proc.communicate.side_effect = OSError("boom")
    mock_proc.pid = 4242

    with patch("nazelo.backends.subprocess.Popen", return_value=mock_proc), \
            patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
            patch("nazelo.backends.platform.system", return_value="Linux"):
        backend = backend_cls(workspace_path=tmp_path, profile=_profile(trust_level))
        result = backend.execute(ExecutionRequest(command="echo hi", timeout=30))

    assert mock_proc.kill.called, (
        f"{backend_name}: the child survived an OSError — the finally block "
        f"then detaches its egress filter, leaving it running unenforced"
    )
    assert result.exit_code == -1


# ---------------------------------------------------------------------------
# 4b. communicate_bounded: kill AT the cap, and compute `truncated` only after
#     joining the drainers (a late post-exit overflow must still count).
# ---------------------------------------------------------------------------


class _DelayedOverflowStream(io.IOBase):
    """A real-enough stream (``io.IOBase`` so the bounded path is taken) whose
    first ``read`` blocks *delay* seconds then returns *payload* (larger than the
    cap), the second returns EOF. The delay lets the child "exit" (``wait``
    returns) BEFORE the drainer discovers the overflow."""

    def __init__(self, payload: bytes, delay: float) -> None:
        self._payload = payload
        self._delay = delay
        self._served = False

    def readable(self) -> bool:
        return True

    def read(self, _n: int = -1) -> bytes:
        if self._served:
            return b""
        time.sleep(self._delay)
        self._served = True
        return self._payload


class _EofStream(io.IOBase):
    def readable(self) -> bool:
        return True

    def read(self, _n: int = -1) -> bytes:
        return b""


class _FakeExitedProc:
    """A child that has already exited: ``wait`` returns immediately."""

    def __init__(self, stdout, stderr) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.text_mode = False
        self.returncode = 0
        self.killed = False

    def wait(self, timeout=None):  # noqa: ARG002 — mirrors Popen.wait
        return 0

    def poll(self):
        return 0

    def kill(self):
        self.killed = True


def test_communicate_bounded_counts_overflow_detected_after_child_exit():
    """The child exits before the drainer reads the oversized chunk, so overflow
    is discovered only during the post-exit drain. ``truncated`` must still be
    True — it is computed AFTER joining the drainers, not before."""
    from nazelo.backends import communicate_bounded

    cap = 1000
    proc = _FakeExitedProc(
        stdout=_DelayedOverflowStream(b"x" * (cap * 2), delay=0.15),
        stderr=_EofStream(),
    )
    out, err, truncated = communicate_bounded(proc, timeout=30, max_bytes=cap)
    assert truncated is True, "a post-exit overflow must be reported (flag read after join)"
    assert len(out) == cap, "captured stdout must be capped at max_bytes"


def test_communicate_bounded_kills_infinite_output_before_timeout():
    """An infinite-output child must be killed AT the cap, long before the
    execution timeout — not left running until the timeout elapses."""
    from nazelo.backends import communicate_bounded

    proc = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys\nwhile True:\n sys.stdout.write('x'*65536)\n sys.stdout.flush()",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    start = time.monotonic()
    out, err, truncated = communicate_bounded(proc, timeout=30, max_bytes=1_000_000)
    elapsed = time.monotonic() - start

    assert truncated is True, "infinite output must be flagged truncated"
    assert len(out) <= 1_000_000, "captured stdout must be bounded to the cap"
    assert elapsed < 10.0, (
        f"infinite output ran {elapsed:.1f}s — it was not killed at the cap "
        f"but left running toward the 30s timeout"
    )
    assert proc.poll() is not None, "the child process must be terminated"


# ---------------------------------------------------------------------------
# 4c. read_vsock_response: the HOST vsock boundary bounds the guest response by a
#     frame cap and the deadline (infinite / oversized output cannot flood it).
# ---------------------------------------------------------------------------


class _ChunkSocket:
    """A socket stand-in that yields pre-set chunks, then EOF."""

    def __init__(self, chunks):
        self._chunks = list(chunks)

    def settimeout(self, _t):
        pass

    def recv(self, _n):
        return self._chunks.pop(0) if self._chunks else b""


def test_read_vsock_response_accepts_within_cap():
    from nazelo.backends import read_vsock_response
    sock = _ChunkSocket([b"hello", b"world"])
    data, host_truncated = read_vsock_response(
        sock, frame_cap=100, read_deadline=time.monotonic() + 10)
    assert data == b"helloworld"
    assert host_truncated is False


def test_read_vsock_response_rejects_oversized_frame():
    from nazelo.backends import read_vsock_response
    sock = _ChunkSocket([b"x" * 1000] * 100)  # 100_000 bytes offered
    data, host_truncated = read_vsock_response(
        sock, frame_cap=5000, read_deadline=time.monotonic() + 10)
    assert host_truncated is True, "an oversized frame must be flagged"
    assert len(data) == 5000, "the host must stop reading at the frame cap"


def test_read_vsock_response_bounds_infinite_output():
    from nazelo.backends import read_vsock_response

    class _Infinite:
        def settimeout(self, _t):
            pass

        def recv(self, n):
            return b"x" * n  # never EOF

    data, host_truncated = read_vsock_response(
        _Infinite(), frame_cap=10_000, read_deadline=time.monotonic() + 10)
    assert host_truncated is True
    assert len(data) == 10_000, "infinite guest output must be bounded at the cap"


def test_read_vsock_response_enforces_deadline():
    from nazelo.backends import read_vsock_response

    class _Blocking:
        def settimeout(self, _t):
            pass

        def recv(self, _n):  # pragma: no cover - deadline fires first
            return b"x"

    with pytest.raises(TimeoutError):
        # Deadline already in the past → refuse before reading a byte.
        read_vsock_response(_Blocking(), frame_cap=10 ** 9,
                            read_deadline=time.monotonic() - 1)


# ---------------------------------------------------------------------------
# 5. egress:inspect is refused: its events land where nothing can read them
# ---------------------------------------------------------------------------


class TestRefusesUnreadableInspection:
    """Inspection events go to a BPF_MAP_TYPE_RINGBUF, polled via `bpftool map
    dump`. That is built on the bpf() syscall's MAP_GET_NEXT_KEY +
    MAP_LOOKUP_ELEM, and the kernel's ringbuf implements neither — both
    `ringbuf_map_get_next_key` and `ringbuf_map_lookup_elem` return -ENOTSUPP
    (kernel/bpf/ringbuf.c). Every poll therefore fails, the failure is swallowed
    by `if result.returncode == 0`, and not one inspection event is ever
    recorded — while the grant evidence reported `inspect_enabled: true`.
    """

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_inspect_capability_is_refused(self, _avail):
        def fake_inode(target: str) -> int:
            return 1 if target == "/proc/self/ns/net" else 2

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with patch("nazelo.ebpf_egress._netns_inode", side_effect=fake_inode):
            with pytest.raises(RuntimeError, match="content inspection cannot be delivered"):
                ctrl.attach("sb-inspect", frozenset({"egress", "egress:inspect"}), netns_pid=1234)

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    def test_plain_egress_is_not_caught_by_the_inspect_guard(self, _avail):
        def fake_inode(target: str) -> int:
            return 1 if target == "/proc/self/ns/net" else 2

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with patch("nazelo.ebpf_egress._netns_inode", side_effect=fake_inode):
            with pytest.raises(RuntimeError) as exc:
                ctrl.attach("sb-plain", frozenset({"egress"}), netns_pid=1234)
        assert "content inspection" not in str(exc.value)


# ---------------------------------------------------------------------------
# 6. An egress-granted workload runs in an anchor's namespace, not the host's
# ---------------------------------------------------------------------------


def _launch_argv(popen):
    """The workload's launch among a mocked Popen's calls — not the
    ``docker inspect`` a teardown's records make through the same module."""
    calls = [c[0][0] for c in popen.call_args_list
             if c[0] and list(c[0][0])[:2] != ["docker", "inspect"]]
    return calls[-1] if calls else None


class TestNetworkAnchorWiring:
    """The filter only has a subject if the workload has a namespace of its own.

    These pin the wiring the unit-test stub cannot: that the argv really is
    nsenter-wrapped into the anchor, that the filter is attached to the
    ANCHOR's pid — the child's is reaped before teardown, so detaching through
    it silently left the filter installed — and that the anchor is always
    removed, since destroying its namespace destroys every filter in it.
    """

    def _run(self, tmp_path, backend_name, *, egress: bool, attach_fails: bool = False):
        import nazelo.backends as backends_mod

        trust_level, cls_name = _BACKENDS[backend_name]
        caps = {"exec", "fs:read:workspace"} | ({"egress"} if egress else set())
        profile = SandboxProfile(
            trust_level=trust_level,
            owner="test",
            capabilities=frozenset(caps),
            ttl_seconds=3600,
        )
        mock_proc = MagicMock()
        mock_proc.pid = 111
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = ("ok", "")

        egress_ctl = MagicMock()
        if attach_fails:
            egress_ctl.attach.side_effect = RuntimeError("attach boom")

        with patch("nazelo.backends.subprocess.Popen", return_value=mock_proc) as popen, \
                patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
                patch("nazelo.backends.start_network_anchor",
                      return_value=("anchor-x", 424242)) as start, \
                patch("nazelo.backends.stop_network_anchor") as stop:
            backend = getattr(backends_mod, cls_name)(
                workspace_path=tmp_path, profile=profile,
                egress_controller=egress_ctl if egress else None,
            )
            error = None
            try:
                backend.execute(ExecutionRequest(command="echo hi", timeout=30))
            except RuntimeError as exc:
                error = exc
        return {
            "argv": _launch_argv(popen),
            "start": start, "stop": stop, "egress_ctl": egress_ctl, "error": error,
        }

    @pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
    def test_an_anchor_that_will_not_go_is_no_destroyed_sandbox(self, backend_name, tmp_path):
        """Each backend checks its anchor is gone before it seals a destroyed
        sandbox: one whose container is still there is recorded instead."""
        from nazelo.backends import degraded_teardowns

        with patch("nazelo.backends._container_id", return_value="still-there"), \
                patch("nazelo.backends._remove_container", return_value=False), \
                patch("nazelo.backends._CONTAINER_ANCHORS", {"anchor-x"}):
            r = self._run(tmp_path, backend_name, egress=True)
        r["stop"].assert_called_once_with("anchor-x")
        from nazelo.metrics_poller import default_state_dir

        (state,) = degraded_teardowns(default_state_dir())
        assert state["recovery_failures"] == [
            {"resource": "anchor container anchor-x", "reason": "container_not_removed"}]

    @pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
    def test_egress_workload_is_nsentered_into_the_anchor(self, backend_name, tmp_path):
        r = self._run(tmp_path, backend_name, egress=True)
        argv = r["argv"]
        assert argv[:3] == ["nsenter", "--net=/proc/424242/ns/net", "--"], (
            f"an egress-granted workload must join the anchor's namespace; got {argv[:3]}"
        )
        assert "--unshare-net" not in argv, (
            "--unshare-net would replace the joined namespace with a fresh empty one"
        )
        r["start"].assert_called_once()
        assert r["start"].call_args.kwargs["connected"] is True

    @pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
    def test_no_anchor_when_egress_is_not_granted(self, backend_name, tmp_path):
        r = self._run(tmp_path, backend_name, egress=False)
        r["start"].assert_not_called()
        assert "--unshare-net" in r["argv"], "a no-egress sandbox keeps its empty namespace"

    @pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
    def test_detach_uses_the_anchor_pid_not_the_reaped_child(self, backend_name, tmp_path):
        r = self._run(tmp_path, backend_name, egress=True)
        detach_pid = r["egress_ctl"].detach.call_args.kwargs["netns_pid"]
        assert detach_pid == 424242, (
            f"detach ran against pid {detach_pid}; the child (111) is already reaped by "
            f"the time the finally block runs, so /proc/111/ns/net is gone and every "
            f"teardown command would fail — silently, leaving the filter installed"
        )
        attach_pid = r["egress_ctl"].attach.call_args.kwargs["netns_pid"]
        assert attach_pid == 424242, "the filter must govern the anchor's namespace"

    @pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
    def test_anchor_is_removed_on_the_happy_path(self, backend_name, tmp_path):
        r = self._run(tmp_path, backend_name, egress=True)
        r["stop"].assert_called_once_with("anchor-x")

    @pytest.mark.parametrize("backend_name", sorted(_BACKENDS))
    def test_anchor_is_removed_when_attach_fails(self, backend_name, tmp_path):
        r = self._run(tmp_path, backend_name, egress=True, attach_fails=True)
        assert r["error"] is not None, "a failed attach must fail closed"
        r["stop"].assert_called_once_with("anchor-x")


# ---------------------------------------------------------------------------
# 6. A signed trust_level cannot be run under a weaker backend (G2)
# ---------------------------------------------------------------------------


class TestTrustLevelPinnedToBackend:
    """The trust_level is signed into the token; the backend must honour it.

    Without this, a token signed for HARDENED (Firecracker) could be handed to
    TrustLevel1Backend (bwrap) and run under the weaker isolation while the
    evidence still claimed the granted tier — a silent downgrade of a signed
    grant. The holder cannot forge trust_level (it is under the signature), so
    pinning it to the class closes the gap.
    """

    _TIER = {
        "TrustLevel1Backend": TrustLevel.LOCAL,
        "TrustLevel2Backend": TrustLevel.CONTAINED,
        "GVisorExecutionBackend": TrustLevel.ISOLATED,
        "MicroVMExecutionBackend": TrustLevel.HARDENED,
    }

    def _profile(self, tier):
        return SandboxProfile(
            trust_level=tier, owner="test",
            capabilities=frozenset({"exec"}), ttl_seconds=3600,
        )

    @pytest.mark.parametrize("cls_name,own_tier", sorted(_TIER.items()))
    def test_matching_tier_is_accepted(self, cls_name, own_tier, tmp_path):
        import nazelo.backends as m
        backend = getattr(m, cls_name)(
            workspace_path=tmp_path, profile=self._profile(own_tier))
        assert backend.backend_name  # constructed without raising

    @pytest.mark.parametrize("cls_name,own_tier", sorted(_TIER.items()))
    def test_mismatched_tier_is_refused(self, cls_name, own_tier, tmp_path):
        import nazelo.backends as m
        wrong = next(t for t in self._TIER.values() if t != own_tier)
        with pytest.raises(ValueError, match="does not match the tier"):
            getattr(m, cls_name)(
                workspace_path=tmp_path, profile=self._profile(wrong))

    def test_hardened_token_cannot_run_under_bwrap(self, tmp_path):
        """The concrete escalation: a Firecracker grant on the bwrap backend."""
        import nazelo.backends as m
        with pytest.raises(ValueError, match="does not match the tier"):
            m.TrustLevel1Backend(
                workspace_path=tmp_path,
                profile=self._profile(TrustLevel.HARDENED))


# ---------------------------------------------------------------------------
# 7. Evidence timestamps are aware UTC (G15)
# ---------------------------------------------------------------------------


def test_evidence_timestamp_is_aware_utc():
    """A naive local-time timestamp is read as UTC downstream (nazelo), off by
    the host's offset. The recorder must stamp aware UTC."""
    from nazelo.protocols import NullEvidenceRecorder
    result = NullEvidenceRecorder().record_sandbox_event("sandbox.create", {})
    assert result.timestamp.tzinfo is not None, "evidence timestamp is naive"
    assert result.timestamp.utcoffset().total_seconds() == 0, "not UTC"


# ---------------------------------------------------------------------------
# 8. is_available checks every binary attach() needs (G17)
# ---------------------------------------------------------------------------


class TestIsAvailableChecksAllBinaries:
    """is_available() gated only bpftool+tc, but attach() also runs clang and
    nsenter — so the CLI's up-front check passed and the workload then died deep
    inside attach() with an opaque FileNotFoundError."""

    @pytest.mark.parametrize("missing", ["bpftool", "tc", "clang", "nsenter"])
    def test_missing_any_required_binary_is_unavailable(self, missing):
        from nazelo.ebpf_egress import EbpfEgressController
        present = set(EbpfEgressController._REQUIRED_BINARIES) - {missing}

        def which(binary):
            return f"/usr/bin/{binary}" if binary in present else None

        with patch("nazelo.ebpf_egress.platform.system", return_value="Linux"), \
                patch("nazelo.ebpf_egress.shutil.which", side_effect=which):
            assert EbpfEgressController.is_available() is False, (
                f"is_available should be False when {missing} is absent"
            )

    def test_all_present_is_available(self):
        """Binaries AND the privilege they need.

        `attach()` joins the sandbox's network namespace, which is
        CAP_SYS_ADMIN. Answering True on the binaries alone made
        `is_available()` say yes in an ordinary devcontainer, and the failure
        surfaced at execute() time as an unhandled
        `RuntimeError: granting egress needs CAP_SYS_ADMIN` — the late
        surfacing this method exists to prevent.
        """
        from nazelo.ebpf_egress import EbpfEgressController
        with patch("nazelo.ebpf_egress.platform.system", return_value="Linux"), \
                patch("nazelo.ebpf_egress.shutil.which", return_value="/usr/bin/x"), \
                patch.object(
                    EbpfEgressController, "_has_namespace_privilege",
                    return_value=True,
                ):
            assert EbpfEgressController.is_available() is True

    def test_binaries_without_the_privilege_is_not_available(self):
        from nazelo.ebpf_egress import EbpfEgressController
        with patch("nazelo.ebpf_egress.platform.system", return_value="Linux"), \
                patch("nazelo.ebpf_egress.shutil.which", return_value="/usr/bin/x"), \
                patch.object(
                    EbpfEgressController, "_has_namespace_privilege",
                    return_value=False,
                ):
            assert EbpfEgressController.is_available() is False


# ---------------------------------------------------------------------------
# 9. verification_status is a sum type, not a lossy bool (G21)
# ---------------------------------------------------------------------------


class TestVerificationStatusIsNotLossy:
    """`verified=False` used to mean four different things. A real execute()
    must now surface which — in particular ERROR (setup failed, nothing ran)
    must be distinguishable from FAILED (ran, non-zero exit)."""

    def _profile(self):
        return SandboxProfile(
            trust_level=TrustLevel.LOCAL, owner="test",
            capabilities=frozenset({"exec", "fs:read:workspace"}), ttl_seconds=3600,
        )

    def test_tokenization_error_yields_ERROR_with_reason(self, tmp_path):
        import nazelo.backends as m
        from nazelo.protocols import ExecutionRequest, VerificationStatus
        backend = m.TrustLevel1Backend(workspace_path=tmp_path, profile=self._profile())
        # An empty command string tokenizes to nothing → the fail-closed
        # tokenization error path.
        with patch("nazelo.backends._tokenize_command", side_effect=ValueError("empty")):
            result = backend.execute(ExecutionRequest(command="whatever"))
        assert result.verified is False
        assert result.verification_status is VerificationStatus.ERROR
        assert result.verification_error and "empty" in result.verification_error

    def test_not_requested_is_distinct_from_failed(self, tmp_path):
        import nazelo.backends as m
        from nazelo.protocols import ExecutionRequest, VerificationStatus
        backend = m.TrustLevel1Backend(workspace_path=tmp_path, profile=self._profile())
        with patch("nazelo.backends.subprocess.Popen") as popen:
            proc = MagicMock()
            proc.pid = 1
            proc.returncode = 0
            proc.communicate.return_value = ("", "")
            popen.return_value = proc
            r = backend.execute(ExecutionRequest(command="true", verify=False))
        assert r.verification_status is VerificationStatus.NOT_REQUESTED
        assert r.verified is False  # not requested ≠ passed


# ---------------------------------------------------------------------------
# 10. Resource caps are configurable, not hardcoded (G8)
# ---------------------------------------------------------------------------


def _import_under_a_private_name(name: str):
    """Import *name* a second time, as a private copy, and return it.

    A cap is read from the environment when the module is imported, so reading
    one back needs a fresh import. ``importlib.reload`` is the obvious way and
    it is the wrong one: a reload is not a local act. It rebinds every class and
    function in the SHARED module, while every other test module still holds the
    objects it imported by name — so their ``isinstance`` checks, and their
    ``monkeypatch.setattr`` targets, now point at a class the code under test no
    longer instantiates. Two launch-gate tests in ``test_backends.py`` failed
    whenever this file ran in the same pytest invocation, each reporting that the
    gate was never released when in truth their spy sat on a dead class. And
    reloading again afterwards restores the VALUES, not the identities: it makes
    a third set of objects.

    A private copy reads the environment exactly as a real import does and leaves
    the shared module alone. It is registered in ``sys.modules`` under its
    private name because ``@dataclass`` looks its class's module up there; the
    name belongs to nobody, so nothing can import it by accident.
    """
    import importlib
    import importlib.util
    import sys

    shared = importlib.import_module(name)
    private = f"{name}__private_copy_for_tests"
    spec = importlib.util.spec_from_file_location(private, shared.__file__)
    copy = importlib.util.module_from_spec(spec)
    sys.modules[private] = copy
    spec.loader.exec_module(copy)
    return copy

class TestCapsAreConfigurable:
    """Every cap is a named constant with an env override — no magic number an
    operator must patch source to change (the 40-min build killed at 300s)."""

    @pytest.mark.parametrize("env,attr,value,expected", [
        ("NAZELO_EXEC_TIMEOUT_S", "_DEFAULT_EXEC_TIMEOUT_S", "1800", 1800.0),
        ("NAZELO_CGROUP_MEMORY_MAX_BYTES", "_CGROUP_MEMORY_MAX_BYTES", "2147483648", 2147483648),
        ("NAZELO_CGROUP_CPU_MAX", "_CGROUP_CPU_MAX", "50000 100000", "50000 100000"),
        ("NAZELO_FIRECRACKER_VCPU_COUNT", "_FIRECRACKER_VCPU_COUNT", "4", 4),
        ("NAZELO_FIRECRACKER_MEM_MIB", "_FIRECRACKER_MEM_MIB", "2048", 2048),
    ])
    def test_env_override_is_honoured(self, env, attr, value, expected, monkeypatch):
        monkeypatch.setenv(env, value)
        probe = _import_under_a_private_name("nazelo.backends")
        assert getattr(probe, attr) == expected


# ---------------------------------------------------------------------------
# 11. TL1/TL3 mount the explicit fs grants they validate (Traycer C9 / G20)
# ---------------------------------------------------------------------------


class TestExplicitFsGrantsAreMounted:
    """`fs:read:/path` / `fs:write:/path` were resolved by _check_fs_access and
    then never mounted, so an authorized path was silently inaccessible — a
    validation whose result is discarded (G20)."""

    def _profile(self, extra_cap, granted_dir):
        return SandboxProfile(
            trust_level=TrustLevel.LOCAL if extra_cap.startswith("fs") else TrustLevel.LOCAL,
            owner="test",
            capabilities=frozenset({"exec", "fs:read:workspace", extra_cap}),
            ttl_seconds=3600,
        )

    def test_tl1_mounts_a_read_grant(self, tmp_path):
        import nazelo.backends as m
        granted = tmp_path / "shared"
        granted.mkdir()
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL, owner="test", ttl_seconds=3600,
            capabilities=frozenset({"exec", "fs:read:workspace", f"fs:read:{granted}"}),
        )
        captured = {}

        def fake_popen(cmd, **kw):
            # The bwrap launch, not a later command (the teardown's records
            # inspect the anchor through the same module).
            if "bwrap" in " ".join(map(str, cmd)):
                captured.setdefault("cmd", cmd)
            proc = MagicMock()
            proc.pid = 1
            proc.returncode = 0
            proc.communicate.return_value = ("", "")
            return proc

        with patch("nazelo.backends.subprocess.Popen", side_effect=fake_popen), \
                patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"):
            m.TrustLevel1Backend(workspace_path=tmp_path / "ws", profile=profile).execute(
                ExecutionRequest(command="true"))

        argv = captured["cmd"]
        # the granted dir must appear as a --ro-bind
        assert any(str(granted) == a for a in argv), (
            f"granted read path {granted} was validated but never mounted; argv={argv}"
        )
        i = argv.index(str(granted))
        # Mounted from its descriptor (t-grant-no-symlink): `--ro-bind-fd <fd> <dest>`.
        assert argv[i - 2] in ("--ro-bind-fd", "--bind-fd") and argv[i - 1].isdigit()

    def test_tl1_write_grant_is_rw(self, tmp_path):
        import nazelo.backends as m
        granted = tmp_path / "out"
        granted.mkdir()
        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL, owner="test", ttl_seconds=3600,
            capabilities=frozenset({"exec", "fs:read:workspace", f"fs:write:{granted}"}),
        )
        captured = {}

        def fake_popen(cmd, **kw):
            # The bwrap launch, not a later command (the teardown's records
            # inspect the anchor through the same module).
            if "bwrap" in " ".join(map(str, cmd)):
                captured.setdefault("cmd", cmd)
            proc = MagicMock()
            proc.pid = 1
            proc.returncode = 0
            proc.communicate.return_value = ("", "")
            return proc

        with patch("nazelo.backends.subprocess.Popen", side_effect=fake_popen), \
                patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"):
            m.TrustLevel1Backend(workspace_path=tmp_path / "ws", profile=profile).execute(
                ExecutionRequest(command="true"))
        argv = captured["cmd"]
        i = argv.index(str(granted))
        assert argv[i - 2] == "--bind-fd", "a write grant must be mounted rw (--bind-fd)"


# ---------------------------------------------------------------------------
# 12. Captured output is bounded; the supervisor can't be OOM'd (Traycer C5/G8)
# ---------------------------------------------------------------------------


class TestOutputIsBounded:
    """The sandbox cgroup caps the workload, but its stdout is buffered on the
    trusted supervisor side. An untrusted `yes` would fill the orchestrator's
    heap unbounded. Bounded via communicate_bounded; overrun → truncated + kill.
    """

    def test_communicate_bounded_caps_real_output(self):
        import subprocess as sp

        from nazelo.backends import communicate_bounded
        p = sp.Popen(["python3", "-c", "print('X' * 5_000_000)"],
                     stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        out, err, truncated = communicate_bounded(p, timeout=15, max_bytes=10_000)
        assert len(out) == 10_000, f"output not capped: {len(out)}"
        assert truncated is True

    def test_small_output_not_truncated(self):
        import subprocess as sp

        from nazelo.backends import communicate_bounded
        p = sp.Popen(["python3", "-c", "print('hello')"],
                     stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        out, err, truncated = communicate_bounded(p, timeout=15, max_bytes=10_000)
        assert out.strip() == "hello"
        assert truncated is False

    def test_bytes_mode_is_capped(self):
        import subprocess as sp

        from nazelo.backends import communicate_bounded
        p = sp.Popen(["python3", "-c",
                      "import sys; sys.stdout.buffer.write(b'Y'*5_000_000)"],
                     stdout=sp.PIPE, stderr=sp.PIPE)
        out, err, truncated = communicate_bounded(p, timeout=15, max_bytes=4096)
        assert isinstance(out, bytes) and len(out) == 4096 and truncated is True


# ---------------------------------------------------------------------------
# 13. The command timeout is capped to the token's remaining life (Traycer C7/G25)
# ---------------------------------------------------------------------------


class TestCommandTimeoutHonoursTokenExpiry:
    """token_covers_duration is checked at the START, but slow setup (anchor,
    DNS, clang, attach) can burn the grant before the command runs. The command
    timeout must be capped to the token's remaining life, so it cannot continue
    past expiry."""

    def _profile(self):
        return SandboxProfile(
            trust_level=TrustLevel.LOCAL, owner="test",
            capabilities=frozenset({"exec", "fs:read:workspace"}), ttl_seconds=3600,
        )

    def _run_capturing_timeout(self, tmp_path, remaining):
        import nazelo.backends as m

        def fake_popen(cmd, **kw):
            p = MagicMock()
            p.pid = 1
            p.returncode = 0
            return p

        # autospec binds the spy to communicate_bounded's REAL signature, so this
        # test cannot drift when that signature changes (it was the drift of a
        # hand-written stub that broke it before). We only need to observe the
        # `timeout` execute() computes and passes down — the 2nd positional arg.
        with patch("nazelo.backends.subprocess.Popen", side_effect=fake_popen), \
                patch("nazelo.backends.shutil.which", return_value="/usr/bin/bwrap"), \
                patch("nazelo.backends.communicate_bounded", autospec=True,
                      return_value=("", "", False)) as spy, \
                patch("nazelo.backends.token_remaining_seconds", return_value=remaining):
            m.TrustLevel1Backend(workspace_path=tmp_path, profile=self._profile()).execute(
                ExecutionRequest(command="true", timeout=300))
        # communicate_bounded(proc, timeout, max_bytes, on_tick=…)
        return spy.call_args.args[1]

    def test_timeout_capped_to_remaining_when_setup_was_slow(self, tmp_path):
        # Command asked for 300s, but only 5s of grant is left → cap to 5.
        assert self._run_capturing_timeout(tmp_path, remaining=5.0) == 5.0

    def test_expired_token_yields_zero_timeout(self, tmp_path):
        # Setup outlived the grant → 0 (communicate_bounded then times out at once).
        assert self._run_capturing_timeout(tmp_path, remaining=-3.0) == 0.0

    def test_ample_grant_does_not_shorten_the_command(self, tmp_path):
        # Plenty of grant left → the full requested timeout is used.
        assert self._run_capturing_timeout(tmp_path, remaining=3600.0) == 300


class TestGVisorEgressRunsInItsOwnNamespace:
    """TL3 ran ``runsc --network=host`` in the machine's namespace and asked the
    filter to attach there, which the controller refuses: a TL3 sandbox with a
    network was refused at start. It now joins an anchor, as TL1 and TL2 do,
    and the filter is attached to that anchor before the gate opens
   ."""

    def _run(self, tmp_path, *, egress=True, attach_fails=False):
        from nazelo.backends import GVisorExecutionBackend

        caps = {"exec", "fs:read:workspace"} | ({"egress"} if egress else set())
        profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="test",
                                 capabilities=frozenset(caps), ttl_seconds=3600)
        proc = MagicMock(pid=111, returncode=0)
        proc.communicate.return_value = ("ok", "")
        ctl = MagicMock()
        if attach_fails:
            ctl.attach.side_effect = RuntimeError("attach boom")
        with patch("nazelo.backends.subprocess.Popen", return_value=proc) as popen, \
                patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc"), \
                patch("nazelo.backends.start_network_anchor",
                      return_value=("anchor-g", 515151)) as start, \
                patch("nazelo.backends.stop_network_anchor") as stop:
            error = None
            try:
                GVisorExecutionBackend(
                    workspace_path=tmp_path, profile=profile,
                    egress_controller=ctl if egress else None,
                ).execute(ExecutionRequest(command="echo hi", timeout=30))
            except RuntimeError as exc:
                error = exc
        return _launch_argv(popen), start, stop, ctl, error

    def test_runsc_joins_the_anchor_and_the_filter_attaches_there(self, tmp_path):
        argv, start, stop, ctl, error = self._run(tmp_path)
        assert error is None
        assert argv[:3] == ["nsenter", "--net=/proc/515151/ns/net", "--"]
        assert "--network=host" in argv
        assert ctl.attach.call_args.kwargs["netns_pid"] == 515151
        assert ctl.detach.call_args.kwargs["netns_pid"] == 515151
        stop.assert_called_once_with("anchor-g")

    def test_no_network_means_no_anchor(self, tmp_path):
        argv, start, stop, ctl, error = self._run(tmp_path, egress=False)
        start.assert_not_called()
        assert "--network=none" in argv

    def test_a_failed_attach_still_removes_the_anchor(self, tmp_path):
        argv, start, stop, ctl, error = self._run(tmp_path, attach_fails=True)
        assert error is not None and "attach" in str(error)
        stop.assert_called_once_with("anchor-g")


# ---------------------------------------------------------------------------
# A failed attach leaves nothing pinned
# ---------------------------------------------------------------------------


def test_a_failed_attach_unpins_every_object_it_may_have_pinned(tmp_path, monkeypatch):
    """The rollback unpinned only the maps it had flagged: the drop counts,
    the protocol blocks, the FHIR events and the allowed-egress counter stayed
    in /sys/fs/bpf for good after any attach that failed past them."""
    import nazelo.ebpf_egress as ebpf
    from nazelo.ebpf_egress import PINNED_SUFFIXES, EbpfEgressController
    from nazelo.protocols import NullEvidenceRecorder

    pins = [tmp_path / f"nazelo_sb{suffix}" for suffix in PINNED_SUFFIXES]
    for pin in pins:
        pin.write_text("", encoding="utf-8")       # as a step before the failure left them
    monkeypatch.setattr(ebpf, "pinned_paths", lambda sandbox_id: [str(p) for p in pins])
    monkeypatch.setattr(EbpfEgressController, "is_available", staticmethod(lambda: True))
    monkeypatch.setattr(EbpfEgressController, "unavailable_reason",
                        staticmethod(lambda: None))
    monkeypatch.setattr(ebpf, "_netns_inode",
                        lambda target: 1 if target == "/proc/self/ns/net" else 2)
    ctrl = EbpfEgressController(NullEvidenceRecorder())
    monkeypatch.setattr(ctrl, "_run_cmd", MagicMock(side_effect=RuntimeError("tc refused")))

    with pytest.raises(RuntimeError, match="fail closed"):
        ctrl.attach("sb", frozenset({"exec", "egress"}), netns_pid=4242)
    assert [p.name for p in pins if p.exists()] == []


# ---------------------------------------------------------------------------
# A workload's output is untrusted bytes, and it need not be UTF-8
# ---------------------------------------------------------------------------


class TestNonUtf8WorkloadOutput:
    """A compiler echoing a byte-order mark out of a third-party source file is
    enough to put a byte in the pipe that UTF-8 cannot decode. The supervisor
    decoded it strictly, so the drainer thread raised, stopped reading its pipe,
    and a workload with more to say blocked on a full pipe until the timeout —
    the run was reported as a timeout and its own result was lost.
    """

    def test_a_run_whose_output_is_not_utf8_reports_itself(self, tmp_path):
        from nazelo.backends import TrustLevel1Backend
        from nazelo.protocols import ExecutionRequest
        from nazelo.tokens import SandboxProfile, TrustLevel

        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec", "fs:read:workspace"}),
            ttl_seconds=3600, owner="test")
        result = TrustLevel1Backend(workspace_path=tmp_path, profile=profile).execute(
            ExecutionRequest(command=r"printf 'before\xef\x28after\n'", timeout=60))

        assert result.exit_code == 0, result.stderr
        # The undecodable byte is replaced, and everything around it survives.
        assert "before" in result.stdout and "after" in result.stdout

    def test_a_failed_drainer_still_empties_the_pipe(self):
        """The guard, exercised against a stream that really does raise.

        A strict text stream is what the launch sites used to hand over. The
        child writes far more than a pipe holds after the bad byte, so an
        abandoned pipe blocks it: without the guard this raises
        ``TimeoutExpired`` and the child's own exit code is never seen.
        """
        import subprocess as sp

        from nazelo.backends import communicate_bounded

        p = sp.Popen(
            ["python3", "-c",
             "import sys\n"
             "sys.stdout.buffer.write(b'\\xef')\n"
             "sys.stdout.buffer.write(b'Z' * 2_000_000)\n"
             "sys.stdout.flush()\n"],
            stdout=sp.PIPE, stderr=sp.PIPE, text=True)  # strict: no errors=
        out, err, truncated = communicate_bounded(p, timeout=30, max_bytes=10_000)

        assert p.returncode == 0, "the child never reached its own exit"
        assert truncated is True, "a capture that lost output must say so"
