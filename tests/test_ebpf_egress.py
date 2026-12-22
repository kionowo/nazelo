"""Tests for ebpf_egress.py — constructor, availability, helpers, and error paths."""

from __future__ import annotations

import re
import struct
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest

from nazelo._types import VerificationResult
from nazelo.ebpf_egress import (
    EbpfEgressController,
    L7InspectionRule,
    _CANBlockConsumer,
    _FhirBlockConsumer,
    _inspect_egress_content,
    _InspectionConsumer,
    _parse_allowed_ports,
)
from nazelo.network_rules import EgressClause
from nazelo.protocols import NullEvidenceRecorder


@pytest.fixture(autouse=True)
def _no_consumer_threads_leak_between_tests():
    """Stop every ring-buffer consumer a test leaves running.

    ``attach()`` starts one polling thread per active L7 filter, and a test
    that attaches without detaching leaks them: they keep polling every 0.5 s
    for the rest of the session, land in a *later* test's mocked
    ``subprocess.run``, and blow up there — a failure attributed to whichever
    test happens to be running. That is how `test_egress_workload_is_nsentered`
    turned red only in a full-suite run and green on its own.

    Tracking every controller a test builds is not possible from here, so the
    threads are stopped through the classes they belong to: each consumer
    registers itself, and this drains the registry after every test.
    """
    from nazelo import ebpf_egress as _mod

    live: list = []
    originals = {}
    for cls_name in ("_InspectionConsumer", "_ModbusBlockConsumer", "_MqttBlockConsumer",
                     "_S7BlockConsumer", "_CANBlockConsumer", "_FhirBlockConsumer"):
        cls = getattr(_mod, cls_name, None)
        if cls is None:  # pragma: no cover - class renamed
            continue
        originals[cls_name] = cls.start

        def _tracking_start(self, _orig=cls.start):
            live.append(self)
            return _orig(self)

        cls.start = _tracking_start
    try:
        yield
    finally:
        for cls_name, orig in originals.items():
            getattr(_mod, cls_name).start = orig
        for consumer in live:
            try:
                consumer.stop()
            except Exception:
                pass


@pytest.fixture(autouse=True)
def _sandbox_has_its_own_netns():
    """Make the netns guard see a dedicated namespace for the synthetic pids.

    These tests attach with a made-up ``netns_pid``, so ``/proc/<pid>/ns/net``
    does not exist and ``_refuse_host_netns`` would (correctly) refuse. Real
    callers pass a live child that has its own namespace.

    Note this patches ``_netns_inode``, the primitive — NOT the guard. The
    guard stays on the live path in every test here, so deleting it still
    turns ``test_attach_refuses_when_sharing_our_netns`` red instead of
    quietly disabling itself across the suite.
    """
    def fake_inode(target: str) -> int:
        return 1 if target == "/proc/self/ns/net" else 2

    with patch("nazelo.ebpf_egress._netns_inode", side_effect=fake_inode):
        yield


def code_of(prog: str) -> str:
    """The generated program with its comments removed.

    Assert against THIS, never against the raw source. The generator emits its
    reasoning inline (``return 2; /* TC_ACT_SHOT — non-TCP/UDP IPv4 */``), so a
    substring assertion on the raw text is satisfied by the **comment** and
    stays green when the verdict beside it is flipped to allow-all. That was
    not hypothetical: mutating the IPv4 drop, the IPv6 drop and the catch-all
    ``if (!allowed)`` to ``return 0`` each left the whole suite passing.
    """
    out = re.sub(r"/\*.*?\*/", "", prog, flags=re.S)   # /* ... */
    return re.sub(r"//[^\n]*", "", out)                # // ...


def _port_clause(*ports, transport="any"):
    """An any-destination clause for the given ports (legacy egress:<port>)."""
    return EgressClause(
        cidrs=(), ports=tuple(ports), transport=transport,
        any_dest=True, any_port=False,
    )


def _cidr_clause(*cidrs, ports=(), transport="any"):
    """A destination-bound clause; any_port when no ports are given."""
    return EgressClause(
        cidrs=tuple(cidrs), ports=tuple(ports), transport=transport,
        any_dest=False, any_port=not ports,
    )


# ---------------------------------------------------------------------------
# _parse_allowed_ports
# ---------------------------------------------------------------------------


class TestParseAllowedPorts:
    def test_empty_capabilities(self):
        assert _parse_allowed_ports(frozenset()) == []

    def test_no_egress_capabilities(self):
        assert _parse_allowed_ports(frozenset({"exec", "fs:read:/tmp"})) == []

    def test_single_port(self):
        assert _parse_allowed_ports(frozenset({"egress:443"})) == [443]

    def test_multiple_ports_sorted(self):
        caps = frozenset({"egress:443", "egress:80", "egress:8080"})
        assert _parse_allowed_ports(caps) == [80, 443, 8080]

    def test_ignores_inspect(self):
        caps = frozenset({"egress:443", "egress:inspect"})
        assert _parse_allowed_ports(caps) == [443]

    def test_invalid_port_refuses_rather_than_dropping_the_rule(self):
        # Was: `assert _parse_allowed_ports(caps) == [443]` — i.e. the malformed
        # capability was silently dropped and the attach proceeded. Two ways
        # that bites: the operator's intent for the typo'd rule is discarded
        # with no signal, and when the typo is the ONLY egress:<port> the port
        # list comes back empty — which is how a caller spells "bare egress,
        # allow all". "egress:https" therefore bought unrestricted egress.
        # An unenforceable rule is a refusal, never a warning.
        caps = frozenset({"egress:not_a_number", "egress:443"})
        with pytest.raises(ValueError, match="Malformed egress capability"):
            _parse_allowed_ports(caps)

    def test_invalid_port_alone_does_not_degrade_to_allow_all(self):
        with pytest.raises(ValueError, match="Malformed egress capability"):
            _parse_allowed_ports(frozenset({"egress", "egress:https"}))

    def test_egress_without_port(self):
        # "egress" alone (no colon) should not match
        caps = frozenset({"egress"})
        assert _parse_allowed_ports(caps) == []


# ---------------------------------------------------------------------------
# EbpfEgressController construction and availability
# ---------------------------------------------------------------------------


class TestEbpfEgressControllerConstruction:
    def test_constructor(self):
        recorder = NullEvidenceRecorder()
        ctrl = EbpfEgressController(recorder)
        assert ctrl._active == {}
        assert ctrl._attached_interfaces == {}
        assert ctrl._inspectors == {}
        assert ctrl._verifier is recorder

    @patch("nazelo.ebpf_egress.platform.system", return_value="Darwin")
    def test_not_available_on_macos(self, _sys):
        assert EbpfEgressController.is_available() is False

    @patch("nazelo.ebpf_egress.shutil.which", return_value=None)
    @patch("nazelo.ebpf_egress.platform.system", return_value="Linux")
    def test_not_available_without_tools(self, _sys, _which):
        assert EbpfEgressController.is_available() is False

    @patch("nazelo.ebpf_egress.shutil.which", return_value="/usr/sbin/bpftool")
    @patch("nazelo.ebpf_egress.platform.system", return_value="Linux")
    def test_available_with_tools(self, _sys, _which):
        # Availability also requires CAP_SYS_ADMIN — attach() joins a network
        # namespace. See test_failclosed_regressions for the pair.
        with patch.object(
            EbpfEgressController, "_has_namespace_privilege", return_value=True
        ):
            assert EbpfEgressController.is_available() is True


# ---------------------------------------------------------------------------
# EbpfEgressController.detach — idempotent
# ---------------------------------------------------------------------------


class TestEbpfEgressControllerAttach:
    @patch(
        "nazelo.ebpf_egress.EbpfEgressController.unavailable_reason",
        return_value=("ebpf_tooling_missing", "not found: 'bpftool', 'tc'."),
    )
    def test_attach_fails_without_tooling(self, _avail):
        """The refusal carries the machine code and the cause, not one sentence
        for the three different situations that block enforcement."""
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with pytest.raises(RuntimeError, match="ebpf_tooling_missing.*bpftool.*tc"):
            ctrl.attach("sb-1", frozenset({"egress"}), netns_pid=1234)

    @patch(
        "nazelo.ebpf_egress.EbpfEgressController.unavailable_reason",
        return_value=("ebpf_privilege_missing", "that needs CAP_SYS_ADMIN."),
    )
    def test_attach_names_the_privilege_not_the_tooling(self, _avail):
        """Tools installed but no CAP_SYS_ADMIN told the operator to install
        four binaries that were already installed."""
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with pytest.raises(RuntimeError, match="ebpf_privilege_missing.*CAP_SYS_ADMIN"):
            ctrl.attach("sb-1", frozenset({"egress"}), netns_pid=1234)

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_attach_compile_fails(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        mock_run_cmd.side_effect = RuntimeError("clang not found")
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with pytest.raises(RuntimeError, match="eBPF egress attachment failed"):
            ctrl.attach("sb-2", frozenset({"egress"}), netns_pid=5678)


class TestEbpfEgressControllerDetach:
    def test_detach_unknown_sandbox_noop(self):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # Should not raise
        ctrl.detach("nonexistent", netns_pid=1234)
        assert "nonexistent" not in ctrl._active

    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.os.unlink")
    def test_detach_active_sandbox(self, mock_unlink, mock_run_cmd):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl._active["sb-detach"] = 9999
        ctrl.detach("sb-detach", netns_pid=9999)
        assert "sb-detach" not in ctrl._active
        assert mock_run_cmd.call_count >= 1

    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.os.unlink")
    def test_detach_stops_inspector(self, mock_unlink, mock_run_cmd):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl._active["sb-insp"] = 8888
        mock_consumer = MagicMock()
        ctrl._inspectors["sb-insp"] = mock_consumer
        ctrl.detach("sb-insp", netns_pid=8888)
        mock_consumer.stop.assert_called_once()
        assert "sb-insp" not in ctrl._inspectors

    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.os.unlink")
    def test_detach_tolerates_failures(self, mock_unlink, mock_run_cmd):
        """detach should not raise even if tc/unpin commands fail."""
        mock_run_cmd.side_effect = Exception("tc failed")
        mock_unlink.side_effect = OSError("unpin failed")
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl._active["sb-fail"] = 7777
        # Should not raise
        ctrl.detach("sb-fail", netns_pid=7777)
        assert "sb-fail" not in ctrl._active


# ---------------------------------------------------------------------------
# EbpfEgressController.inspect_egress
# ---------------------------------------------------------------------------


class TestInspectEgress:
    def test_noop_without_inspect_capability(self):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # Should not raise, should do nothing
        ctrl.inspect_egress("sb-1", b"data", frozenset({"egress:443"}))

    def test_inspects_with_capability(self):
        recorder = NullEvidenceRecorder()
        ctrl = EbpfEgressController(recorder)
        # With egress:inspect capability, calls _inspect_egress_content
        ctrl.inspect_egress(
            "sb-1", b"harmless data", frozenset({"egress:inspect"})
        )


# ---------------------------------------------------------------------------
# _inspect_egress_content — pattern matching
# ---------------------------------------------------------------------------


class TestInspectEgressContent:
    def test_no_match(self):
        recorder = NullEvidenceRecorder()
        # Normal data should not trigger any patterns
        _inspect_egress_content(b"hello world", "sb-1", recorder)

    def test_aws_key_detected(self):
        events = []

        class TrackingRecorder:
            def record_sandbox_event(self, event, details):
                events.append((event, details))
                return VerificationResult(
                    verified=True,
                    evidence_type=event,
                    details=details,
                    timestamp=datetime.now(),
                )

        recorder = TrackingRecorder()
        # Fake AWS-like key pattern
        data = b"AKIA" + b"A" * 16
        _inspect_egress_content(data, "sb-1", recorder)
        assert any(
            e[0] == "sandbox.network.egress" for e in events
        )

    def test_jwt_detected(self):
        events = []

        class TrackingRecorder:
            def record_sandbox_event(self, event, details):
                events.append((event, details))
                return VerificationResult(
                    verified=True,
                    evidence_type=event,
                    details=details,
                    timestamp=datetime.now(),
                )

        recorder = TrackingRecorder()
        # Fake JWT pattern
        jwt = b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature_here"
        _inspect_egress_content(jwt, "sb-jwt", recorder)
        assert any(
            e[0] == "sandbox.network.egress" for e in events
        )


# ---------------------------------------------------------------------------
# BPF program generation
# ---------------------------------------------------------------------------


class TestBpfProgramGeneration:
    def test_allow_all(self):
        # Legacy bare egress: no clauses AND allow_all_when_empty → pass-through.
        prog = EbpfEgressController._generate_bpf_program(
            [], allow_all_when_empty=True, inspect_enabled=False
        )
        assert "TC_ACT_OK" in prog
        assert "TC_ACT_SHOT" not in prog

    def test_empty_clauses_without_allow_all_drops_everything(self):
        # A non-empty rule set that resolved to zero allow clauses (e.g.
        # no-egress) must drop-all, never allow-all.
        prog = EbpfEgressController._generate_bpf_program(
            [], allow_all_when_empty=False
        )
        assert "allow all" not in prog
        assert "int allowed = 0" in prog
        assert "TC_ACT_SHOT" in prog

    def test_no_egress_preset_drops_all(self):
        # get_preset("no-egress") is a lone deny_all(): resolving it yields
        # zero clauses, which — with an egress-capable profile that supplies
        # rules — must generate a drop-all program, not allow-all.
        from nazelo.network_rules import get_preset, resolve_rules

        clauses = resolve_rules(get_preset("no-egress"))
        assert clauses == []
        prog = EbpfEgressController._generate_bpf_program(
            clauses, allow_all_when_empty=False
        )
        assert "allow all" not in prog
        assert "int allowed = 0" in prog
        # Every parsed TCP/UDP packet hits the fail-closed drop.
        assert "TC_ACT_SHOT — no matching allow clause" in prog

    def test_non_tcp_udp_is_dropped_not_allowed(self):
        # The allow-list is transport-scoped (TCP/UDP + ports). Any other IP
        # protocol — ICMP, SCTP, GRE, ESP — must default-deny (TC_ACT_SHOT),
        # otherwise a drop-all sandbox has a working ICMP-tunnel / C2 channel.
        #
        # Asserted against code_of(prog): this test used to read
        # `assert "non-TCP/UDP IPv4" in prog`, which matched the COMMENT beside
        # the verdict and stayed green when `return 2` was mutated to `return 0`.
        code = code_of(
            EbpfEgressController._generate_bpf_program(
                [_port_clause(443)], inspect_enabled=False
            )
        )
        # Both non-TCP/UDP branches must SHOT (2), and neither may fall through
        # to OK (0). The `else` arms of the L4 dispatch are what we pin here.
        # The L3/L4 dispatch emits exactly three else-arms, in this order:
        #   1. IPv4, not TCP/UDP  -> 2 (SHOT): no ICMP/SCTP/GRE tunnel out
        #   2. IPv6, not TCP/UDP  -> 2 (SHOT): same
        #   3. not IP at all (ARP) -> 0 (OK):  the link must still resolve
        # Pinning the sequence is what makes a flipped verdict fail: `2 -> 0`
        # on either of the first two is precisely the mutation that survived
        # a full green suite when this assertion read `"non-TCP/UDP IPv4" in prog`.
        # The two SHOT arms seal a reason first (record_drop_reason) so the drop
        # is observed; the verdict pinned here is still the SHOT/OK sequence.
        arms = re.findall(
            r"}\s*else\s*{\s*(?:record_drop_reason\([^)]*\);\s*)?return\s+(\d+);",
            code,
        )
        assert arms == ["2", "2", "0"], (
            f"L3/L4 dispatch verdicts are {arms}, expected ['2', '2', '0'] — "
            f"non-TCP/UDP IPv4 and IPv6 must SHOT (a drop-all sandbox would "
            f"otherwise have a working ICMP-tunnel / C2 channel), and only the "
            f"non-IP L2 arm may pass"
        )
        # ICMPv6 keeps only the control types IPv6 needs to function. Note the
        # emitted code tests the numeric nexthdr — `IPPROTO_ICMPV6` appears in
        # this program ONLY inside a comment, so the old
        # `assert "IPPROTO_ICMPV6" in prog` asserted the existence of a comment.
        assert re.search(r"ip6->nexthdr\s*==\s*58", code), "ICMPv6 arm missing"
        assert re.search(
            r"\*icmp6_type\s*==\s*2\s*\|\|\s*\(\*icmp6_type\s*>=\s*133\s*&&"
            r"\s*\*icmp6_type\s*<=\s*137\)\)\s*return\s+0;", code
        ), "ICMPv6 must pass only PMTUD (2) and ND (133-137)"
        assert re.search(
            r"nexthdr\s*==\s*58\)[\s\S]{0,400}?"
            r"(?:record_drop_reason\([^)]*\);\s*)?return\s+2;", code), (
            "every other ICMPv6 type must SHOT (sealing a reason first) — "
            "otherwise echo-request/reply is an exfiltration channel out of a "
            "drop-all sandbox"
        )

    def test_modbus_passes_payload_free_segments_only(self):
        """The one unreadable case that may pass is "there is nothing to read".

        A pure ACK / the handshake carries no Modbus content. Dropping those
        would break every connection to the PLC — which is why the original
        "cannot read byte 7 -> pass" was not simply a bug to invert.
        """
        code = code_of(EbpfEgressController._generate_bpf_program(
            [], l7_inspection=L7InspectionRule(
                protocol="modbus", blocked_functions=(0x05,)),
        ))
        assert re.search(r"payload_len\s*==\s*0\)\s*\n?\s*return\s+0;", code), (
            "a payload-free segment (ACK/handshake) must pass"
        )

    def test_modbus_drops_what_it_cannot_classify(self):
        """Everything else unreadable must SHOT, or splitting the write escapes.

        The classifier has no stream state while Modbus/TCP runs over one, so a
        sender that splits its request across two segments would put the
        function code outside the byte we read. Only a segment carrying exactly
        one well-formed MBAP PDU is classifiable; the rest is dropped.
        """
        code = code_of(EbpfEgressController._generate_bpf_program(
            [], l7_inspection=L7InspectionRule(
                protocol="modbus", blocked_functions=(0x05,)),
        ))
        # too short to hold MBAP + function code
        assert re.search(r"payload_len\s*<\s*8[^;]*\)\s*\n?\s*return\s+2;", code), (
            "a truncated header must SHOT, not pass"
        )
        # not an MBAP PDU boundary (protocol id != 0) -> mid-stream segment
        assert re.search(r"mbap\[2\]\s*!=\s*0\s*\|\|\s*mbap\[3\]\s*!=\s*0\)"
                         r"\s*\n?\s*return\s+2;", code), (
            "a segment that is not a PDU start must SHOT: byte 7 is not its "
            "function code"
        )
        # declared length must match what the segment carries
        assert re.search(r"mbap_len\s*\+\s*6\s*!=\s*payload_len\)"
                         r"\s*\n?\s*return\s+2;", code), (
            "a split or pipelined PDU must SHOT"
        )

    def test_modbus_still_blocks_the_configured_function_code(self):
        code = code_of(EbpfEgressController._generate_bpf_program(
            [], l7_inspection=L7InspectionRule(
                protocol="modbus", blocked_functions=(0x05, 0x06)),
        ))
        for fc in ("0x05", "0x06"):
            assert re.search(rf"\*fc_ptr\s*==\s*{fc}", code), f"FC {fc} not compiled in"
        assert re.search(r"fc_ptr\s*=\s*mbap\s*\+\s*7", code), (
            "the function code is byte 7 of a complete MBAP PDU"
        )

    def test_allow_list_miss_drops(self):
        """The catch-all after the allow-list must SHOT, not fall through."""
        code = code_of(
            EbpfEgressController._generate_bpf_program(
                [_port_clause(443)], inspect_enabled=False
            )
        )
        # The catch-all is `if (!allowed) { <best-effort drop counter>; return 2; }`
        # — the drop-evidence counter lives inside the block but must never gate
        # the SHOT. Assert the block ends in `return 2;`, not `return 0`.
        assert re.search(r"if\s*\(\s*!allowed\s*\)\s*\{.*?return\s+2;.*?\}", code, re.S), (
            "the allow-list catch-all must SHOT (`return 2;`) — mutating it to "
            "`return 0` turned every sandbox into allow-all while the suite "
            "stayed green"
        )
        # And the drop happens regardless of the evidence counter: the counter
        # ops must appear BEFORE the return, never in place of it.
        assert "bpf_map_update_elem(&egress_drops" in code

    def test_port_filter(self):
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(443), _port_clause(80)], inspect_enabled=False
        )
        assert "dport == 443" in prog
        assert "dport == 80" in prog
        assert "TC_ACT_SHOT" in prog

    def test_inspect_enabled(self):
        prog = EbpfEgressController._generate_bpf_program(
            [], allow_all_when_empty=True, inspect_enabled=True
        )
        assert "BPF_MAP_TYPE_RINGBUF" in prog
        assert "bpf_ringbuf_reserve" in prog

    def test_port_filter_with_inspection(self):
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(443)], inspect_enabled=True
        )
        assert "dport == 443" in prog
        assert "BPF_MAP_TYPE_RINGBUF" in prog

    def test_blocked_modbus_only_generates_fc_check(self):
        """Regression: blocked_modbus_functions alone must not short-circuit to allow-all."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="modbus", blocked_functions=(0x05,)
            ),
        )
        assert "dport == 502" in prog or "502" in prog
        assert "TC_ACT_SHOT" in prog

    def test_mqtt_plain_topic_generates_exact_match(self):
        """Plain (non-wildcard) topic generates exact-length + byte checks."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="mqtt", blocked_topics=("test/topic",)
            ),
        )
        assert "dport == 1883" in prog
        assert "TC_ACT_SHOT" in prog
        assert "mqtt_block_events" in prog
        # Exact match uses == for length
        assert "topic_len == 10" in prog

    def test_mqtt_prefix_wildcard_generates_prefix_match(self):
        """Wildcard topic like 'factory/#' generates prefix-length + byte checks."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="mqtt", blocked_topics=("factory/#",)
            ),
        )
        assert "dport == 1883" in prog
        assert "TC_ACT_SHOT" in prog
        # Prefix match uses >= for length
        assert "topic_len >= 8" in prog

    def test_mqtt_wildcard_only_topic_generates_valid_c(self):
        """Regression: '#' or '+' alone must not produce invalid C (empty && RHS)."""
        for wildcard in ("#", "+"):
            prog = EbpfEgressController._generate_bpf_program(
                [],
                l7_inspection=L7InspectionRule(
                    protocol="mqtt", blocked_topics=(wildcard,)
                ),
            )
            assert "dport == 1883" in prog
            assert "TC_ACT_SHOT" in prog
            # Must use the wildcard-only condition, not an empty byte_checks
            assert "wildcard-only" in prog
            # Must NOT contain a dangling '&&' with no RHS
            assert "&& )" not in prog

    def test_mqtt_no_topics_disables_filtering(self):
        """MQTT protocol with empty blocked_topics produces no MQTT filter."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="mqtt", blocked_topics=()
            ),
        )
        assert "mqtt_block_events" not in prog
        assert "dport == 1883" not in prog

    def test_mqtt_oversized_topic_refuses_rather_than_skipping(self):
        """A topic the classifier cannot compare must refuse the whole policy.

        Was: `assert "TC_ACT_SHOT" not in prog or long_topic not in prog` —
        which asserted that the topic is silently dropped (and was trivially
        true either way). Dropping it compiled a filter missing one of the
        operator's topics while attach() returned success and the grant
        evidence claimed the MQTT policy was live: PUBLISH to that topic went
        through. Refusing is the only honest answer.
        """
        long_topic = "a" * 129
        with pytest.raises(ValueError, match="over the MQTT_TOPIC_MAX"):
            EbpfEgressController._generate_bpf_program(
                [],
                l7_inspection=L7InspectionRule(
                    protocol="mqtt", blocked_topics=(long_topic,)
                ),
            )

    def test_mqtt_oversized_topic_refuses_even_beside_a_valid_one(self):
        """The `any()` gate let one short topic vouch for an over-long one."""
        with pytest.raises(ValueError, match="over the MQTT_TOPIC_MAX"):
            EbpfEgressController._generate_bpf_program(
                [],
                l7_inspection=L7InspectionRule(
                    protocol="mqtt", blocked_topics=("usine/arret/#", "a" * 129),
                ),
            )

    def test_mqtt_multiple_topics(self):
        """Multiple topics each get their own condition block."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="mqtt", blocked_topics=("a/b", "c/d/#")
            ),
        )
        assert "dport == 1883" in prog
        # Both topics should appear as comments
        assert 'topic == "a/b"' in prog
        assert 'topic == "c/d/#"' in prog

    def test_fhir_reads_offset_0_not_7(self):
        """FHIR protocol must read HTTP method at TCP offset 0, not MBAP offset 7."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="fhir", port=80, blocked_functions=(0x44, 0x50),
            ),
        )
        # Must use offset 0 (method_ptr = tcp_start), not offset 7
        assert "tcp_start + 7" not in prog
        assert "method_ptr = (__u8 *)tcp_start" in prog
        # Must check both DELETE (0x44) and PUT (0x50)
        assert "0x44" in prog
        assert "0x50" in prog
        assert "TC_ACT_SHOT" in prog

    def test_fhir_filters_on_both_ports_80_and_443(self):
        """FHIR BPF program must filter on both port 80 and 443."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="fhir", port=80, blocked_functions=(0x44, 0x50),
            ),
        )
        assert "dport == 80" in prog
        assert "dport == 443" in prog

    def test_fhir_allows_non_blocked_methods(self):
        """FHIR must not block methods other than DELETE/PUT (e.g. GET=0x47)."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="fhir", port=80, blocked_functions=(0x44, 0x50),
            ),
        )
        # GET (0x47) must not appear as a blocked method
        assert "0x47" not in prog

    def test_fhir_emits_ringbuf_events(self):
        """FHIR blocked methods must emit fhir_block_events (not modbus)."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="fhir", port=80, blocked_functions=(0x44,),
            ),
        )
        assert "fhir_block_events" in prog
        assert "modbus_block_events" not in prog

    def test_custom_still_uses_offset_7(self):
        """Custom protocol must still use MBAP offset 7 (not affected by FHIR fix)."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="custom", port=9999, blocked_functions=(0x05,),
            ),
        )
        assert "tcp_start + 7" in prog
        assert "method_ptr" not in prog


# ---------------------------------------------------------------------------
# _run_cmd
# ---------------------------------------------------------------------------


class TestRunCmd:
    @patch("nazelo.ebpf_egress.subprocess.run")
    def test_success(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        result = EbpfEgressController._run_cmd(["echo", "test"])
        assert result.stdout == "ok"

    @patch("nazelo.ebpf_egress.subprocess.run")
    def test_failure_raises(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1, stdout="", stderr="error"
        )
        with pytest.raises(RuntimeError, match="failed"):
            EbpfEgressController._run_cmd(["false"])


# ---------------------------------------------------------------------------
# _InspectionConsumer — parse_ringbuf_events
# ---------------------------------------------------------------------------


class TestInspectionConsumer:
    def test_parse_empty(self):
        result = _InspectionConsumer._parse_ringbuf_events(b"", 1028, 1024)
        assert result == []

    def test_parse_single_event(self):
        data_size = 1024
        struct_size = data_size + 4
        # Create a fake event: 10 bytes of payload, padded to 1024, + len
        payload = b"helloworld" + b"\x00" * (data_size - 10)
        raw = payload + struct.pack("<I", 10)
        assert len(raw) == struct_size
        result = _InspectionConsumer._parse_ringbuf_events(
            raw, struct_size, data_size
        )
        assert len(result) == 1
        assert result[0] == b"helloworld"

    def test_parse_multiple_events(self):
        data_size = 8
        struct_size = data_size + 4
        e1 = b"AAAABBBB" + struct.pack("<I", 4)
        e2 = b"CCCCDDDD" + struct.pack("<I", 8)
        raw = e1 + e2
        result = _InspectionConsumer._parse_ringbuf_events(
            raw, struct_size, data_size
        )
        assert len(result) == 2
        assert result[0] == b"AAAA"
        assert result[1] == b"CCCCDDDD"

    def test_parse_truncated_event_ignored(self):
        data_size = 1024
        struct_size = data_size + 4
        # Less than one full event
        raw = b"x" * 100
        result = _InspectionConsumer._parse_ringbuf_events(
            raw, struct_size, data_size
        )
        assert result == []

    def test_parse_oversized_len_clamped(self):
        data_size = 8
        struct_size = data_size + 4
        # len field claims 9999 but data_size is only 8
        raw = b"ABCDEFGH" + struct.pack("<I", 9999)
        result = _InspectionConsumer._parse_ringbuf_events(
            raw, struct_size, data_size
        )
        assert len(result) == 1
        assert len(result[0]) == data_size

    def test_parse_zero_len_skipped(self):
        data_size = 8
        struct_size = data_size + 4
        raw = b"\x00" * data_size + struct.pack("<I", 0)
        result = _InspectionConsumer._parse_ringbuf_events(
            raw, struct_size, data_size
        )
        assert result == []

    def test_constructor(self):
        consumer = _InspectionConsumer(
            sandbox_id="sb-ctor",
            netns_pid=100,
            capabilities=frozenset({"egress:inspect"}),
            verifier=NullEvidenceRecorder(),
        )
        assert consumer._sandbox_id == "sb-ctor"
        assert consumer._netns_pid == 100
        assert consumer._thread is None

    def test_start_stop(self):
        consumer = _InspectionConsumer(
            sandbox_id="test-sb",
            netns_pid=1234,
            capabilities=frozenset({"egress:inspect"}),
            verifier=NullEvidenceRecorder(),
        )
        consumer.start()
        assert consumer._thread is not None
        assert consumer._thread.is_alive()
        consumer.stop()
        assert consumer._thread is None


# ---------------------------------------------------------------------------
# Multi-interface attach/detach regression tests
# ---------------------------------------------------------------------------


class TestBlockConsumersNotStartedWhenDeliveryUnavailable:
    """C10: block-event ring buffers cannot be consumed (the kernel refuses the
    map-iteration API the consumers poll), and the grant evidence already reports
    ``block_evidence_available: False``. So attaching a protocol filter must NOT
    start a block consumer (a polling thread + ``bpftool map dump`` subprocess)
    nor pin the block map, until a real reader exists."""

    def test_delivery_flag_is_off_by_default(self):
        import nazelo.ebpf_egress as m
        assert m._BLOCK_EVENT_DELIVERY_SUPPORTED is False, (
            "block-event delivery must stay disabled until a real ring-buffer "
            "reader is implemented and verified end-to-end"
        )

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_modbus_attach_starts_no_consumer_and_pins_no_block_map(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        def side_effect(cmd, **kwargs):
            r = MagicMock(returncode=0, stdout="", stderr="")
            if "ip" in cmd and "link" in cmd:
                r.stdout = "1: lo: <LOOPBACK,UP> ...\n2: eth0: <BROADCAST,UP> ...\n"
            elif "bpftool" in cmd and "show" in cmd:
                # Return map ids so the pin path WOULD run if the gate were on.
                r.stdout = '{"map_ids": [10, 11, 12]}'
            return r

        mock_run_cmd.side_effect = side_effect

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # Modbus with a blocked function code → modbus_fcs is truthy, which is
        # exactly the branch that used to start _ModbusBlockConsumer and pin the
        # modbus_block_events map.
        rule = L7InspectionRule(protocol="modbus", blocked_functions=(0x05,), port=502)
        ctrl.attach(
            "sb-c10", frozenset({"egress"}), netns_pid=1234, l7_inspection=rule,
        )

        # No block consumer was registered/started (transitively: no polling
        # thread, no `bpftool map dump` subprocess).
        assert ctrl._modbus_inspectors == {}, "a modbus block consumer was started"
        for d in (ctrl._mqtt_inspectors, ctrl._s7_inspectors,
                  ctrl._can_inspectors, ctrl._fhir_inspectors):
            assert d == {}

        # No block-event ring buffer was pinned (`bpftool map pin ...`).
        map_pin_calls = [
            c for c in mock_run_cmd.call_args_list
            if list(c[0][0])[:1] == ["bpftool"]
            and "map" in c[0][0] and "pin" in c[0][0]
        ]
        assert map_pin_calls == [], f"a block map was pinned: {map_pin_calls}"


class TestMultiInterfaceAttachDetach:
    """Regression: eBPF must attach to all egress interfaces, not just lo."""

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_attach_targets_non_loopback_interfaces(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """Attach should discover and target eth0 (or similar), not just lo."""
        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "ip" in cmd and "link" in cmd:
                result.stdout = "1: lo: <LOOPBACK,UP> ...\n2: eth0: <BROADCAST,UP> ...\n"
            elif "bpftool" in cmd and "show" in cmd:
                result.stdout = '{"map_ids": []}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl.attach("sb-multi", frozenset({"egress"}), netns_pid=1234)

        # Verify tc commands targeted eth0, not just lo
        tc_calls = [
            c for c in mock_run_cmd.call_args_list
            if any("tc" in str(arg) for arg in c[0][0])
        ]
        tc_devs = []
        for call in tc_calls:
            args = call[0][0]
            for i, arg in enumerate(args):
                if arg == "dev" and i + 1 < len(args):
                    tc_devs.append(args[i + 1])
        assert "eth0" in tc_devs, f"Expected eth0 in tc targets, got {tc_devs}"

    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.os.unlink")
    def test_detach_cleans_all_interfaces(self, mock_unlink, mock_run_cmd):
        """Detach should clean up all interfaces that were attached."""
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl._active["sb-cleanup"] = 5555
        ctrl._attached_interfaces["sb-cleanup"] = ["eth0", "veth1"]
        ctrl.detach("sb-cleanup", netns_pid=5555)

        # Should have tc commands for both interfaces
        tc_calls = [
            c for c in mock_run_cmd.call_args_list
            if any("tc" in str(arg) for arg in c[0][0])
        ]
        tc_devs = []
        for call in tc_calls:
            args = call[0][0]
            for i, arg in enumerate(args):
                if arg == "dev" and i + 1 < len(args):
                    tc_devs.append(args[i + 1])
        assert "eth0" in tc_devs
        assert "veth1" in tc_devs

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_attach_fails_closed_on_discovery_error(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """If interface discovery command fails, attach must fail closed — no lo fallback."""
        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "ip" in cmd and "link" in cmd:
                raise RuntimeError("nsenter failed")
            elif "bpftool" in cmd and "show" in cmd:
                result.stdout = '{"map_ids": []}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with pytest.raises(RuntimeError, match="eBPF egress attachment failed"):
            ctrl.attach("sb-fail-disc", frozenset({"egress"}), netns_pid=1234)
        assert "sb-fail-disc" not in ctrl._active

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_attach_uses_lo_when_positively_discovered_as_sole_interface(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """lo is acceptable when it is the only UP interface found by discovery."""
        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "ip" in cmd and "link" in cmd:
                result.stdout = "1: lo: <LOOPBACK,UP> ...\n"
            elif "bpftool" in cmd and "show" in cmd:
                result.stdout = '{"map_ids": []}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl.attach("sb-lo-only", frozenset({"egress"}), netns_pid=1234)
        assert "sb-lo-only" in ctrl._active
        assert ctrl._attached_interfaces["sb-lo-only"] == ["lo"]


# ---------------------------------------------------------------------------
# BPF program CIDR mask checks and IPv6 filtering
# ---------------------------------------------------------------------------


class TestBpfProgramCidrAndIpv6:
    def test_ipv4_cidr_slash24_uses_mask(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("10.0.1.0/24")])
        # Should use a mask-based check, not individual host expansions
        assert "0xffffff00" in prog.lower()
        # Should NOT contain individual host address checks (no bpf_htonl per-host)
        assert "bpf_htonl" not in prog

    def test_ipv4_cidr_slash16_uses_mask(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("172.16.0.0/16")])
        assert "0xffff0000" in prog.lower()

    def test_ipv4_cidr_slash8_uses_mask(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("10.0.0.0/8")])
        assert "0xff000000" in prog.lower()

    def test_ipv6_allowed_ips_generates_filter(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("2001:db8::/32")])
        # IPv6 destination words are extracted and matched.
        assert "ip6_h->daddr" in prog
        assert "d6_0" in prog
        assert "ETH_P_IPV6" in prog

    def test_ipv4_only_drops_ipv6(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("10.0.0.0/8")])
        # An IPv6 packet matches no clause and falls through to the drop.
        # Both address families are DECLARED whatever the clauses ask for,
        # because the loopback rule reads both — what decides the drop is the
        # absence of a matching clause, not the absence of a variable.
        assert "__u32 daddr = 0" in prog
        assert "int allowed = 0" in prog
        assert "ETH_P_IPV6 && (" not in prog, "no IPv6 clause was asked for"

    def test_ipv6_only_drops_ipv4(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("2001:db8::/32")])
        assert "d6_0" in prog
        assert "int allowed = 0" in prog
        assert "ETH_P_IP && ((daddr & 0x" not in prog.replace(
            "ETH_P_IP && ((daddr & 0xff000000U) == 0x7f000000U)", ""
        ), "no IPv4 clause was asked for beyond the loopback rule"

    def test_mixed_ipv4_ipv6_allows_both(self):
        prog = EbpfEgressController._generate_bpf_program(
            [_cidr_clause("10.0.0.0/8", "2001:db8::/32")]
        )
        # Both destination families are extracted and checked.
        assert "__u32 daddr = 0" in prog
        assert "d6_0" in prog
        assert "ETH_P_IP &&" in prog
        assert "ETH_P_IPV6 &&" in prog


# ---------------------------------------------------------------------------
# CAN BPF program generation
# ---------------------------------------------------------------------------


class TestCanBpfProgramGeneration:
    def test_can_allow_all_when_no_blocked_ids(self):
        prog = EbpfEgressController._generate_can_bpf_program([])
        assert "pass all frames" in prog
        assert "can_block_events" not in prog
        # Program type must match the XDP attach mechanism.
        assert 'SEC("xdp")' in prog
        assert "struct xdp_md" in prog

    def test_can_program_is_xdp_type_to_match_attach(self):
        # Comment 5: the program is attached via `bpftool net attach xdp`, so
        # it must be a BPF_PROG_TYPE_XDP program — never a socket filter.
        prog = EbpfEgressController._generate_can_bpf_program([0x100])
        assert 'SEC("xdp")' in prog
        assert "int nazelo_can_filter(struct xdp_md *ctx)" in prog
        assert "XDP_DROP" in prog
        assert "XDP_PASS" in prog
        # The old socket-filter shape must be gone.
        assert 'SEC("socket")' not in prog
        assert "struct __sk_buff" not in prog
        assert "bpf_skb_load_bytes" not in prog

    def test_can_blocked_id_generates_filter(self):
        prog = EbpfEgressController._generate_can_bpf_program([0x000, 0x1FF])
        assert "0x0" in prog
        assert "0x1ff" in prog
        assert "can_block_events" in prog
        assert "XDP_DROP; /* drop" in prog

    def test_can_blocked_id_uses_eff_mask(self):
        prog = EbpfEgressController._generate_can_bpf_program([0x100])
        assert "CAN_EFF_MASK" in prog

    def test_can_ringbuf_map_defined(self):
        prog = EbpfEgressController._generate_can_bpf_program([0x100])
        assert "BPF_MAP_TYPE_RINGBUF" in prog
        assert "can_block_events" in prog


# ---------------------------------------------------------------------------
# _CANBlockConsumer
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# CAN attach flow — integration-focused tests
# ---------------------------------------------------------------------------


class TestCANAttachFlow:
    """Verify that EbpfEgressController.attach() selects the CAN-specific
    generation/attachment path when protocol='can' with blocked CAN IDs,
    and correctly handles CAN map pinning and _CANBlockConsumer lifecycle."""

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_can_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_can_attach_uses_can_bpf_program(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """CAN mode must invoke _generate_can_bpf_program, not _generate_bpf_program."""
        written_sources = []

        def capture_open(path, mode="r", **kwargs):
            mock_file = MagicMock()
            if mode == "w":
                mock_file.__enter__ = lambda s: s
                mock_file.__exit__ = MagicMock(return_value=False)
                mock_file.write = lambda content: written_sources.append(content)
                return mock_file
            return MagicMock()

        mock_open.side_effect = capture_open

        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "bpftool" in cmd and "show" in cmd:
                result.stdout = '{"map_ids": [42]}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        l7_rule = L7InspectionRule(
            protocol="can",
            blocked_can_ids=(0x100, 0x200),
        )
        ctrl.attach(
            "sb-can-flow",
            # Not "egress:inspect": that capability is refused — its events
            # land in a ring buffer no bpftool-based reader can read. The CAN
            # ID filter under test here does not depend on it.
            frozenset({"egress"}),
            netns_pid=2000,
            inspection_interface="vcan0",
            l7_inspection=l7_rule,
        )

        # The written BPF source must be a CAN socket filter, not a TC classifier
        assert len(written_sources) >= 1
        src = written_sources[0]
        assert "nazelo_can_filter" in src, "Expected CAN filter function, got TC classifier"
        assert "can_block_events" in src
        assert "TC_ACT_OK" not in src
        assert "TC_ACT_SHOT" not in src

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_can_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_can_attach_does_not_run_tc_commands(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """CAN attach must NOT use tc qdisc/filter commands."""
        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "bpftool" in cmd and "show" in cmd:
                result.stdout = '{"map_ids": [42]}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        l7_rule = L7InspectionRule(
            protocol="can",
            blocked_can_ids=(0x100,),
        )
        ctrl.attach(
            "sb-can-no-tc",
            # Not "egress:inspect": that capability is refused — its events
            # land in a ring buffer no bpftool-based reader can read. The CAN
            # ID filter under test here does not depend on it.
            frozenset({"egress"}),
            netns_pid=3000,
            inspection_interface="vcan0",
            l7_inspection=l7_rule,
        )

        # No tc commands should have been issued
        for call in mock_run_cmd.call_args_list:
            cmd_args = call[0][0]
            assert "tc" not in cmd_args, (
                f"CAN attach path must not issue tc commands, got: {cmd_args}"
            )

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_can_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_can_attach_starts_no_consumer_and_pins_no_block_map(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """C10: CAN attach must NOT start _CANBlockConsumer nor pin the
        can_block_events map — block-event delivery is unavailable (the ring
        buffer is unreadable), so the CAN ID filter is enforced in-kernel while
        no polling thread / `bpftool map dump` process is spawned."""
        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "bpftool" in cmd and "show" in cmd:
                result.stdout = '{"map_ids": [99]}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        l7_rule = L7InspectionRule(
            protocol="can",
            blocked_can_ids=(0x100,),
        )
        ctrl.attach(
            "sb-can-pin",
            frozenset({"egress"}),
            netns_pid=4000,
            inspection_interface="vcan0",
            l7_inspection=l7_rule,
        )

        # No CAN block consumer was started.
        assert ctrl._can_inspectors == {}, "a CAN block consumer was started"

        # No block-event ring buffer was pinned.
        pin_calls = [
            c for c in mock_run_cmd.call_args_list
            if "bpftool" in c[0][0] and "map" in c[0][0] and "pin" in c[0][0]
        ]
        assert pin_calls == [], f"a block map was pinned: {pin_calls}"

    @patch("nazelo.ebpf_egress.EbpfEgressController.unavailable_reason", return_value=None)
    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.tempfile.mkdtemp", return_value="/tmp/test_can_ebpf")
    @patch("nazelo.ebpf_egress.shutil.rmtree")
    @patch("builtins.open", create=True)
    def test_can_consumer_not_started_when_map_pinning_fails(
        self, mock_open, mock_rmtree, mock_mkdtemp, mock_run_cmd, _avail
    ):
        """When CAN map pinning fails, _CANBlockConsumer must NOT start."""

        def run_cmd_side_effect(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "bpftool" in cmd and "show" in cmd:
                # Return empty map_ids so CAN map pinning is skipped
                result.stdout = '{"map_ids": []}'
            return result

        mock_run_cmd.side_effect = run_cmd_side_effect

        ctrl = EbpfEgressController(NullEvidenceRecorder())
        l7_rule = L7InspectionRule(
            protocol="can",
            blocked_can_ids=(0x100,),
        )
        ctrl.attach(
            "sb-can-no-pin",
            # Not "egress:inspect": that capability is refused — its events
            # land in a ring buffer no bpftool-based reader can read. The CAN
            # ID filter under test here does not depend on it.
            frozenset({"egress"}),
            netns_pid=5000,
            inspection_interface="vcan0",
            l7_inspection=l7_rule,
        )

        # CAN block consumer must NOT have been started
        assert "sb-can-no-pin" not in ctrl._can_inspectors

    @patch("nazelo.ebpf_egress.EbpfEgressController._run_cmd")
    @patch("nazelo.ebpf_egress.os.unlink")
    def test_can_detach_does_not_use_tc(self, mock_unlink, mock_run_cmd):
        """Detach for CAN-attached sandboxes must not issue tc commands."""
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        ctrl._active["sb-can-detach"] = 6000
        ctrl._attached_interfaces["sb-can-detach"] = ["vcan0"]
        ctrl._can_attached.add("sb-can-detach")

        ctrl.detach("sb-can-detach", netns_pid=6000)

        for call in mock_run_cmd.call_args_list:
            cmd_args = call[0][0]
            assert "tc" not in cmd_args, (
                f"CAN detach must not issue tc commands, got: {cmd_args}"
            )


class TestCANBlockConsumer:
    def test_constructor(self):
        consumer = _CANBlockConsumer(
            sandbox_id="sb-can",
            interface="vcan0",
            verifier=NullEvidenceRecorder(),
        )
        assert consumer._sandbox_id == "sb-can"
        assert consumer._interface == "vcan0"
        assert consumer._thread is None

    def test_start_stop(self):
        consumer = _CANBlockConsumer(
            sandbox_id="sb-can-ss",
            interface="vcan0",
            verifier=NullEvidenceRecorder(),
        )
        consumer.start()
        assert consumer._thread is not None
        assert consumer._thread.is_alive()
        consumer.stop()
        assert consumer._thread is None


# ---------------------------------------------------------------------------
# _FhirBlockConsumer
# ---------------------------------------------------------------------------


class TestFhirBlockConsumer:
    def test_constructor(self):
        consumer = _FhirBlockConsumer(
            sandbox_id="sb-fhir",
            netns_pid=12345,
            interface="eth0",
            verifier=NullEvidenceRecorder(),
        )
        assert consumer._sandbox_id == "sb-fhir"
        assert consumer._netns_pid == 12345
        assert consumer._interface == "eth0"
        assert consumer._thread is None

    def test_start_stop(self):
        consumer = _FhirBlockConsumer(
            sandbox_id="sb-fhir-ss",
            netns_pid=12345,
            interface="eth0",
            verifier=NullEvidenceRecorder(),
        )
        consumer.start()
        assert consumer._thread is not None
        assert consumer._thread.is_alive()
        consumer.stop()
        assert consumer._thread is None

    def test_ringbuf_pin_path(self):
        """FHIR consumer must use fhir_events pin path, not modbus."""
        assert "fhir_events" in _FhirBlockConsumer._RINGBUF_PIN
        assert "modbus" not in _FhirBlockConsumer._RINGBUF_PIN

    @patch("nazelo.ebpf_egress.subprocess.run")
    def test_fhir_blocked_event_emitted(self, mock_run):
        """FHIR consumer must emit sandbox.network.fhir_blocked with method_byte and ascii."""
        # Simulate eBPF ring buffer output: method_byte=0x44 ('D'=DELETE) + 3 pad bytes
        mock_result = MagicMock(returncode=0, stdout=b"\x44\x00\x00\x00")
        mock_run.return_value = mock_result

        verifier = MagicMock()
        consumer = _FhirBlockConsumer(
            sandbox_id="sb-fhir-evt",
            netns_pid=12345,
            interface="eth0",
            verifier=verifier,
        )
        # Run one iteration of the consume loop by starting/stopping quickly
        consumer._stop_event = MagicMock()
        consumer._stop_event.is_set = MagicMock(side_effect=[False, True])
        consumer._stop_event.wait = MagicMock()
        consumer._consume_loop()

        verifier.record_sandbox_event.assert_called_once()
        event_name, event_data = verifier.record_sandbox_event.call_args[0]
        assert event_name == "sandbox.network.fhir_blocked"
        assert event_data["method_byte"] == "0x44"
        assert event_data["ascii"] == "DELETE"
        assert event_data["sandbox_id"] == "sb-fhir-evt"

    @patch("nazelo.ebpf_egress.subprocess.run")
    def test_fhir_blocked_put_event(self, mock_run):
        """FHIR consumer must correctly identify PUT (0x50) method."""
        mock_result = MagicMock(returncode=0, stdout=b"\x50\x00\x00\x00")
        mock_run.return_value = mock_result

        verifier = MagicMock()
        consumer = _FhirBlockConsumer(
            sandbox_id="sb-fhir-put",
            netns_pid=12345,
            interface="eth0",
            verifier=verifier,
        )
        consumer._stop_event = MagicMock()
        consumer._stop_event.is_set = MagicMock(side_effect=[False, True])
        consumer._stop_event.wait = MagicMock()
        consumer._consume_loop()

        event_name, event_data = verifier.record_sandbox_event.call_args[0]
        assert event_name == "sandbox.network.fhir_blocked"
        assert event_data["method_byte"] == "0x50"
        assert event_data["ascii"] == "PUT"

    @patch("nazelo.ebpf_egress.subprocess.run")
    def test_fhir_get_post_not_blocked(self, mock_run):
        """GET (0x47) and POST (first byte 0x50 — same as PUT) pass through BPF;
        only blocked bytes trigger events. Empty ring buffer = no events."""
        mock_result = MagicMock(returncode=0, stdout=b"")
        mock_run.return_value = mock_result

        verifier = MagicMock()
        consumer = _FhirBlockConsumer(
            sandbox_id="sb-fhir-pass",
            netns_pid=12345,
            interface="eth0",
            verifier=verifier,
        )
        consumer._stop_event = MagicMock()
        consumer._stop_event.is_set = MagicMock(side_effect=[False, True])
        consumer._stop_event.wait = MagicMock()
        consumer._consume_loop()

        verifier.record_sandbox_event.assert_not_called()


# ---------------------------------------------------------------------------
# BPF program UDP support
# ---------------------------------------------------------------------------


class TestBpfProgramUdp:
    def test_udp_port_allowed(self):
        """Program with a port clause contains IPPROTO_UDP and udp->dest."""
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(47808)], inspect_enabled=False
        )
        assert "IPPROTO_UDP" in prog
        assert "udp->dest" in prog

    def test_udp_port_blocked(self):
        """Program with a port clause drops packets to non-allowed ports."""
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(502)], inspect_enabled=False
        )
        assert "TC_ACT_SHOT" in prog
        assert "IPPROTO_UDP" in prog

    def test_udp_does_not_include_tcp_start_for_l7(self):
        """UDP packets skip L7 blocks because tcp_start == 0."""
        prog = EbpfEgressController._generate_bpf_program(
            [],
            l7_inspection=L7InspectionRule(
                protocol="modbus", blocked_functions=(0x05,)
            ),
        )
        # The L7 block guards on tcp_start != 0
        assert "tcp_start != 0" in prog or "tcp_start" in prog
        # UDP branch does NOT set tcp_start
        assert "IPPROTO_UDP" in prog

    def test_udp_and_tcp_both_parsed(self):
        """A port clause parses both IPPROTO_TCP and IPPROTO_UDP."""
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(443)], inspect_enabled=False
        )
        assert "IPPROTO_TCP" in prog
        assert "IPPROTO_UDP" in prog

    def test_tcp_only_clause_gates_on_is_tcp(self):
        """A transport=tcp clause enforces the port only for TCP (is_tcp)."""
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(502, transport="tcp")],
        )
        assert "__u8 is_tcp = 0" in prog
        assert "is_tcp = 1" in prog
        # The clause condition is gated on is_tcp for its port.
        assert "is_tcp) allowed = 1" in prog

    def test_any_transport_clause_not_gated_on_is_tcp(self):
        """A transport=any port clause permits its port on both transports."""
        prog = EbpfEgressController._generate_bpf_program(
            [_port_clause(443)],
        )
        # is_tcp is always parsed now, but the clause itself does not restrict
        # on it (transport-any tail is '&& 1').
        assert "(dport == 443) && 1) allowed = 1" in prog



class TestLoopbackIsAllowedInBothDirections:
    """An allow-list of (destination, port) describes outbound connections only.

    The reply to one has the ports swapped and matches no clause, so a naive
    egress filter drops it. On `lo` the far end is the sandbox's own ghost
    simulator — and in an isolated namespace `lo` is the only interface — so a
    dropped reply leaves the agent's connection open and then timing out on a
    SYN-ACK the filter killed: the OT sandbox cannot talk to its own PLC.
    Loopback must be allowed in both directions.
    """

    def test_a_loopback_destination_is_allowed_whatever_the_clauses_say(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("10.0.0.0/8")])
        assert "0x7f000000U" in prog, "IPv4 loopback must be allowed"
        assert "d6_3 == 1" in prog, "IPv6 ::1 must be allowed"

    def test_it_does_not_turn_into_an_allow_all(self):
        prog = EbpfEgressController._generate_bpf_program([_cidr_clause("10.0.0.0/8")])
        assert "int allowed = 0" in prog, "everything else still has to match"
        assert "TC_ACT_SHOT" in prog

    def test_the_l7_filter_still_applies_on_loopback(self):
        """The point that makes this safe to allow.

        Loopback traffic cannot leave the namespace, and the protocol filters
        key on the destination port — so a blocked Modbus function code is
        still blocked on its way to a ghost PLC at 127.0.0.1.
        """
        prog = EbpfEgressController._generate_bpf_program(
            [_cidr_clause("127.0.0.0/8")],
            l7_inspection=L7InspectionRule(protocol="modbus", blocked_functions=(0x05,)),
        )
        loopback_at = prog.index("0x7f000000U")
        modbus_at = prog.index("0x05")
        assert modbus_at > loopback_at, (
            "the function-code check must run after the allow decision, not be "
            "short-circuited by it"
        )


class TestDropEvidence:
    """Enforcer-observed drop evidence (ADR-0005 #2b): a per-destination drop
    counter map, incremented best-effort at the SHOT, read at teardown."""

    def test_drop_counter_map_and_increment_present(self):
        code = code_of(EbpfEgressController._generate_bpf_program(
            [_port_clause(443)], inspect_enabled=False))
        assert "BPF_MAP_TYPE_HASH" in code and "egress_drops" in code
        assert "bpf_map_lookup_elem(&egress_drops" in code
        assert "__sync_fetch_and_add" in code

    def test_read_drop_counts_parses_ipv4_key(self):
        import json as _json
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # v2 drop_key: 192.0.2.123 tcp:443, reason no_allow_clause, count 5.
        # 192.0.2.123 is NON-symmetric (reversed 123.2.0.192) so a byte-order bug
        # can't hide. addr[0]=0xC000027B stored little-endian as 7b 02 00 c0.
        key = ["0x04", "0x06", "0x01", "0x00",   # family, proto=tcp, reason, pad
               "0xbb", "0x01", "0x00", "0x00",   # dport=443 (LE), pad2
               "0x7b", "0x02", "0x00", "0xc0",   # addr[0]
               "0x00", "0x00", "0x00", "0x00",
               "0x00", "0x00", "0x00", "0x00",
               "0x00", "0x00", "0x00", "0x00"]
        fake = _json.dumps([{"key": key, "value": ["0x05", "0x00", "0x00", "0x00",
                                                   "0x00", "0x00", "0x00", "0x00"]}])
        with patch.object(ctrl, "_run_cmd", return_value=MagicMock(stdout=fake)), \
             patch("os.path.exists", return_value=True):
            drops, ok = ctrl._read_drop_counts("/sys/fs/bpf/x_drops")
        assert ok is True
        assert drops == [{
            "family": "ipv4", "dst": "192.0.2.123", "proto": "tcp",
            "dport": 443, "reason": "no_allow_clause", "dropped_packets": 5,
            "dst_ip": "192.0.2.123",
        }]

    def test_read_drop_counts_parses_ipv6_key(self):
        import json as _json
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # v2 now counts IPv6 drops too: fd00::1 (ULA) udp:53, count 3.
        # addr[0]=0xfd000000 (LE 00 00 00 fd), addr[3]=0x00000001 (LE 01 00 00 00).
        key = ["0x06", "0x11", "0x01", "0x00",   # family=6, proto=udp(17), reason, pad
               "0x35", "0x00", "0x00", "0x00",   # dport=53 (LE), pad2
               "0x00", "0x00", "0x00", "0xfd",   # addr[0]
               "0x00", "0x00", "0x00", "0x00",   # addr[1]
               "0x00", "0x00", "0x00", "0x00",   # addr[2]
               "0x01", "0x00", "0x00", "0x00"]   # addr[3]
        fake = _json.dumps([{"key": key, "value": ["0x03", "0x00", "0x00", "0x00",
                                                   "0x00", "0x00", "0x00", "0x00"]}])
        with patch.object(ctrl, "_run_cmd", return_value=MagicMock(stdout=fake)), \
             patch("os.path.exists", return_value=True):
            drops, ok = ctrl._read_drop_counts("/sys/fs/bpf/x_drops")
        assert ok is True
        assert drops == [{
            "family": "ipv6", "dst": "fd00::1", "proto": "udp",
            "dport": 53, "reason": "no_allow_clause", "dropped_packets": 3,
        }]

    def test_read_drop_counts_missing_map_is_empty(self):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with patch("os.path.exists", return_value=False):
            assert ctrl._read_drop_counts("/nope") == ([], False)

    def test_fail_closed_shots_seal_a_reason_not_a_silent_drop(self):
        # A packet SHOT during header parsing — before a destination is read —
        # must still be observed. Otherwise a non-TCP/UDP or IPv6 extension-header
        # packet is blocked while the attestation shows no evidence of it, and
        # Trust stays green over a channel it never watched. Each early SHOT calls
        # record_drop_reason with its own reason code.
        code = code_of(EbpfEgressController._generate_bpf_program(
            [_cidr_clause("2001:db8::/32", ports=(443,), transport="tcp")],
            inspect_enabled=False))
        assert "void record_drop_reason(" in code
        # non-TCP/UDP IPv4 (reason 2), IPv6 ext-header / non-TCP-UDP (reason 3),
        # blocked ICMPv6 (reason 4) each record before the SHOT.
        assert re.search(r"record_drop_reason\(4, 2\)\s*;\s*return 2;", code)
        assert re.search(r"record_drop_reason\(6, 3\)\s*;\s*return 2;", code)
        assert re.search(r"record_drop_reason\(6, 4\)\s*;\s*return 2;", code)

    def test_read_drop_counts_names_the_fail_closed_reasons(self):
        import json as _json
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # A reason-only drop: family=6, reason=3 (unsupported IPv6 ext-header),
        # destination/port never parsed (all zero) — the REASON is the signal.
        key = ["0x06", "0x00", "0x03", "0x00",   # family=6, proto=0, reason=3, pad
               "0x00", "0x00", "0x00", "0x00",   # dport=0, pad2
               "0x00", "0x00", "0x00", "0x00",   # addr[0]
               "0x00", "0x00", "0x00", "0x00",
               "0x00", "0x00", "0x00", "0x00",
               "0x00", "0x00", "0x00", "0x00"]
        fake = _json.dumps([{"key": key, "value": ["0x07", "0x00", "0x00", "0x00",
                                                   "0x00", "0x00", "0x00", "0x00"]}])
        with patch.object(ctrl, "_run_cmd", return_value=MagicMock(stdout=fake)), \
             patch("os.path.exists", return_value=True):
            drops, ok = ctrl._read_drop_counts("/sys/fs/bpf/x_drops")
        assert ok is True
        assert drops[0]["reason"] == "unsupported_ipv6_extension_header"
        assert drops[0]["dropped_packets"] == 7

    def test_read_protocol_blocks_parses_modbus_fc(self):
        import json as _json
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        # proto_block_key {kind=1 (modbus), code=0x05 (write-single-coil), pad};
        # value = 2 blocked ops.
        key = ["0x01", "0x05", "0x00", "0x00"]
        fake = _json.dumps([{"key": key, "value": ["0x02", "0x00", "0x00", "0x00",
                                                   "0x00", "0x00", "0x00", "0x00"]}])
        with patch.object(ctrl, "_run_cmd", return_value=MagicMock(stdout=fake)), \
             patch("os.path.exists", return_value=True):
            blocks, ok = ctrl._read_protocol_blocks("/sys/fs/bpf/x_pb")
        assert ok is True
        assert blocks == [{
            "protocol": "modbus", "function_code": 5,
            "reason": "forbidden_operation", "blocked_ops": 2,
        }]

    def test_read_protocol_blocks_missing_map_is_empty(self):
        ctrl = EbpfEgressController(NullEvidenceRecorder())
        with patch("os.path.exists", return_value=False):
            assert ctrl._read_protocol_blocks("/nope") == ([], False)

    def test_modbus_program_seals_a_protocol_block_counter(self):
        code = code_of(EbpfEgressController._generate_bpf_program(
            [], inspect_enabled=True,
            l7_inspection=L7InspectionRule(protocol="modbus", blocked_functions=(0x05,))))
        assert "protocol_blocks SEC" in code
        assert "record_proto_block(1, *fc_ptr)" in code
