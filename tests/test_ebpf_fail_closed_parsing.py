"""What the egress program cannot read, it drops; a tightening that did not
take is said, not assumed.

The audit found three ways past the filter. In the generated classifier a
truncated TCP or UDP header, a truncated IP header and ``ihl < 5`` all returned
``0`` — ``TC_ACT_OK`` — so a raw socket reached any address without the
allow-list being consulted; and IPv4 fragments were judged on "transport
headers" that, after the first fragment, are payload the sender chose. And a
JAQ tightening whose running filter's pref/handle could not be read issued a
``tc filter replace`` with defaults, which adds a filter beside the old one
instead of replacing it, and reported success.

The kernel-side proof is in tests/integration/test_workload_privileges_and_raw_egress.py
(root, CI); these hold the generated source and the reconfigure logic.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from nazelo.ebpf_egress import EbpfEgressController
from nazelo.network_rules import NetworkRule, resolve_rules


class _Rec:
    def __init__(self):
        self.events = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True


def _program() -> str:
    clauses = resolve_rules((NetworkRule.allow_cidr("192.0.2.1/32", ports=[443]),))
    return EbpfEgressController(_Rec())._generate_bpf_program(
        clauses, allow_all_when_empty=False, inspect_enabled=False, l7_inspection=None)


def _parse_section(src: str) -> str:
    start = src.index("bpf_skb_pull_data")
    return src[start:src.index("allowed = ", start)]


def test_no_header_check_lets_a_packet_through():
    parse = _parse_section(_program())
    checks = [line for line in parse.splitlines() if "> data_end" in line]
    assert len(checks) >= 7          # eth, ip, tcp, udp, ip6, tcp6, udp6, icmp6
    # Every bounds check on a header ends in a drop, never TC_ACT_OK.
    for line in checks:
        assert "return 2" in line and "return 0" not in line, line
    assert "if (ihl < 5) { record_drop_reason(4, 5); return 2; }" in parse


def test_ipv4_fragments_are_dropped():
    parse = _parse_section(_program())
    assert "ip->frag_off & bpf_htons(0x3FFF)" in parse
    frag = parse[parse.index("frag_off"):]
    assert frag[:frag.index("}")].rstrip().endswith("return 2;")


def test_headers_are_pulled_before_they_are_read():
    src = _program()
    assert src.index("bpf_skb_pull_data") < src.index("void *data_end")


def test_the_new_drop_reason_reads_back():
    ctl = EbpfEgressController(_Rec())
    key = [4, 6, 5, 0, 0, 0, 0, 0] + [0] * 16
    rows = [{"key": [hex(b) for b in key], "value": ["0x3"] + ["0x0"] * 7}]
    ctl._run_cmd = lambda argv, **k: SimpleNamespace(stdout=json.dumps(rows))
    import os
    real_exists = os.path.exists
    os.path.exists = lambda p: True
    try:
        drops, ok = ctl._read_drop_counts("/sys/fs/bpf/x")
    finally:
        os.path.exists = real_exists
    assert ok and drops[0]["reason"] == "truncated_or_fragmented"


# --- JAQ tightening ------------------------------------------------------------


def _controller(tc_show: str, *, prog_id: int = 77):
    rec = _Rec()
    ctl = EbpfEgressController(rec)
    sid = "sbx00001"
    ctl._active[sid] = object()
    ctl._attached_interfaces[sid] = ["zv0000aap"]
    ctl._attached_hook[sid] = "egress"
    calls: list[list[str]] = []

    def run(argv, **_k):
        calls.append(list(argv))
        if argv[:4] == ["bpftool", "prog", "show", "pinned"]:
            return SimpleNamespace(stdout=json.dumps({"id": prog_id}))
        if "show" in argv and "filter" in argv:
            return SimpleNamespace(stdout=tc_show(calls) if callable(tc_show) else tc_show)
        return SimpleNamespace(stdout="")

    ctl._run_cmd = run
    return ctl, sid, rec, calls


def _tc_line(pref, handle, prog_id):
    return (f"filter protocol all pref {pref} bpf chain 0 handle {handle} "
            f"nazelo_egress direct-action not_in_hw id {prog_id} tag ab jited\n")


def test_a_filter_whose_ref_cannot_be_read_is_tightened_ahead_not_beside():
    # The first `tc filter show` (pref/handle) reads nothing; after the add,
    # the new program answers first.
    def show(calls):
        added = any("add" in c for c in calls)
        return _tc_line(1, "0x1", 77) + _tc_line(49152, "0x1", 12) if added else ""

    ctl, sid, rec, calls = _controller(show)
    ctl.reconfigure(sid, 4242, (NetworkRule.allow_cidr("192.0.2.1/32", ports=[443]),))
    tc = [c for c in calls if "tc" in c and ("add" in c or "replace" in c)]
    assert tc and "add" in tc[0] and tc[0][tc[0].index("pref") + 1] == "1"
    assert "replace" not in tc[0]
    assert rec.events[-1][0] == "sandbox.network.reconfigured"


def test_a_replace_that_did_not_take_raises_and_is_sealed():
    # The hook still runs the old program (12) first after the replace.
    ctl, sid, rec, _calls = _controller(_tc_line(49152, "0x1", 12))
    with pytest.raises(RuntimeError, match="NOT in force"):
        ctl.reconfigure(sid, 4242, (NetworkRule.allow_cidr("192.0.2.1/32", ports=[443]),))
    assert rec.events[-1][0] == "sandbox.network.reconfigure_failed"
