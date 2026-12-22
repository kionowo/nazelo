"""Which tc hook the egress filter goes on, and why address resolution passes.

Two facts the classifier had wrong wherever it sat on a real Ethernet link.
Both were invisible on loopback, which is where every earlier tier ran.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from nazelo.ebpf_egress import EbpfEgressController
from nazelo.l7_integration import proxy_egress_rules
from nazelo.network_rules import NetworkRule, resolve_rules
from nazelo.protocols import NullEvidenceRecorder


def _program(rules=(), l7=None) -> str:
    c = EbpfEgressController(NullEvidenceRecorder())
    return c._generate_bpf_program(
        resolve_rules(tuple(rules)),
        allow_all_when_empty=False,
        inspect_enabled=False,
        l7_inspection=l7,
    )


def test_address_resolution_is_allowed():
    """Without it the first frame a sandbox sends on an Ethernet link is
    dropped, it never learns its gateway's MAC, and nothing leaves at all —
    including what the allow-list permits."""
    src = _program([NetworkRule.allow_cidr("192.168.100.1/32", ports=[502])])
    assert "ETH_P_ARP" in src


def test_address_resolution_is_allowed_under_a_deny_all_list():
    """The empty allow-list is the strictest policy, and the one where a
    silently dropped ARP is easiest to mistake for correct behaviour."""
    assert "ETH_P_ARP" in _program([])


@pytest.mark.skipif(shutil.which("clang") is None, reason="needs clang")
def test_the_generated_program_still_compiles():
    """The allow clause is C. A test that only greps the source would pass on
    something clang refuses, and the refusal would surface at attach time on a
    customer's machine."""
    src = _program(proxy_egress_rules("192.168.100.1", 502))
    with tempfile.TemporaryDirectory() as d:
        c_file = Path(d) / "egress.c"
        c_file.write_text(src, encoding="utf-8")
        cmd = ["clang", "-O2", "-g", "-target", "bpf"]
        inc = f"/usr/include/{platform.machine()}-linux-gnu"
        if Path(inc).is_dir():
            cmd.append(f"-I{inc}")
        cmd += ["-c", str(c_file), "-o", str(Path(d) / "egress.o")]
        done = subprocess.run(cmd, capture_output=True)
    assert done.returncode == 0, done.stderr.decode()[:2000]


class _FakeRun:
    """Records the commands attach() would run, and answers the ones it reads."""

    def __init__(self, link_show: str):
        self.commands: list[list[str]] = []
        self._link_show = link_show

    def __call__(self, cmd, *a, **kw):
        self.commands.append(list(cmd))
        out = self._link_show if "link" in cmd else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")


_TAP_SHOW = "2: tap-ot-x: <BROADCAST> mtu 1500\n    tun type tap pi off persist on\n"
_BRIDGE_SHOW = "3: br-ot-x: <BROADCAST> mtu 1500\n    bridge forward_delay 1500\n"


def test_a_tap_is_refused_when_it_is_not_one(monkeypatch):
    """The claim decides which direction is filtered. Wrong, every outbound
    packet leaves unfiltered while the replies are dropped — which looks like a
    broken network, so nobody goes looking for a missing filter."""
    c = EbpfEgressController(NullEvidenceRecorder())
    monkeypatch.setattr(c, "_run_cmd", _FakeRun(_BRIDGE_SHOW))
    with pytest.raises(RuntimeError, match="declared a tap"):
        c._refuse_if_not_a_tap(1234, "br-ot-x", "sbx")


def test_a_real_tap_is_accepted(monkeypatch):
    c = EbpfEgressController(NullEvidenceRecorder())
    monkeypatch.setattr(c, "_run_cmd", _FakeRun(_TAP_SHOW))
    c._refuse_if_not_a_tap(1234, "tap-ot-x", "sbx")  # must not raise


def test_an_unreadable_interface_is_refused(monkeypatch):
    """Fail closed: not knowing the kind is not a reason to guess a direction."""
    def _boom(cmd, *a, **kw):
        raise OSError("no such device")

    c = EbpfEgressController(NullEvidenceRecorder())
    monkeypatch.setattr(c, "_run_cmd", _boom)
    with pytest.raises(RuntimeError, match="Cannot read the kind"):
        c._refuse_if_not_a_tap(1234, "tap-ot-x", "sbx")


# The host-namespace guard accepts an interface only when it is demonstrably
# this sandbox's alone, which it proves from the name. So the pair here has to
# be a real one: id prefix inside the interface name, and a live pid whose
# /proc entry exists.
SANDBOX_ID = "abcdef1234567890"
TAP = "tap-ot-abcdef12"


def _attach_commands(monkeypatch, *, is_tap: bool, link_show: str) -> list[list[str]]:
    """Run attach() with every external command recorded instead of run."""
    import os

    recorder = _FakeRun(link_show)
    c = EbpfEgressController(NullEvidenceRecorder())
    monkeypatch.setattr(EbpfEgressController, "unavailable_reason", staticmethod(lambda: None))
    monkeypatch.setattr(c, "_run_cmd", recorder)
    c.attach(
        SANDBOX_ID, frozenset({"egress"}), netns_pid=os.getpid(),
        network_rules=tuple(proxy_egress_rules("192.168.100.1", 502)),
        inspection_interface=TAP,
        inspection_interface_is_tap=is_tap,
    )
    return recorder.commands


def _tc_filter_add(commands):
    for cmd in commands:
        if "tc" in cmd and "filter" in cmd and "add" in cmd:
            return cmd
    raise AssertionError(f"no tc filter add was issued: {commands}")


def test_a_tap_is_filtered_on_ingress(monkeypatch):
    """The sandbox is the far side of a tap: a frame it sends is written into
    the tap by the VMM and the kernel sees it ARRIVE. Filtering the tap's
    egress instead polices what the host sends TO the sandbox — every outbound
    packet leaves unfiltered, and the replies are dropped because their ports
    are swapped and match no clause."""
    cmd = _tc_filter_add(_attach_commands(monkeypatch, is_tap=True, link_show=_TAP_SHOW))
    assert "ingress" in cmd, cmd
    assert "egress" not in cmd, cmd


def test_an_ordinary_interface_is_filtered_on_egress(monkeypatch):
    """Inside the sandbox's own namespace the outbound direction is egress,
    and that must not change."""
    cmd = _tc_filter_add(
        _attach_commands(monkeypatch, is_tap=False, link_show=_BRIDGE_SHOW)
    )
    assert "egress" in cmd, cmd


def test_detach_removes_the_filter_from_the_hook_it_used(monkeypatch):
    """A filter looked for on the wrong hook is silently 'already gone', and
    the real one stays attached to an interface the sandbox no longer owns."""
    import os

    recorder = _FakeRun(_TAP_SHOW)
    c = EbpfEgressController(NullEvidenceRecorder())
    monkeypatch.setattr(EbpfEgressController, "unavailable_reason", staticmethod(lambda: None))
    monkeypatch.setattr(c, "_run_cmd", recorder)
    c.attach(
        SANDBOX_ID, frozenset({"egress"}), netns_pid=os.getpid(),
        network_rules=tuple(proxy_egress_rules("192.168.100.1", 502)),
        inspection_interface=TAP, inspection_interface_is_tap=True,
    )
    recorder.commands.clear()
    c.detach(SANDBOX_ID, netns_pid=os.getpid())
    dels = [c_ for c_ in recorder.commands
            if "tc" in c_ and "filter" in c_ and "del" in c_]
    assert dels, recorder.commands
    assert all("ingress" in c_ for c_ in dels), dels
