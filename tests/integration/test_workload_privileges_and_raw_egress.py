"""A dev or ci workload holds no capability, is not root, and a packet the
egress program cannot read does not leave. Root and a real kernel: CI's netns
job.

Findings of the pre-launch audit, proven here against the kernel because a
mock would only prove a command line was built:

* The ``dev`` (TL1) and ``ci`` (TL2) presets run as root, and bwrap run by
  root keeps every capability for the workload unless told otherwise. So the
  workload held CAP_NET_ADMIN in the very namespace its egress filter sits
  in — ``tc filter del`` would remove it — and CAP_NET_RAW to forge packets.
* With no capability it was still uid 0, and uid 0 OWNS every root-owned file
  the sandbox can see: it read a 0600 file of root's, and every file it wrote
  in the user's workspace was root's. It now runs as the invoking user, in a
  user namespace of its own.
* The classifier returned ``TC_ACT_OK`` for a header it could not read: a raw
  IPv4 packet whose TCP header was cut short reached an address the
  allow-list never named. IPv4 fragments were judged on bytes that, after the
  first fragment, are payload.

And a JAQ tightening is read back from the hook once it is applied.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid

import pytest

from nazelo import backends
from nazelo.backends import (
    TrustLevel1Backend,
    TrustLevel2Backend,
    start_network_anchor,
    stop_network_anchor,
    workload_identity,
)
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.network_rules import NetworkRule
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, issue_token, new_execution_profile

_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip", "unshare", "iptables", "bwrap",
          "setpriv")
_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
_WHY += [f"{t} missing" for t in _TOOLS if shutil.which(t) is None]
if _WHY and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError("privilege/raw-egress coverage demanded here but: " + "; ".join(_WHY))
pytestmark = pytest.mark.skipif(bool(_WHY), reason="; ".join(_WHY) or "ok")

#: Never allowed by any rule below (TEST-NET-2).
_FORBIDDEN = "198.51.100.7"
#: The one destination the filter allows (TEST-NET-1).
_ALLOWED = "192.0.2.1"

_PRESETS = [
    pytest.param(SandboxProfile.for_dev, TrustLevel1Backend, id="dev-TL1"),
    pytest.param(SandboxProfile.for_ci, TrustLevel2Backend, id="ci-TL2"),
]


class _Rec:
    def record_sandbox_event(self, event, details):
        return True


def _backend(preset, backend_cls, workspace, **profile_changes):
    profile = new_execution_profile(preset(owner="identity-test"))
    if profile_changes:
        profile = dataclasses.replace(profile, **profile_changes)
    rec = _Rec()
    return backend_cls(workspace_path=workspace, profile=profile,
                       token=issue_token(profile),
                       egress_controller=EbpfEgressController(rec),
                       evidence_recorder=rec)


def _lines(stdout: str) -> dict:
    return dict(line.split(None, 1) for line in stdout.splitlines() if line.strip())


# Read with capget/prctl, not /proc: TL1 mounts no /proc.
_STATUS = (
    "import ctypes, socket\n"
    "libc = ctypes.CDLL(None, use_errno=True)\n"
    "hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)\n"
    "data = (ctypes.c_uint32 * 6)()\n"
    "assert libc.capget(hdr, data) == 0\n"
    "eff = data[0] | data[3] << 32; prm = data[1] | data[4] << 32\n"
    "inh = data[2] | data[5] << 32\n"
    "amb = sum(1 for c in range(64) if libc.prctl(47, 1, c, 0, 0) == 1)\n"
    "bnd = sum(1 for c in range(64) if libc.prctl(23, c, 0, 0, 0) == 1)\n"
    "print('CapEff', eff); print('CapPrm', prm); print('CapInh', inh)\n"
    "print('CapAmb', amb); print('CapBnd', bnd)\n"
    "print('NoNewPrivs', libc.prctl(39, 0, 0, 0, 0))\n"
    "try:\n"
    "    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
    "    print('raw', 'opened')\n"
    "except OSError as e:\n"
    "    print('raw', 'refused')\n"
)


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_a_preset_workload_has_no_capability(preset, backend_cls, workspace):
    result = _backend(preset, backend_cls, workspace).execute(
        ExecutionRequest(command=["python3", "-c", _STATUS], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["CapEff"] == "0" and seen["CapPrm"] == "0", seen
    assert seen["CapInh"] == "0" and seen["CapAmb"] == "0", seen
    # The bounding set is empty too now: bwrap, creating the workload's user
    # namespace as if installed set-uid, drops it. no_new_privs stays — an
    # execve, even of a set-uid binary, hands nothing back.
    assert seen["CapBnd"] == "0", seen
    assert seen["NoNewPrivs"] == "1", seen
    assert seen["raw"] == "refused", seen


# --- who the workload is -----------------------------------------------------------

# Writes a file, tries root's, then waits — so the host can read what the
# kernel says about it in /proc — until the host says done.
_WHO = (
    "import os, sys, time\n"
    "open('written-by-workload', 'w').write('x')\n"
    "try:\n"
    "    open('root-secret').read(); print('root-secret read')\n"
    "except OSError as e:\n"
    "    print('root-secret refused-%d' % e.errno)\n"
    "print('ids', os.getuid(), os.getgid(), os.getgroups())\n"
    "open('ready', 'w').close()\n"
    "end = time.time() + 30\n"
    "while not os.path.exists('done') and time.time() < end:\n"
    "    time.sleep(0.05)\n"
)


def _workload_pid(marker: str) -> int | None:
    """The workload's python, found from the host by the marker on its
    command line (bwrap's carries it too; its comm is bwrap)."""
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm", encoding="utf-8") as f:
                comm = f.read().strip()
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if comm.startswith("python") and marker.encode() in argv:
            return int(entry)
    return None


def _id_map(pid: int, which: str) -> set:
    with open(f"/proc/{pid}/{which}", encoding="utf-8") as f:
        return {tuple(int(x) for x in line.split()) for line in f if line.strip()}


def _status(pid: int) -> dict:
    with open(f"/proc/{pid}/status", encoding="utf-8") as f:
        return {k: v.strip() for k, _, v in (line.partition(":") for line in f)}


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_the_workload_is_the_invoking_user_in_its_own_user_namespace(
        preset, backend_cls, workspace):
    ident = workload_identity()
    assert ident is not None
    if os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
        # CI runs these under sudo: the default path, the invoking user.
        assert ident.source == "sudo" and ident.uid != 0, ident
    # Root's, 0600, in a path the sandbox mounts: uid 0 read it before.
    secret = workspace / "root-secret"
    secret.write_text("root only\n", encoding="utf-8")
    os.chown(secret, 0, 0)
    secret.chmod(0o600)

    marker = f"nazelo-who-{uuid.uuid4().hex}"
    out: dict = {}
    run = threading.Thread(target=lambda: out.setdefault("result", _backend(
        preset, backend_cls, workspace).execute(ExecutionRequest(
            command=["python3", "-c", _WHO, marker], timeout=90))))
    run.start()
    try:
        deadline = time.monotonic() + 60
        while not (workspace / "ready").exists() and run.is_alive() \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        pid = _workload_pid(marker)
        assert pid is not None, "the workload's process was not found from the host"
        uid_map, gid_map = _id_map(pid, "uid_map"), _id_map(pid, "gid_map")
        status = _status(pid)
    finally:
        (workspace / "done").touch()
        run.join(90)
    result = out["result"]
    assert result.exit_code == 0, result.stderr

    # (a) Not the host's identity map (0 0 4294967295): the invoking user's
    # uid, mapped to itself, and at most root of the namespace mapped to
    # nobody (bwrap's, for /dev/pts). Nothing maps to the host's uid 0.
    assert (ident.uid, ident.uid, 1) in uid_map, uid_map
    assert (ident.gid, ident.gid, 1) in gid_map, gid_map
    assert all(outside in (ident.uid, backends.NOBODY_ID) for _, outside, _ in uid_map), uid_map
    assert all(outside in (ident.gid, backends.NOBODY_ID) for _, outside, _ in gid_map), gid_map
    # The kernel's view from the host: that user, no group of root's.
    assert status["Uid"].split() == [str(ident.uid)] * 4, status["Uid"]
    assert status["Gid"].split() == [str(ident.gid)] * 4, status["Gid"]
    assert status["Groups"] == "", status["Groups"]
    # (d) No capability in any set, the bounding set included; no_new_privs.
    for name in ("CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"):
        assert int(status[name], 16) == 0, (name, status[name])
    assert status["NoNewPrivs"] == "1", status["NoNewPrivs"]

    seen = _lines(result.stdout)
    # (b) What it wrote is the invoking user's on the host.
    written = (workspace / "written-by-workload").stat()
    assert (written.st_uid, written.st_gid) == (ident.uid, ident.gid), written
    # (c) Root's 0600 file is visible and refused: 13 is EACCES.
    assert seen["root-secret"] == "refused-13", seen
    assert seen["ids"] == f"{ident.uid} {ident.gid} []", seen


# (e) The egress filter still decides, for this user: an allowed name opens,
# an address no rule names does not.
_EGRESS = (
    "import socket\n"
    "for host in ('github.com', '1.1.1.1'):\n"
    "    try:\n"
    "        socket.create_connection((host, 443), timeout=8).close()\n"
    "        print(host, 'open')\n"
    "    except OSError as e:\n"
    "        print(host, 'blocked')\n"
)


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_egress_is_still_decided_by_the_filter(preset, backend_cls, workspace):
    result = _backend(preset, backend_cls, workspace).execute(
        ExecutionRequest(command=["python3", "-c", _EGRESS], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["github.com"] == "open", (seen, result.stderr)
    assert seen["1.1.1.1"] == "blocked", (seen, result.stderr)


# (g) TL2's cgroup limits hold for the workload's user: the limits are root's
# to set, and the workload, no longer root, cannot touch them.
# Tasks until the kernel says no: pids.max is the cgroup's ceiling on them.
# (A memory ceiling is not what this measures: a runner with swap pages a
# big allocation out instead of failing it.)
_TASKS = (
    "import threading\n"
    "hold = threading.Event(); n = 0\n"
    "try:\n"
    "    while n < 5000:\n"
    "        threading.Thread(target=hold.wait, daemon=True).start(); n += 1\n"
    "except RuntimeError:\n"
    "    pass\n"
    "print('threads', n)\n"
    "hold.set()\n"
)


def test_tl2_cgroup_limits_still_hold(workspace):
    memory = 256 * 1024 * 1024
    result = _backend(SandboxProfile.for_ci, TrustLevel2Backend, workspace,
                      memory_max_bytes=memory).execute(
        ExecutionRequest(command=["python3", "-c", _TASKS], timeout=90))
    assert result.exit_code == 0, result.stderr
    limits = result.runtime_config["limits"]       # read back from the kernel
    assert limits["memory_bytes"] == memory, limits
    started = int(_lines(result.stdout)["threads"])
    # The workload's main thread, the gate's shell gone by exec, bwrap's pid 1:
    # a few tasks of the ceiling are not threads of its own.
    assert limits["pids"] - 16 <= started < limits["pids"] < 5000, (started, limits)


# --- a low port without a capability ------------------------------------------

_PORT_START = "/proc/sys/net/ipv4/ip_unprivileged_port_start"

# Binds the port a Ghost PLC listens on (Modbus, 502) and says what it holds.
_BIND_LOW = (
    "import ctypes, os, socket\n"
    "libc = ctypes.CDLL(None, use_errno=True)\n"
    "hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)\n"
    "data = (ctypes.c_uint32 * 6)()\n"
    "assert libc.capget(hdr, data) == 0\n"
    "print('CapEff', data[0] | data[3] << 32)\n"
    "print('uid', os.getuid())\n"
    "s = socket.socket()\n"
    "s.bind(('127.0.0.1', 502)); s.listen(1)\n"
    "print('bound', s.getsockname()[1])\n"
)


def _host_port_start() -> str:
    with open(_PORT_START, encoding="utf-8") as f:
        return f.read().strip()


@pytest.mark.parametrize("preset, backend_cls", _PRESETS)
def test_a_capless_workload_binds_a_low_port_in_its_own_namespace(preset, backend_cls,
                                                                 workspace):
    """The workload holds no capability, so no CAP_NET_BIND_SERVICE, and is not
    even root now: a Ghost PLC in its namespace could not listen on 502
    (errno 13). The anchor sets ip_unprivileged_port_start to 0 in the
    sandbox's namespace - and only there: the host's value is the one it had.
    The setting is the network namespace's, whoever binds in it."""
    host_before = _host_port_start()
    result = _backend(preset, backend_cls, workspace).execute(
        ExecutionRequest(command=["python3", "-c", _BIND_LOW], timeout=60))
    assert result.exit_code == 0, result.stderr
    seen = _lines(result.stdout)
    assert seen["CapEff"] == "0", seen     # no capability was handed back for it
    assert seen["uid"] == str(workload_identity().uid) != "0", seen
    assert seen["bound"] == "502", seen
    assert _host_port_start() == host_before


@pytest.mark.parametrize("connected", [True, False], ids=["connected", "loopback-only"])
def test_the_low_port_setting_is_the_namespace_s_not_the_host_s(connected):
    host_before = _host_port_start()
    name, pid = start_network_anchor(uuid.uuid4().hex, connected=connected)
    try:
        inside = subprocess.run(["nsenter", f"--net=/proc/{pid}/ns/net", "--",
                                 "cat", _PORT_START],
                                capture_output=True, text=True, timeout=30, check=True)
        assert inside.stdout.strip() == "0"
        assert _host_port_start() == host_before
    finally:
        stop_network_anchor(name)
    assert _host_port_start() == host_before


# --- malformed packets ---------------------------------------------------------


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _ipv4(dst: str, proto: int, payload: bytes, *, frag_off: int = 0) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, frag_off,
                         64, proto, 0, socket.inet_aton("10.83.255.254"),
                         socket.inet_aton(dst))
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + payload


_SENDER = (
    "import socket, sys\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
    "for hexpkt in sys.argv[1:]:\n"
    "    pkt = bytes.fromhex(hexpkt)\n"
    "    for _ in range(5):\n"
    "        s.sendto(pkt, (socket.inet_ntoa(pkt[16:20]), 0))\n"
)


def _sniff(iface: str, seconds: float, out: list) -> None:
    """Every IPv4 destination seen leaving through the host end of the veth."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((iface, 0))
    s.settimeout(0.2)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            frame = s.recv(65535)
        except socket.timeout:
            continue
        if len(frame) >= 34 and frame[12:14] == b"\x08\x00":
            out.append(socket.inet_ntoa(frame[30:34]))
    s.close()


@pytest.fixture
def filtered_anchor():
    sid = uuid.uuid4().hex
    name, pid = start_network_anchor(sid, connected=True)
    rec = _Rec()
    ctl = EbpfEgressController(rec)
    try:
        ctl.attach(sid, frozenset({"egress"}), netns_pid=pid,
                   network_rules=(NetworkRule.allow_cidr(f"{_ALLOWED}/32", ports=[443]),))
        yield sid, pid, backends._LOCAL_ANCHORS[name].host_veth, ctl
    finally:
        try:
            ctl.detach(sid, netns_pid=pid)
        finally:
            stop_network_anchor(name)


def _send_from(pid: int, packets: list) -> None:
    subprocess.run(["nsenter", f"--net=/proc/{pid}/ns/net", "--", sys.executable, "-c",
                    _SENDER, *[p.hex() for p in packets]], check=True, timeout=30)


@pytest.mark.parametrize("what, packet", [
    ("tcp header cut to 8 bytes", _ipv4(_FORBIDDEN, 6, b"\x01\xbb\x01\xbb" + b"\0" * 4)),
    ("udp header cut to 4 bytes", _ipv4(_FORBIDDEN, 17, b"\x00\x35\x01\xbb")),
    ("first fragment (MF set)", _ipv4(_FORBIDDEN, 17, b"\x00\x35\x01\xbb\x00\x10\x00\x00"
                                       + b"x" * 8, frag_off=0x2000)),
    ("later fragment", _ipv4(_FORBIDDEN, 6, b"\x01\xbb\x01\xbb" + b"y" * 24, frag_off=0x0003)),
])
def test_a_packet_the_filter_cannot_read_does_not_leave(filtered_anchor, what, packet):
    sid, pid, host_veth, ctl = filtered_anchor
    seen: list = []
    sniffer = threading.Thread(target=_sniff, args=(host_veth, 2.0, seen))
    sniffer.start()
    time.sleep(0.3)
    _send_from(pid, [packet])
    sniffer.join()
    assert _FORBIDDEN not in seen, f"{what}: left the sandbox ({seen})"
    drops, ok = ctl._read_drop_counts(f"/sys/fs/bpf/nazelo_{sid}_drops")
    assert ok and any(d["reason"] == "truncated_or_fragmented" for d in drops), drops


def test_a_wellformed_packet_to_the_allowed_address_still_leaves(filtered_anchor):
    """The control: the sniffer and the sender work, and the filter is not
    simply dropping everything."""
    _sid, pid, host_veth, _ctl = filtered_anchor
    syn = struct.pack("!HHLLBBHHH", 40000, 443, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
    seen: list = []
    sniffer = threading.Thread(target=_sniff, args=(host_veth, 2.0, seen))
    sniffer.start()
    time.sleep(0.3)
    _send_from(pid, [_ipv4(_ALLOWED, 6, syn)])
    sniffer.join()
    assert _ALLOWED in seen, seen


def test_a_tightening_is_in_force_once_reported(filtered_anchor):
    sid, pid, host_veth, ctl = filtered_anchor
    ctl.reconfigure(sid, pid, (NetworkRule.allow_cidr("192.0.2.2/32", ports=[443]),))
    syn = struct.pack("!HHLLBBHHH", 40000, 443, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
    seen: list = []
    sniffer = threading.Thread(target=_sniff, args=(host_veth, 2.0, seen))
    sniffer.start()
    time.sleep(0.3)
    _send_from(pid, [_ipv4(_ALLOWED, 6, syn)])     # allowed before, not after
    sniffer.join()
    assert _ALLOWED not in seen, seen
