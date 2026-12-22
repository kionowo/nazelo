"""
eBPF-based egress controller for capability-gated network access.

Shells out to standard Linux tools (``bpftool``, ``tc``, ``ip``) to load
and attach minimal eBPF programs that enforce per-sandbox egress
allow-lists.  No Python eBPF library is required.

When ``is_available()`` returns ``False`` (non-Linux, missing tools),
``attach()`` raises ``RuntimeError`` — consistent with the fail-closed
philosophy of the sandboxed backends.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Optional

from nazelo.protocols import EvidenceRecorder

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Content-aware egress inspection patterns
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("aws_access_key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("pem_private_key", re.compile(rb"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("jwt_token", re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+")),
    ("generic_high_entropy_b64", re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")),
    ("sql_injection", re.compile(
        rb"(?i)(?:union\s+select|;\s*drop\s+table|'\s*or\s+'1'\s*=\s*'1)")),
]


def _inspect_egress_content(
    data: bytes,
    sandbox_id: str,
    verifier: EvidenceRecorder,
) -> None:
    """Scan *data* for credential / injection patterns and emit evidence.

    Only pattern **names** are recorded — never the matched secret itself.
    """
    for pattern_name, regex in _SECRET_PATTERNS:
        if regex.search(data):
            verifier.record_sandbox_event(
                "sandbox.network.egress",
                {
                    "sandbox_id": sandbox_id,
                    "matched_pattern": pattern_name,
                    "data_length": len(data),
                    "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                },
            )


# ---------------------------------------------------------------------------
# L7 inspection rule
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class L7InspectionRule:
    """Configuration for Layer-7 deep packet inspection.

    Co-located with :class:`EbpfEgressController` because it is consumed
    exclusively by that class.  ``frozen=True`` ensures immutability for
    BLAKE3 signature stability.
    """

    protocol: Literal["modbus", "mqtt", "s7", "custom", "fhir", "can"]
    blocked_functions: tuple[int, ...] = ()
    blocked_topics: tuple[str, ...] = ()
    """Actual MQTT topic strings to block (e.g. ``("usine/commande/#",)``).

    Topics ending with ``#`` or ``+`` are treated as wildcard prefixes —
    the eBPF program matches only the bytes preceding the wildcard
    character.  Plain topics require an exact-length match.
    """
    port: int = 0
    blocked_can_ids: tuple[int, ...] = ()


# ---------------------------------------------------------------------------
# eBPF egress controller
# ---------------------------------------------------------------------------


def _netns_inode(target: str) -> int:
    """Inode of a network namespace, its stable kernel identity.

    *target* is a ``/proc/<pid>/ns/net`` path. Two processes share a netns
    iff this inode matches.
    """
    return os.stat(target).st_ino


def _host_exclusions() -> list:
    """What no allowed RANGE may reach: naZelo's anchor pool, and every address
    of this host (read in the namespace the controller runs in — the host's).

    The sandbox's default route leads to the host, so an address of the host
    inside an allowed range is the host's own services — a database on its
    LAN address, a daemon on the docker bridge — reachable from the sandbox.
    Loopback is the sandbox's own and IPv6 link-local addresses are not routed,
    so neither is listed. Fail-closed: a host whose addresses cannot be read
    refuses the attach rather than filter with ranges that may contain them.
    """
    import ipaddress as _ip

    from nazelo.network_rules import ANCHOR_POOL

    try:
        out = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True,
                             timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            f"cannot list this host's addresses ({exc}); an allowed range could "
            "contain them, so the filter is not built — fail closed") from exc
    if out.returncode != 0:
        raise RuntimeError(
            "cannot list this host's addresses (ip addr: "
            f"{out.stderr.decode(errors='replace').strip()}); fail closed")
    found = [_ip.ip_network(ANCHOR_POOL)]
    for line in out.stdout.decode(errors="replace").splitlines():
        fields = line.split()
        for i, token in enumerate(fields[:-1]):
            if token not in ("inet", "inet6"):
                continue
            try:
                addr = _ip.ip_interface(fields[i + 1]).ip
            except ValueError:
                continue
            if addr.is_loopback or addr.is_link_local:
                continue
            found.append(_ip.ip_network(addr))
    return found


def _refuse_host_netns(
    sandbox_id: str, netns_pid: int, dedicated_interface: str = ""
) -> None:
    """Refuse to attach a per-sandbox policy onto a shared network namespace.

    The classifier this controller compiles is a plain ``SEC("tc")`` on
    ``struct __sk_buff`` — it matches on packet headers and
    carries **no notion of which sandbox a packet came from** (no cgroup id,
    no pid, no uid). A tc filter therefore applies to *every* packet leaving
    the interface it is attached to.

    That is harmless when the interface belongs to the sandbox's own network
    namespace, and catastrophic when the namespace is the host's: the policy
    stops being "what this sandbox may reach" and becomes "what this *machine*
    may reach". A sandbox allowed only github.com would take the host off the
    network for everything else — and, symmetrically, host-local services on
    ``lo`` stay reachable because ``lo`` cannot be filtered without breaking
    the host's own loopback.

    There is no way to enforce correctly from inside the host's namespace, so
    the only honest answer is to refuse (G1: an unenforceable policy is a
    refusal, never a warning). Callers that need egress must give the workload
    its own network namespace — which is what the nazelo-critical backends
    already do by joining their anchor container's netns.
    """
    try:
        target_ns = _netns_inode(f"/proc/{netns_pid}/ns/net")
        own_ns = _netns_inode("/proc/self/ns/net")
    except OSError as exc:
        # Cannot establish which namespace we would be filtering: refuse.
        raise RuntimeError(
            f"Sandbox {sandbox_id}: cannot determine the target network "
            f"namespace of pid {netns_pid} ({exc}). Refusing to attach an "
            f"egress filter whose blast radius is unknown — fail closed."
        ) from exc

    if target_ns == own_ns and dedicated_interface:
        # A microVM has no host network namespace of its own: firecracker is an
        # ordinary host process and the guest's isolation is its own kernel. Its
        # traffic reaches the world through ONE tap the sandbox created for
        # itself, so a tc filter on that tap governs that sandbox and nothing
        # else — which is the property this guard exists to protect, reached by
        # a different route than a namespace.
        #
        # Accepting a bare interface name would hand back everything the guard
        # protects: naming eth0 would put the sandbox's allow-list in front of
        # the whole machine. So the name must be TIED to this sandbox, and must
        # not be the way the host reaches the network.
        _refuse_undedicated_interface(sandbox_id, dedicated_interface)
        return

    if target_ns == own_ns:
        raise RuntimeError(
            f"Sandbox {sandbox_id} shares this process's network namespace "
            f"(netns inode {target_ns}). The egress classifier matches on "
            f"packet headers only — it cannot tell this sandbox's traffic "
            f"from the host's — so attaching here would apply the sandbox's "
            f"allow-list to the whole machine's traffic, and would still "
            f"leave host-local services on 'lo' reachable. Refusing to "
            f"attach: grant 'egress' only to a workload running in its own "
            f"network namespace."
        )


def _refuse_undedicated_interface(sandbox_id: str, iface: str) -> None:
    """Refuse an interface that is not demonstrably this sandbox's alone.

    Filtering in the host's namespace is safe for exactly one shape: a single
    interface that exists only to carry this sandbox's traffic. Two things must
    hold, and neither is taken on trust.

    **It must be named for this sandbox.** The backends derive the name from the
    sandbox id (``tap-ot-<id8>``), so requiring the id inside the name ties the
    interface to its owner by construction. A shared bridge or a host NIC cannot
    satisfy it, and no caller can opt out of the guard by naming something
    convenient.

    **It must not be how the host reaches the network.** Even a correctly named
    interface would be catastrophic if it also carried the default route: the
    sandbox's allow-list would take the machine off the network. Checked, not
    assumed.
    """
    prefix = sandbox_id[:8]
    if not prefix or prefix not in iface:
        raise RuntimeError(
            f"Sandbox {sandbox_id}: refusing to attach an egress filter to "
            f"{iface!r} in the host's network namespace. An interface is only "
            f"acceptable there when it exists solely for this sandbox, which "
            f"its name must show: {prefix!r} does not appear in it. Filtering a "
            f"shared interface would apply this sandbox's allow-list to "
            f"everything else using it."
        )

    try:
        routes = subprocess.run(
            ["ip", "-o", "route", "show", "default"],
            capture_output=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            f"Sandbox {sandbox_id}: cannot read the host's default route to "
            f"check that {iface!r} is not it ({exc}). Refusing to attach a "
            f"filter whose blast radius is unknown — fail closed."
        ) from exc

    for line in routes.stdout.decode(errors="replace").splitlines():
        fields = line.split()
        if "dev" in fields:
            dev = fields[fields.index("dev") + 1]
            if dev == iface:
                raise RuntimeError(
                    f"Sandbox {sandbox_id}: {iface!r} carries the host's "
                    f"default route. Attaching this sandbox's allow-list to it "
                    f"would take the machine off the network. Refusing — fail "
                    f"closed."
                )


def _refuse_unreadable_inspection(sandbox_id: str, capabilities: frozenset[str]) -> None:
    """Refuse ``egress:inspect``: this reader cannot read a ring buffer.

    The inspection events are emitted into a ``BPF_MAP_TYPE_RINGBUF`` map and
    consumed by polling ``bpftool map dump``. That can never work: ``map dump``
    is built on the bpf() syscall's MAP_GET_NEXT_KEY + MAP_LOOKUP_ELEM, and the
    kernel's ringbuf map implements **neither** — ``ringbuf_map_get_next_key``
    and ``ringbuf_map_lookup_elem`` both ``return -ENOTSUPP``
    (``kernel/bpf/ringbuf.c``). A ring buffer is designed to be consumed by
    mmap + ``ring_buffer__poll`` (libbpf), not by map iteration.

    So the consumer polls forever, every command fails, ``returncode != 0`` is
    swallowed by ``if result.returncode == 0``, and **not one inspection event
    is ever recorded** — while the grant evidence used to report
    ``inspect_enabled: true``. Granting a capability we cannot deliver, and
    attesting to it, is worse than not offering it.

    Note this is about the *evidence*, not the *enforcement*: the L7 deny rules
    (``TC_ACT_SHOT``) are decided in-kernel by the classifier and are
    unaffected — what is missing is the audit trail of what was blocked.

    Lifting this refusal means replacing the six polling consumers with a real
    ring-buffer reader (libbpf bindings, or a small native helper that
    mmap-consumes the pinned buffer).
    """
    if "egress:inspect" not in capabilities:
        return
    raise RuntimeError(
        f"Sandbox {sandbox_id} requests 'egress:inspect', but content "
        f"inspection cannot be delivered: its events land in a BPF ring "
        f"buffer, which the kernel refuses to expose through the map-iteration "
        f"API this reader polls (ringbuf_map_get_next_key/lookup_elem return "
        f"-ENOTSUPP). No inspection event could ever be recorded. Refusing "
        f"rather than granting a capability that silently yields nothing — "
        f"drop 'egress:inspect' from the profile. (L7 deny rules are decided "
        f"in-kernel and remain enforced; only their audit trail is affected.)"
    )


# Whether userspace can actually CONSUME the per-protocol block-event ring
# buffers. It cannot today, for the exact reason documented in
# ``_refuse_unreadable_inspection``: the events land in a ``BPF_MAP_TYPE_RINGBUF``
# the kernel refuses to expose through the map-iteration API the consumers poll
# (``bpftool map dump`` → ``ringbuf_map_get_next_key/lookup_elem`` = ``-ENOTSUPP``).
# Starting those consumers spawned a polling thread and a ``bpftool map dump``
# subprocess that could NEVER deliver an event, and pinning the maps for them was
# equally pointless. Both are gated OFF here until a real mmap/``ring_buffer__poll``
# reader exists; the grant evidence already reports ``block_evidence_available:
# False``. Flip this to ``True`` ONLY once end-to-end block-event delivery is
# verified (and update the evidence accordingly). The in-kernel L7 deny rules are
# unaffected — a blocked write is still stopped; only its audit trail is absent.
_BLOCK_EVENT_DELIVERY_SUPPORTED = False

# Bound on the clang→BPF compile step. Fail-closed: no compile, no egress — so
# the cost of this being too SMALL is a legitimate run refused, and the cost of
# it being too large is waiting a little longer for a compile that was never
# going to finish. Those are not symmetric.
#
# It was 10 s, with a comment saying that number "refuses legitimate runs on a
# loaded one" and leaving the deployer to discover it in production. That
# happened: a 2-vCPU CI runner compiling this same file exceeded it while a
# previous run on the same image had not. The machines this ships to — modest,
# air-gapped, often older — are exactly where a tight ceiling turns a slow host
# into a broken product.
#
# 60 s keeps a genuine hang bounded and stops punishing a busy one. Still
# env-overridable, for a deployer who knows their hardware better than we do.
_EBPF_COMPILE_TIMEOUT_S = int(os.environ.get("NAZELO_EBPF_COMPILE_TIMEOUT_S", "60"))


def _parse_allowed_ports(capabilities: frozenset[str]) -> list[int]:
    """Extract explicit port numbers from ``egress:<port>`` capabilities.

    Raises ``ValueError`` on any ``egress:<x>`` whose ``<x>`` is not a valid
    port. Swallowing it would be catastrophic rather than lenient: an
    unparseable port capability leaves the port list *empty*, and an empty
    port list is the caller's way of saying "bare egress, allow all" — so a
    single typo (``egress:https``) silently turns "HTTPS only" into
    unrestricted egress. An unenforceable rule is a refusal, never a warning.
    """
    ports: list[int] = []
    for cap in capabilities:
        if cap.startswith("egress:") and cap != "egress:inspect":
            raw = cap.split(":", 1)[1]
            try:
                port = int(raw)
            except ValueError:
                raise ValueError(
                    f"Malformed egress capability {cap!r}: {raw!r} is not a port "
                    f"number. Refusing to attach — an unparseable port would "
                    f"otherwise degrade to allow-all."
                ) from None
            if not 1 <= port <= 65535:
                raise ValueError(
                    f"Malformed egress capability {cap!r}: port {port} is out of "
                    f"range 1-65535. Refusing to attach."
                )
            ports.append(port)
    return sorted(ports)


#: Every object attach() pins for one sandbox, as ``nazelo_<id><suffix>``
#: under /sys/fs/bpf. One list, read by the rollback here and by the
#: teardown's check in nazelo.backends.
PINNED_SUFFIXES = ("", "_drops", "_protocol_blocks", "_events", "_modbus_events",
                   "_mqtt_events", "_s7_events", "_can_events", "_fhir_events",
                   "_allowed")


def pinned_paths(sandbox_id: str) -> list[str]:
    """The /sys/fs/bpf paths attach() may pin for *sandbox_id*."""
    return [f"/sys/fs/bpf/nazelo_{sandbox_id}{suffix}" for suffix in PINNED_SUFFIXES]


class EbpfEgressController:
    """Manage eBPF-based egress filtering for sandboxed processes.

    Parameters
    ----------
    verifier:
        The :class:`EvidenceRecorder` used to record network grant/revoke
        evidence entries.
    """

    def __init__(self, verifier: EvidenceRecorder) -> None:
        self._verifier = verifier
        self._active: dict[str, int] = {}  # sandbox_id -> netns_pid
        self._attached_interfaces: dict[str, list[str]] = {}  # sandbox_id -> interfaces
        # sandbox_id -> the tc hook the filter went on. Remembered because
        # detach and reconfigure happen later, without the caller present to
        # say it again, and a filter looked for on the wrong hook is silently
        # "already gone".
        self._attached_hook: dict[str, str] = {}
        self._inspectors: dict[str, _InspectionConsumer] = {}
        self._modbus_inspectors: dict[str, _ModbusBlockConsumer] = {}
        self._mqtt_inspectors: dict[str, _MqttBlockConsumer] = {}
        self._s7_inspectors: dict[str, _S7BlockConsumer] = {}
        self._can_inspectors: dict[str, _CANBlockConsumer] = {}
        self._fhir_inspectors: dict[str, _FhirBlockConsumer] = {}
        self._can_attached: set[str] = set()  # sandbox_ids using CAN socket filter (not TC)
        # sandbox_id -> {hostname: (address, …)} from the SINGLE resolution the
        # filter was compiled from. Handed to the sandbox so the workload reads
        # the same mapping it is policed against, instead of resolving again.
        self._resolved_hosts: dict[str, dict[str, tuple[str, ...]]] = {}

    # -- availability -------------------------------------------------------

    #: Every external binary attach() shells out to. ``is_available`` must
    #: check all of them, or the CLI's up-front gate passes and the workload
    #: fails deep inside attach() with an opaque FileNotFoundError instead of a
    #: clean "tooling missing" refusal.
    _REQUIRED_BINARIES = ("bpftool", "tc", "clang", "nsenter")

    #: Why enforcement is unavailable, as a stable machine code beside the
    #: prose. Never reworded once published; the sentences may be.
    UNAVAILABLE_NOT_LINUX = "ebpf_not_linux"
    UNAVAILABLE_TOOLING = "ebpf_tooling_missing"
    UNAVAILABLE_PRIVILEGE = "ebpf_privilege_missing"

    @staticmethod
    def unavailable_reason() -> Optional[tuple[str, str]]:
        """Why enforcement is unavailable, or ``None`` when it is available.

        Returns a ``(code, message)`` pair. Three different situations block
        enforcement and each needs a different action, so each gets its own
        code: the host is not Linux, a binary attach() needs is not installed,
        or the process may not enter a network namespace. Answering all three
        with one sentence told an operator to install four tools that were
        already installed.
        """
        if platform.system() != "Linux":
            return (
                EbpfEgressController.UNAVAILABLE_NOT_LINUX,
                "eBPF egress enforcement runs on Linux only; this host is "
                f"{platform.system()}.",
            )
        absent = [
            binary
            for binary in EbpfEgressController._REQUIRED_BINARIES
            if shutil.which(binary) is None
        ]
        if absent:
            return (
                EbpfEgressController.UNAVAILABLE_TOOLING,
                "eBPF egress enforcement needs "
                + ", ".join(f"'{b}'" for b in EbpfEgressController._REQUIRED_BINARIES)
                + " on PATH; not found: "
                + ", ".join(f"'{b}'" for b in absent)
                + ". Install them (bpftool and tc ship with iproute2 and "
                "linux-tools).",
            )
        if not EbpfEgressController._has_namespace_privilege():
            return (
                EbpfEgressController.UNAVAILABLE_PRIVILEGE,
                "the eBPF tooling is installed, but this process may not enter "
                "the sandbox's network namespace: that needs CAP_SYS_ADMIN. "
                "Run as root (sudo), or grant the capability to the process.",
            )
        return None

    @staticmethod
    def is_available() -> bool:
        """``True`` when attach() can enforce egress on this host.

        That means Linux, every binary attach() needs on PATH (``bpftool`` and
        ``tc`` to load and attach the program, ``clang`` to compile the
        generated C, ``nsenter`` to operate inside the sandbox's namespace),
        and the privilege to enter that namespace. Callers that must tell the
        operator what to do should use `unavailable_reason()` instead, which
        names which of the three is missing.
        """
        return EbpfEgressController.unavailable_reason() is None

    #: What attach() needs beyond the binaries: joining the sandbox's network
    #: namespace, which is CAP_SYS_ADMIN. Bit 21 of the effective capability
    #: set.
    _CAP_SYS_ADMIN_BIT = 21

    @staticmethod
    def _has_namespace_privilege() -> bool:
        """Whether this process may enter a network namespace.

        The binaries being on PATH says the tools exist, not that we may use
        them. Without this, `is_available()` answered True in an ordinary
        devcontainer and the failure surfaced at execute() time as an unhandled
        `RuntimeError: granting egress needs CAP_SYS_ADMIN` — the late surfacing
        this method's docstring exists to prevent. A caller that
        asks "is this available" and gets True is entitled to have it work.
        """
        try:
            if os.geteuid() == 0:
                return True
        except AttributeError:  # pragma: no cover — non-POSIX
            return False
        try:
            with open("/proc/self/status", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("CapEff:"):
                        return bool(
                            int(line.split()[1], 16)
                            & (1 << EbpfEgressController._CAP_SYS_ADMIN_BIT)
                        )
        except OSError:
            return False
        return False

    # -- subprocess helper --------------------------------------------------

    @staticmethod
    def _run_cmd(cmd: list[str], *, timeout: int = 10) -> subprocess.CompletedProcess:
        """Run a command and return the result.  Raises on failure."""
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Command {cmd!r} failed (rc={result.returncode}): "
                f"{result.stderr.strip()}"
            )
        return result

    # -- interface discovery -------------------------------------------------

    def _discover_egress_interfaces(self, netns_pid: int) -> list[str]:
        """Discover network interfaces inside the target namespace.

        Returns interface names suitable for eBPF attachment.  Prefers
        non-loopback interfaces; falls back to ``["lo"]`` **only** when
        ``lo`` is positively discovered as the sole UP interface.

        Raises ``RuntimeError`` if the discovery command itself fails —
        a silent fallback to ``lo`` would leave real egress interfaces
        unenforced and bypassable.
        """
        result = self._run_cmd([
            "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
            "ip", "-o", "link", "show", "up",
        ])
        all_interfaces: list[str] = []
        for line in result.stdout.strip().splitlines():
            # Format: "2: eth0: <BROADCAST,UP,LOWER_UP> ..."
            parts = line.split(":")
            if len(parts) >= 2:
                name = parts[1].strip().split("@")[0]  # handle eth0@if5 format
                all_interfaces.append(name)

        non_lo = [iface for iface in all_interfaces if iface != "lo"]
        if non_lo:
            return non_lo
        if "lo" in all_interfaces:
            return ["lo"]
        return []

    # -- eBPF program generation --------------------------------------------

    # Size of the payload sample buffer in the eBPF ringbuf event struct.
    _SAMPLE_BUF_SIZE = 1024
    # Rate-limit sampling: capture 1 in every N allowed packets.
    _SAMPLE_RATE = 1000

    @staticmethod
    def _generate_bpf_program(
        clauses: "list | None" = None,
        *,
        allow_all_when_empty: bool = False,
        inspect_enabled: bool = False,
        l7_inspection: L7InspectionRule | None = None,
    ) -> str:
        """Generate a minimal BPF C program for egress filtering.

        *clauses* is a list of :class:`~nazelo.network_rules.EgressClause`
        objects (from :func:`~nazelo.network_rules.resolve_rules`, or built
        by :meth:`attach` for the legacy ``egress:<port>`` path).  Each
        clause pairs a destination set with a port/transport constraint;
        the generated classifier permits a packet iff it matches **at
        least one** clause (the clauses are ORed), so a port granted to one
        destination never leaks to another.  Any packet matching no clause
        is dropped (``TC_ACT_SHOT``).

        *allow_all_when_empty* controls the *empty-clauses* case only:
        ``True`` (legacy bare ``egress``) opens the classifier to all
        traffic; ``False`` (a non-empty rule set that resolved to zero
        allow clauses — e.g. ``no-egress``) drops everything.  Empty
        clauses are never silently treated as allow-all.

        Both IPv4 (EtherType 0x0800) and IPv6 (EtherType 0x86DD) are
        handled by the same classifier.

        When *inspect_enabled* is ``True``, a BPF ring-buffer map is
        created and allowed TCP packets are sampled (1-in-1000 via
        ``skb->hash`` modulo) with up to 1024 bytes of TCP payload
        written to the ring buffer for userspace content inspection.
        """
        import ipaddress as _ipaddress

        sample_buf_size = EbpfEgressController._SAMPLE_BUF_SIZE
        sample_rate = EbpfEgressController._SAMPLE_RATE

        clauses = list(clauses or [])
        # A non-empty rule set that resolved to zero allow clauses must drop
        # everything; only a genuinely empty/legacy allow-all request (no
        # clauses AND allow_all_when_empty) opens the classifier.
        allow_all = allow_all_when_empty and not clauses

        if allow_all and not inspect_enabled and l7_inspection is None:
            # allow_all — pass-through classifier that accepts everything
            return (
                "#include <linux/bpf.h>\n"
                "#include <bpf/bpf_helpers.h>\n"
                "// SEC(\"tc\"), not \"classifier/egress\": libbpf in strict mode\n"
            "// refuses to guess a program type from a sectioned name and\n"
            "// fails the load with 'failed to guess program type from ELF\n"
            "// section'. `tc` is the modern spelling of the same thing, and\n"
            "// the tc attach references the PINNED program rather than the\n"
            "// section, so nothing downstream depends on the old name.\n"
            "SEC(\"tc\")\n"
                "int nazelo_egress(struct __sk_buff *skb) {\n"
                "    return 0; /* TC_ACT_OK — allow all */\n"
                "}\n"
                "char _license[] SEC(\"license\") = \"GPL\";\n"
            )

        # Common headers required for packet parsing
        headers = (
            "#include <linux/bpf.h>\n"
            "#include <linux/if_ether.h>\n"
            "#include <linux/in.h>\n"  # IPPROTO_TCP / IPPROTO_UDP — the
            # classifier compares ip->protocol against both, and neither is
            # declared by ip.h/tcp.h/udp.h. It compiled anyway wherever a
            # transitive include happened to pull it in; on a stock
            # Debian/Ubuntu toolchain it does not, and the compile fails with
            # "use of undeclared identifier 'IPPROTO_TCP'".
            "#include <linux/ip.h>\n"
            "#include <linux/ipv6.h>\n"
            "#include <linux/tcp.h>\n"
            "#include <linux/udp.h>\n"
            "#include <bpf/bpf_helpers.h>\n"
            "#include <bpf/bpf_endian.h>\n"
        )

        # Per-destination drop counter (ADR-0005 / enforcer-observed block
        # evidence). A HASH map, unlike the L7 ringbufs, CAN be read at teardown
        # by `bpftool map dump` — so the enforcer's own count of dropped packets
        # is collectable without a libbpf ring_buffer poller. Keyed by the IPv4
        # destination (host order); value is the dropped-PACKET count (one
        # blocked connect() is several SYN retransmits, so count >= attempts).
        # Incrementing it is BEST-EFFORT and never gates the drop: a map failure
        # loses evidence, never enforcement.
        drop_map_def = (
            "/* v2 drop-evidence key: family + address + proto + dport + reason,\n"
            " * so a sealed drop says WHAT was blocked, not just 'an IPv4 dest'. */\n"
            "struct drop_key {\n"
            "    __u8  family;   /* 4 = IPv4, 6 = IPv6 */\n"
            "    __u8  proto;    /* 6 = TCP, 17 = UDP */\n"
            "    __u8  reason;   /* 1=no allow clause, 2=non-TCP/UDP IPv4,\n"
            "                     * 3=unsupported IPv6 ext-header/non-TCP-UDP,\n"
            "                     * 4=blocked ICMPv6,\n"
            "                     * 5=truncated header or IPv4 fragment */\n"
            "    __u8  _pad;\n"
            "    __u16 dport;    /* host order */\n"
            "    __u16 _pad2;\n"
            "    __u32 addr[4];  /* IPv4 in addr[0]; IPv6 = 4 host-order words */\n"
            "};\n"
            "struct {\n"
            "    __uint(type, BPF_MAP_TYPE_HASH);\n"
            "    __uint(max_entries, 1024);\n"
            "    __type(key, struct drop_key);\n"
            "    __type(value, __u64);\n"
            "} egress_drops SEC(\".maps\");\n"
            "/* A drop decided during header parsing — before a destination is\n"
            " * even read — is still evidence. Seal it with family + reason so a\n"
            " * fail-closed SHOT is never a silent block: a blocked packet the\n"
            " * enforcer cannot fully key is observed by its REASON, never dropped\n"
            " * off the record while the attestation stays green. */\n"
            "static __always_inline void record_drop_reason(__u8 family, __u8 reason) {\n"
            "    struct drop_key k;\n"
            "    __builtin_memset(&k, 0, sizeof(k));\n"
            "    k.family = family; k.reason = reason;\n"
            "    __u64 *dc = bpf_map_lookup_elem(&egress_drops, &k);\n"
            "    if (dc) { __sync_fetch_and_add(dc, 1); }\n"
            "    else { __u64 one = 1;"
            " bpf_map_update_elem(&egress_drops, &k, &one, BPF_ANY); }\n"
            "}\n"
            "\n"
            "/* Per-destination ALLOWED-egress counter — the enforcer's own view\n"
            " * of how much a workload actually sent where, read live to feed JAQ\n"
            " * adaptive containment (a workload egressing far above its baseline\n"
            " * is drift). Same struct drop_key (reason unused), value = bytes. */\n"
            "struct {\n"
            "    __uint(type, BPF_MAP_TYPE_HASH);\n"
            "    __uint(max_entries, 1024);\n"
            "    __type(key, struct drop_key);\n"
            "    __type(value, __u64);\n"
            "} egress_allowed SEC(\".maps\");\n"
            "static __always_inline void record_allowed_bytes(\n"
            "        __u8 family, __u8 is_tcp, __u16 dport,\n"
            "        __u32 a0, __u32 a1, __u32 a2, __u32 a3, __u64 nbytes) {\n"
            "    struct drop_key k;\n"
            "    __builtin_memset(&k, 0, sizeof(k));\n"
            "    k.family = family; k.proto = is_tcp ? 6 : 17; k.dport = dport;\n"
            "    k.addr[0] = a0; k.addr[1] = a1; k.addr[2] = a2; k.addr[3] = a3;\n"
            "    __u64 *ac = bpf_map_lookup_elem(&egress_allowed, &k);\n"
            "    if (ac) { __sync_fetch_and_add(ac, nbytes); }\n"
            "    else { bpf_map_update_elem(&egress_allowed, &k, &nbytes, BPF_ANY); }\n"
            "}\n"
            "\n"
        )

        # Ringbuf map and event struct for content inspection
        ringbuf_defs = ""
        if inspect_enabled:
            ringbuf_defs = (
                f"#define SAMPLE_BUF_SIZE {sample_buf_size}\n"
                f"#define SAMPLE_RATE {sample_rate}\n"
                "\n"
                "struct egress_event {\n"
                "    char data[SAMPLE_BUF_SIZE];\n"
                "    __u32 len;\n"
                "};\n"
                "\n"
                "struct {\n"
                "    __uint(type, BPF_MAP_TYPE_RINGBUF);\n"
                "    __uint(max_entries, 256 * 1024); /* 256 KB ring */\n"
                "} events SEC(\".maps\");\n"
                "\n"
            )

        # Modbus block ring buffer map (only for modbus/custom with blocked FCs)
        modbus_fcs: list[int] = []
        if l7_inspection is not None and l7_inspection.protocol in ("modbus", "custom"):
            modbus_fcs = list(l7_inspection.blocked_functions)

        # FHIR block ring buffer map (HTTP method byte filter at offset 0)
        fhir_active = l7_inspection is not None and l7_inspection.protocol == "fhir"
        fhir_methods: list[int] = list(l7_inspection.blocked_functions) if fhir_active else []

        # MQTT block ring buffer map (only for mqtt protocol with blocked topics)
        mqtt_active = l7_inspection is not None and l7_inspection.protocol == "mqtt"
        mqtt_topics: tuple[str, ...] = ()
        if mqtt_active:
            mqtt_topics = l7_inspection.blocked_topics
            if not mqtt_topics:
                logger.warning(
                    "MQTT L7 inspection enabled but no blocked_topics specified — "
                    "no MQTT filtering will be applied",
                )
                mqtt_active = False

        if mqtt_active:
            ringbuf_defs += (
                "#define MQTT_TOPIC_MAX 128\n"
                "\n"
                "struct mqtt_block_event {\n"
                "    __u8 packet_type;   /* upper nibble of byte 0, shifted right 4 */\n"
                "    __u8 topic_len;\n"
                "    __u8 _pad[2];\n"
                "    char topic[MQTT_TOPIC_MAX];\n"
                "};\n"
                "\n"
                "struct {\n"
                "    __uint(type, BPF_MAP_TYPE_RINGBUF);\n"
                "    __uint(max_entries, 64 * 1024); /* 64 KB ring */\n"
                "} mqtt_block_events SEC(\".maps\");\n"
                "\n"
            )

        # S7 block ring buffer map (only for s7 protocol with blocked FCs)
        s7_active = l7_inspection is not None and l7_inspection.protocol == "s7"
        s7_fcs: list[int] = list(l7_inspection.blocked_functions) if s7_active else []
        if s7_fcs:
            ringbuf_defs += (
                "struct s7_block_event {\n"
                "    __u8 function_code;\n"
                "    __u8 _pad[3];\n"
                "};\n"
                "\n"
                "struct {\n"
                "    __uint(type, BPF_MAP_TYPE_RINGBUF);\n"
                "    __uint(max_entries, 64 * 1024); /* 64 KB ring */\n"
                "} s7_block_events SEC(\".maps\");\n"
                "\n"
            )

        if modbus_fcs:
            ringbuf_defs += (
                "struct modbus_block_event {\n"
                "    __u8 function_code;\n"
                "    __u8 _pad[3];\n"
                "};\n"
                "\n"
                "struct {\n"
                "    __uint(type, BPF_MAP_TYPE_RINGBUF);\n"
                "    __uint(max_entries, 64 * 1024); /* 64 KB ring */\n"
                "} modbus_block_events SEC(\".maps\");\n"
                "\n"
            )

        if fhir_methods:
            ringbuf_defs += (
                "struct fhir_block_event {\n"
                "    __u8 method_byte;\n"
                "    __u8 _pad[3];\n"
                "};\n"
                "\n"
                "struct {\n"
                "    __uint(type, BPF_MAP_TYPE_RINGBUF);\n"
                "    __uint(max_entries, 64 * 1024); /* 64 KB ring */\n"
                "} fhir_block_events SEC(\".maps\");\n"
                "\n"
            )

        # Packet parsing — shared by every path. ``is_tcp`` is always
        # populated so transport-scoped clauses can be enforced.
        # A header the program cannot read is DROPPED (reason 5), never let
        # through: `return 0` there was TC_ACT_OK, so a raw socket sending an
        # IPv4 packet whose TCP header was cut short — or ihl < 5 — reached
        # any address, the allow-list never consulted. So are IPv4 fragments:
        # a fragment after the first carries no transport header, and what
        # the program would read as one is payload the sender chose. TCP sets
        # DF and UDP to the allowed hosts does not need to fragment, so the
        # design has nothing to reassemble. IPv6 fragment headers already fall
        # in the unparsed-extension branch (reason 3).
        #
        # Headers are first pulled into the linear area, so a legitimate packet
        # whose headers sit in a paged fragment is read, not dropped.
        parse_block = (
            "    {\n"
            "        __u32 want = skb->len < 134 ? skb->len : 134;\n"
            "        if (want) bpf_skb_pull_data(skb, want);\n"
            "    }\n"
            "    void *data = (void *)(long)skb->data;\n"
            "    void *data_end = (void *)(long)skb->data_end;\n"
            "    struct ethhdr *eth = data;\n"
            "    if ((void *)(eth + 1) > data_end) return 2; /* TC_ACT_SHOT — runt frame */\n"
            "    __u16 proto = bpf_ntohs(eth->h_proto);\n"
            "    __u16 dport = 0;\n"
            "    void *tcp_start = 0;\n"
            "    __u8 is_tcp = 0;\n"
            "    if (proto == ETH_P_IP) {\n"
            "        struct iphdr *ip = (void *)(eth + 1);\n"
            "        if ((void *)(ip + 1) > data_end) {"
            " record_drop_reason(4, 5); return 2; /* truncated IPv4 header */ }\n"
            "        __u8 ip_proto = ip->protocol;\n"
            "        __u32 ihl = ip->ihl;\n"
            "        /* An IPv4 header is at least 20 bytes; ihl < 5 is malformed."
            " Stated rather than assumed, because it is also what tells the"
            " verifier the derived pointer has a lower bound. */\n"
            "        if (ihl < 5) { record_drop_reason(4, 5); return 2; }\n"
            "        /* MF set, or a non-zero offset: a fragment — dropped. */\n"
            "        if (ip->frag_off & bpf_htons(0x3FFF)) {"
            " record_drop_reason(4, 5); return 2; }\n"
            "        void *l4 = (void *)ip + ihl * 4;\n"
            "        /* Pin the derived pointer. Without this the compiler may"
            " rematerialise `ip + ihl*4` AFTER the bounds check below — it did,"
            " once an intervening packet read gave it a reason — and the"
            " verifier then sees a fresh pointer carrying no validated window:"
            " 'invalid access to packet, off=16 size=2, R1 offset is outside of"
            " the packet'. The program compiled and would not load, and because"
            " attach fails closed the sandbox refused to run at all. */\n"
            "        asm volatile(\"\" : \"+r\"(l4));\n"
            "        if (ip_proto == IPPROTO_TCP) {\n"
            "            is_tcp = 1;\n"
            "            if (l4 + sizeof(struct tcphdr) > data_end) {"
            " record_drop_reason(4, 5); return 2; /* truncated TCP header */ }\n"
            "            struct tcphdr *tcp = l4;\n"
            "            dport = bpf_ntohs(tcp->dest);\n"
            "            tcp_start = (void *)tcp + tcp->doff * 4;\n"
            "        } else if (ip_proto == IPPROTO_UDP) {\n"
            "            if (l4 + sizeof(struct udphdr) > data_end) {"
            " record_drop_reason(4, 5); return 2; /* truncated UDP header */ }\n"
            "            struct udphdr *udp = l4;\n"
            "            dport = bpf_ntohs(udp->dest);\n"
            "        } else { record_drop_reason(4, 2);"
            " return 2; /* TC_ACT_SHOT — non-TCP/UDP IPv4"
            " (ICMP/SCTP/GRE/ESP…): the allow-list is transport-scoped, so"
            " default-deny closes ICMP-tunnel/C2 exfil channels — sealed"
            " with reason 2 so the block is observed, not silent */ }\n"
            "    } else if (proto == ETH_P_IPV6) {\n"
            "        struct ipv6hdr *ip6 = (void *)(eth + 1);\n"
            "        if ((void *)(ip6 + 1) > data_end) {"
            " record_drop_reason(6, 5); return 2; /* truncated IPv6 header */ }\n"
            "        if (ip6->nexthdr == IPPROTO_TCP) {\n"
            "            is_tcp = 1;\n"
            "            struct tcphdr *tcp = (void *)(ip6 + 1);\n"
            "            if ((void *)(tcp + 1) > data_end) {"
            " record_drop_reason(6, 5); return 2; }\n"
            "            dport = bpf_ntohs(tcp->dest);\n"
            "            tcp_start = (void *)tcp + tcp->doff * 4;\n"
            "        } else if (ip6->nexthdr == IPPROTO_UDP) {\n"
            "            struct udphdr *udp = (void *)(ip6 + 1);\n"
            "            if ((void *)(udp + 1) > data_end) {"
            " record_drop_reason(6, 5); return 2; }\n"
            "            dport = bpf_ntohs(udp->dest);\n"
            "        } else if (ip6->nexthdr == 58) { /* IPPROTO_ICMPV6 */\n"
            "            __u8 *icmp6_type = (void *)(ip6 + 1);\n"
            "            if ((void *)(icmp6_type + 1) > data_end) {"
            " record_drop_reason(6, 5); return 2; }\n"
            "            /* Permit only the control messages IPv6 needs to"
            " function — Packet-Too-Big (PMTUD, type 2) and Neighbor/Router"
            " Discovery (types 133-137); drop echo and everything else so"
            " ICMPv6 can't be an exfil channel. */\n"
            "            if (*icmp6_type == 2 || (*icmp6_type >= 133 &&"
            " *icmp6_type <= 137)) return 0;\n"
            "            record_drop_reason(6, 4);"
            " return 2; /* TC_ACT_SHOT — blocked ICMPv6 (echo/other),"
            " sealed with reason 4 */\n"
            "        } else { record_drop_reason(6, 3);"
            " return 2; /* TC_ACT_SHOT — non-TCP/UDP IPv6 (an extension-header\n"
            "            chain we do not parse, or an unknown next-header):\n"
            "            fail-closed AND observed with reason 3, never passed\n"
            "            unobserved while Trust stays green */ }\n"
            "    } else { return 0; /* non-IP L2 (ARP/NDP link frames): must"
            " pass or the link can't resolve and even allowed egress breaks */ }\n"
        )

        # ---- Structured allow clauses ------------------------------------
        # Parse each clause's destinations into IPv4/IPv6 (net, mask) tuples,
        # keeping them attached to that clause's ports/transport so nothing
        # bleeds across destinations.
        def _split_cidrs(cidrs):
            v4: list[tuple[int, int]] = []
            v6: list[tuple[int, int]] = []
            for ip_str in cidrs:
                try:
                    net = _ipaddress.ip_network(ip_str, strict=False)
                except ValueError:
                    continue
                if net.version == 4:
                    v4.append((int(net.network_address), int(net.netmask)))
                else:
                    v6.append((int(net.network_address), int(net.netmask)))
            return v4, v6

        parsed = [(_split_cidrs(c.cidrs), c) for c in clauses]
        # Both are always declared: the loopback rule below reads them whatever
        # the clauses ask for. Two extra header loads per packet, against a
        # sandbox that otherwise cannot talk to its own ghost.
        need_v4 = True
        need_v6 = True

        dest_decl = ""
        if need_v4:
            dest_decl += "    __u32 daddr = 0;\n"
            dest_decl += "    if (proto == ETH_P_IP) {\n"
            dest_decl += "        struct iphdr *ip_h = (void *)(eth + 1);\n"
            dest_decl += ("        if ((void *)(ip_h + 1) <= data_end)"
                          " daddr = bpf_ntohl(ip_h->daddr);\n")
            dest_decl += "    }\n"
        if need_v6:
            dest_decl += "    __u32 d6_0 = 0, d6_1 = 0, d6_2 = 0, d6_3 = 0;\n"
            dest_decl += "    if (proto == ETH_P_IPV6) {\n"
            dest_decl += "        struct ipv6hdr *ip6_h = (void *)(eth + 1);\n"
            dest_decl += "        if ((void *)(ip6_h + 1) <= data_end) {\n"
            dest_decl += "            d6_0 = bpf_ntohl(ip6_h->daddr.in6_u.u6_addr32[0]);\n"
            dest_decl += "            d6_1 = bpf_ntohl(ip6_h->daddr.in6_u.u6_addr32[1]);\n"
            dest_decl += "            d6_2 = bpf_ntohl(ip6_h->daddr.in6_u.u6_addr32[2]);\n"
            dest_decl += "            d6_3 = bpf_ntohl(ip6_h->daddr.in6_u.u6_addr32[3]);\n"
            dest_decl += "        }\n"
            dest_decl += "    }\n"

        def _v6_word_check(net_addr: int, mask: int) -> str:
            nw = [(net_addr >> (96 - i * 32)) & 0xFFFFFFFF for i in range(4)]
            mw = [(mask >> (96 - i * 32)) & 0xFFFFFFFF for i in range(4)]
            checks = [
                f"(d6_{j} & 0x{mw[j]:08x}U) == 0x{nw[j]:08x}U"
                for j in range(4)
                if mw[j] != 0
            ]
            return "(" + " && ".join(checks) + ")" if checks else "1"

        def _clause_cond(v4, v6, clause) -> str:
            # transport
            if clause.transport == "tcp":
                tcond = "is_tcp"
            elif clause.transport == "udp":
                tcond = "!is_tcp"
            else:
                tcond = "1"
            # port
            if clause.any_port:
                pcond = "1"
            elif clause.ports:
                pcond = "(" + " || ".join(f"dport == {p}" for p in clause.ports) + ")"
            else:
                pcond = "0"
            # destination (paired with this clause's ports)
            if clause.any_dest:
                dcond = "1"
            else:
                disjuncts = []
                if v4:
                    v4c = " || ".join(
                        f"(daddr & 0x{m:08x}U) == 0x{n:08x}U" for n, m in v4
                    )
                    disjuncts.append(f"(proto == ETH_P_IP && ({v4c}))")
                if v6:
                    v6c = " || ".join(_v6_word_check(n, m) for n, m in v6)
                    disjuncts.append(f"(proto == ETH_P_IPV6 && ({v6c}))")
                dcond = "(" + " || ".join(disjuncts) + ")" if disjuncts else "0"
            return f"({dcond} && {pcond} && {tcond})"

        allow_block = f"    int allowed = {1 if allow_all else 0};\n"
        # Loopback is always allowed, in BOTH directions.
        #
        # An allow-list written as (destination, port) describes outbound
        # connections. The reply to one has the ports swapped, so it matches no
        # clause and gets dropped — and on `lo` the sandbox's own ghost PLC is
        # the far end, so the agent's connection to it opened and then timed
        # out waiting for a SYN-ACK the filter had just killed. In an isolated
        # namespace `lo` is the ONLY interface, so this made the OT sandbox
        # unusable there.
        #
        # Allowing it is not a hole: a packet addressed to 127.0.0.1 cannot
        # leave the namespace, by definition of loopback. The L7 filters below
        # are unaffected — they key on the destination port, so a blocked
        # Modbus function code is still blocked on its way to the ghost.
        allow_block += (
            "    if ((proto == ETH_P_IP && ((daddr & 0xff000000U) == 0x7f000000U))"
            " || (proto == ETH_P_IPV6 && d6_0 == 0 && d6_1 == 0 && d6_2 == 0"
            " && d6_3 == 1)) allowed = 1;"
            " /* replies included — see note */\n"
        )
        # Address resolution is allowed, in both families.
        #
        # An allow-list of (destination, port) describes IP traffic, and every
        # clause below tests ETH_P_IP or ETH_P_IPV6. An ARP request matches
        # none of them, so on an Ethernet link the first frame a sandbox sends
        # is dropped, it never learns its gateway's MAC, and NOTHING leaves —
        # including what the allow-list permits. The tier then looks like a
        # broken network rather than a filtered one. On loopback the question
        # never arose, which is why this surfaced only on the microVM tier.
        #
        # It is not a hole: ARP and IPv6 neighbour discovery are confined to
        # the local segment by construction — a router does not forward them —
        # and the segment here is one sandbox bridge. What they can reach is
        # exactly what the allow-list is about to be consulted for.
        allow_block += (
            "    if (proto == ETH_P_ARP) allowed = 1;"
            " /* address resolution — see note */\n"
        )
        for (v4, v6), clause in parsed:
            allow_block += f"    if {_clause_cond(v4, v6, clause)} allowed = 1;\n"
        allow_block += (
            "    if (!allowed) {\n"
            "        /* Enforcer-observed drop evidence (v2): family + address +\n"
            "         * proto + dport + reason, for BOTH IPv4 and IPv6. Best-effort,\n"
            "         * never gates the drop; a drop we cannot key (unknown family)\n"
            "         * is still enforced — a gap in proof breadth, not security. */\n"
            "        struct drop_key k;\n"
            "        __builtin_memset(&k, 0, sizeof(k));\n"
            "        k.reason = 1; /* no matching allow clause */\n"
            "        k.proto = is_tcp ? 6 : 17;\n"
            "        k.dport = dport;\n"
            "        if (proto == ETH_P_IP) {\n"
            "            k.family = 4; k.addr[0] = daddr;\n"
            "        } else if (proto == ETH_P_IPV6) {\n"
            "            k.family = 6;\n"
            "            k.addr[0] = d6_0; k.addr[1] = d6_1;\n"
            "            k.addr[2] = d6_2; k.addr[3] = d6_3;\n"
            "        }\n"
            "        if (k.family) {\n"
            "            __u64 *dc = bpf_map_lookup_elem(&egress_drops, &k);\n"
            "            if (dc) { __sync_fetch_and_add(dc, 1); }\n"
            "            else { __u64 one = 1;"
            " bpf_map_update_elem(&egress_drops, &k, &one, BPF_ANY); }\n"
            "        }\n"
            "        return 2; /* TC_ACT_SHOT — no matching allow clause */\n"
            "    }\n"
            "    /* Allowed at L4 — count the bytes per destination for JAQ live\n"
            "     * telemetry (best-effort; never gates the packet). */\n"
            "    if (proto == ETH_P_IP) {\n"
            "        record_allowed_bytes(4, is_tcp, dport, daddr, 0, 0, 0, skb->len);\n"
            "    } else if (proto == ETH_P_IPV6) {\n"
            "        record_allowed_bytes(6, is_tcp, dport, d6_0, d6_1, d6_2, d6_3,"
            " skb->len);\n"
            "    }\n"
        )

        # L7 protocol filter — dispatch on l7_inspection.protocol
        modbus_block = ""
        if l7_inspection is not None:
            if l7_inspection.protocol == "modbus" and modbus_fcs:
                fc_checks = ""
                for fc in modbus_fcs:
                    fc_checks += (
                        f"        if (*fc_ptr == 0x{fc:02x}) {{\n"
                        "            struct modbus_block_event *mevt =\n"
                        "                bpf_ringbuf_reserve(&modbus_block_events,\n"
                        "                    sizeof(struct modbus_block_event), 0);\n"
                        "            if (mevt) {\n"
                        "                mevt->function_code = *fc_ptr;\n"
                        "                mevt->_pad[0] = 0; mevt->_pad[1] = 0; mevt->_pad[2] = 0;\n"
                        "                bpf_ringbuf_submit(mevt, 0);\n"
                        "            }\n"
                        "            record_proto_block(1, *fc_ptr); /* sealed OT evidence */\n"
                        "            return 2; /* TC_ACT_SHOT — blocked Modbus FC */\n"
                        "        }\n"
                    )
                modbus_block = (
                    "    /* Modbus/TCP function code filter (port 502 only).\n"
                    "     *\n"
                    "     * This classifier sees one packet at a time and has no stream\n"
                    "     * state, while Modbus/TCP is carried over one. A sender that\n"
                    "     * splits a request across two segments would otherwise put the\n"
                    "     * function code outside the byte we read — so instead of\n"
                    "     * passing whatever we cannot classify, we only pass a segment\n"
                    "     * carrying EXACTLY ONE well-formed MBAP PDU, and drop the rest.\n"
                    "     * A split write is then dropped rather than smuggled through.\n"
                    "     *\n"
                    "     * A payload-free segment (the handshake, a pure ACK) carries no\n"
                    "     * Modbus content and must pass, or the connection never forms.\n"
                    "     * That is the ONLY unreadable case that is allowed through.\n"
                    "     */\n"
                    "    if (dport == 502 && tcp_start != 0) {\n"
                    "        __u8 *mbap = (__u8 *)tcp_start;\n"
                    "        if ((void *)mbap > data_end)\n"
                    "            return 2; /* TC_ACT_SHOT — "
                    "malformed: payload starts past the end */\n"
                    "        /* Through (long) FIRST. A pointer difference cast to __u32\n"
                    "           compiles to `r1 = ptr; r1 <<= 32; r1 >>= 32`, and the\n"
                    "           verifier refuses a shift on a pointer register:\n"
                    "           'R1 pointer arithmetic with <<= operator prohibited'\n"
                    "           (kernel 6.17; older ones let it through). A plain cast is\n"
                    "           NOT enough — clang folds it back into pointer\n"
                    "           arithmetic. Through volatile stack slots, both sides\n"
                    "           reach the subtraction as ordinary scalars. */\n"
                    "        volatile __u64 _end = (__u64)(long)data_end;\n"
                    "        volatile __u64 _mbap = (__u64)(long)mbap;\n"
                    "        __u32 payload_len = (__u32)(_end - _mbap);\n"
                    "        if (payload_len == 0)\n"
                    "            return 0; /* TC_ACT_OK — ACK/handshake, no Modbus content */\n"
                    "        /* MBAP header: 2B TxID + 2B ProtoID + 2B Length + 1B UnitID,\n"
                    "         * then the function code — 8 bytes before we can classify. */\n"
                    "        if (payload_len < 8 || (void *)(mbap + 8) > data_end)\n"
                    "            return 2; /* TC_ACT_SHOT — too short to hold MBAP + FC */\n"
                    "        /* Protocol identifier is 0x0000 for Modbus/TCP. Anything else\n"
                    "         * is not a PDU start: a mid-stream segment, or not Modbus. */\n"
                    "        if (mbap[2] != 0 || mbap[3] != 0)\n"
                    "            return 2; /* TC_ACT_SHOT — not an MBAP PDU boundary */\n"
                    "        /* MBAP length covers UnitID + PDU, so the segment must be\n"
                    "         * exactly 6 + that. Shorter = the PDU is split and byte 7 is\n"
                    "         * not its function code; longer = pipelined PDUs we cannot\n"
                    "         * all classify. Either way we do not know what we would be\n"
                    "         * letting through. */\n"
                    "        __u32 mbap_len = ((__u32)mbap[4] << 8) | (__u32)mbap[5];\n"
                    "        if (mbap_len + 6 != payload_len)\n"
                    "            return 2; /* TC_ACT_SHOT — split or pipelined PDU */\n"
                    "        __u8 *fc_ptr = mbap + 7;\n"
                    f"{fc_checks}"
                    "    }\n"
                )
            elif l7_inspection.protocol == "mqtt" and mqtt_active:
                # Generate topic-level blocking for MQTT PUBLISH packets.
                # Each blocked topic becomes a compile-time byte comparison.
                topic_checks = ""
                for topic in mqtt_topics:
                    # Determine if this is a wildcard topic (ends with # or +)
                    is_wildcard = topic.endswith("#") or topic.endswith("+")
                    if is_wildcard:
                        match_str = topic[:-1]  # prefix before wildcard
                    else:
                        match_str = topic

                    topic_bytes = match_str.encode("utf-8")
                    if len(topic_bytes) > 128:
                        # Skipping it would compile a filter that silently
                        # omits one of the operator's topics while attach()
                        # reports success and the grant evidence claims the
                        # MQTT policy is live: PUBLISH to that topic would be
                        # delivered. An unenforceable rule is a refusal.
                        raise ValueError(
                            f"MQTT blocked topic {topic!r} is {len(topic_bytes)} bytes "
                            f"once the wildcard is stripped, over the "
                            f"MQTT_TOPIC_MAX of 128 the classifier can compare. "
                            f"Refusing to attach a policy that would omit it — "
                            f"shorten the topic or use a wildcard prefix."
                        )

                    # Build byte-by-byte comparison
                    byte_checks = " && ".join(
                        f"topic_ptr[{i}] == 0x{b:02x}"
                        for i, b in enumerate(topic_bytes)
                    )

                    # A CONSTANT-size bounds check, in addition to the variable
                    # one above. The verifier only knows `topic_ptr + topic_len
                    # <= data_end` for a topic_len whose minimum is zero, so it
                    # cannot conclude that reading topic_ptr[3] is safe:
                    #   invalid access to packet, off=18 size=1, R4(off=18,r=18)
                    # The program compiled and never loaded — and since attach
                    # fails closed, every MQTT profile refused to run.
                    readable = (
                        f"(void *)(topic_ptr + {len(topic_bytes)}) <= (void *)data_end"
                    )

                    if is_wildcard and len(topic_bytes) == 0:
                        # Wildcard-only topic (e.g. "#" or "+") — matches all topics
                        condition = "1 /* wildcard-only: matches any topic */"
                    elif is_wildcard:
                        # Prefix match: topic_len >= prefix_len && prefix bytes match
                        length_check = f"topic_len >= {len(topic_bytes)}"
                        condition = f"{length_check} && {readable} && {byte_checks}"
                    else:
                        # Exact match: topic_len == len && all bytes match
                        length_check = f"topic_len == {len(topic_bytes)}"
                        condition = f"{length_check} && {readable} && {byte_checks}"

                    escaped_topic = topic.replace("\\", "\\\\").replace('"', '\\"')
                    emit_block = (
                        "            {\n"
                        "                struct mqtt_block_event *mqevt =\n"
                        "                    bpf_ringbuf_reserve(&mqtt_block_events,\n"
                        "                        sizeof(struct mqtt_block_event), 0);\n"
                        "                if (mqevt) {\n"
                        "                    mqevt->packet_type = pkt_type;\n"
                        "                    mqevt->topic_len = (__u8)copy_len;\n"
                        "                    mqevt->_pad[0] = 0; mqevt->_pad[1] = 0;\n"
                        "                    bpf_probe_read_kernel(mqevt->topic, "
                        "copy_len, topic_ptr);\n"
                        "                    bpf_ringbuf_submit(mqevt, 0);\n"
                        "                }\n"
                        "                record_proto_block(3, pkt_type);"
                        " /* sealed OT evidence */\n"
                        "                return 2; /* TC_ACT_SHOT — blocked MQTT topic */\n"
                        "            }\n"
                    )
                    topic_checks += (
                        f"        /* Check topic == \"{escaped_topic}\" "
                        f"(len={len(topic_bytes)}, wildcard={is_wildcard}) */\n"
                        f"        if ({condition}) \n"
                        f"{emit_block}"
                    )

                modbus_block = (
                    "    /* MQTT topic-level filter (port 1883, PUBLISH only) */\n"
                    "    if (dport == 1883 && tcp_start != 0) {\n"
                    "        __u8 *mqtt_byte0 = (__u8 *)tcp_start;\n"
                    "        if ((void *)(mqtt_byte0 + 1) > data_end) "
                    "return 0; /* TC_ACT_OK — short packet, pass */\n"
                    "        __u8 pkt_type = (*mqtt_byte0 >> 4) & 0x0F;\n"
                    "        if (pkt_type != 3) goto mqtt_done; /* Not PUBLISH — pass through */\n"
                    "\n"
                    "        /* Parse MQTT Remaining Length (variable 1-4 bytes, §2.2.3) */\n"
                    "        __u8 *rl_ptr = mqtt_byte0 + 1;\n"
                    "        __u32 rl_val = 0; __u32 rl_shift "
                    "= 0; int rl_done = 0; int rl_bytes = 0;\n"
                    "        #pragma unroll\n"
                    "        for (int _i = 0; _i < 4; _i++) {\n"
                    "            if (rl_done) break;\n"
                    "            if ((void *)(rl_ptr + 1) > data_end) return 0;\n"
                    "            __u8 b = *rl_ptr++;\n"
                    "            rl_val |= ((__u32)(b & 0x7F)) << rl_shift;\n"
                    "            rl_shift += 7;\n"
                    "            rl_bytes++;\n"
                    "            if (!(b & 0x80)) rl_done = 1;\n"
                    "        }\n"
                    "        if (!rl_done) goto mqtt_done; /* malformed — pass */\n"
                    "\n"
                    "        /* Topic length (big-endian 2 bytes) */\n"
                    "        __u8 *topic_len_ptr = mqtt_byte0 + 1 + rl_bytes;\n"
                    "        if ((void *)(topic_len_ptr + 2) > data_end) return 0;\n"
                    "        __u16 topic_len = ((__u16)topic_len_ptr[0] << 8) | topic_len_ptr[1];\n"
                    "        if (topic_len > MQTT_TOPIC_MAX) topic_len = MQTT_TOPIC_MAX;\n"
                    "        /* A SEPARATE, pinned copy length. The clamp above bounds\n"
                    "           topic_len, but the compiler reloads it from the packet\n"
                    "           before the ring-buffer copy, and the verifier then sees\n"
                    "           an unbounded __u16 against a 128-byte field:\n"
                    "             invalid access to memory, mem_size=132 size=65535\n"
                    "           Through a volatile stack slot, then clamped: that is\n"
                    "           what stops the reload. An asm barrier does not work here\n"
                    "           — it erases the range instead of preserving it. */\n"
                    "        volatile __u32 _raw_len = topic_len;\n"
                    "        __u32 copy_len = _raw_len;\n"
                    "        if (copy_len > MQTT_TOPIC_MAX) copy_len = MQTT_TOPIC_MAX;\n"
                    "\n"
                    "        /* Topic string pointer + bounds check */\n"
                    "        __u8 *topic_ptr = topic_len_ptr + 2;\n"
                    "        if ((void *)(topic_ptr + topic_len) > data_end) return 0;\n"
                    "\n"
                    f"{topic_checks}"
                    "    }\n"
                    "    mqtt_done: ;\n"
                )
            elif l7_inspection.protocol == "s7" and s7_fcs:
                s7_fc_checks = ""
                for fc in s7_fcs:
                    s7_fc_checks += (
                        f"        if (*s7_fc_ptr == 0x{fc:02x}) {{\n"
                        "            struct s7_block_event *s7evt =\n"
                        "                bpf_ringbuf_reserve(&s7_block_events,\n"
                        "                    sizeof(struct s7_block_event), 0);\n"
                        "            if (s7evt) {\n"
                        "                s7evt->function_code = *s7_fc_ptr;\n"
                        "                s7evt->_pad[0] = 0; "
                        "s7evt->_pad[1] = 0; s7evt->_pad[2] = 0;\n"
                        "                bpf_ringbuf_submit(s7evt, 0);\n"
                        "            }\n"
                        "            record_proto_block(2, *s7_fc_ptr); /* sealed OT evidence */\n"
                        "            return 2; /* TC_ACT_SHOT — blocked S7 FC */\n"
                        "        }\n"
                    )
                modbus_block = (
                    "    /* S7/TCP function code filter (port 102) — TPKT/COTP/S7 parser */\n"
                    "    if (dport == 102 && tcp_start != 0) {\n"
                    "        /* TPKT header: 4 bytes (version, reserved, length) */\n"
                    "        /* COTP header: length byte at offset 4 */\n"
                    "        __u8 *cotp_len_ptr = (__u8 *)tcp_start + 4;\n"
                    "        if ((void *)(cotp_len_ptr + 1) > data_end) "
                    "return 0; /* TC_ACT_OK — short packet, pass */\n"
                    "        /* S7 PDU starts after TPKT(4) + COTP "
                    "length byte(1) + COTP payload(*cotp_len_ptr) */\n"
                    "        __u8 *s7_pdu = (__u8 *)tcp_start + 4 + 1 + *cotp_len_ptr;\n"
                    "        /* Need 11 bytes into S7 PDU for function code at offset 10 */\n"
                    "        if ((void *)(s7_pdu + 11) > data_end) "
                    "return 0; /* TC_ACT_OK — short packet, pass */\n"
                    "        __u8 *s7_fc_ptr = s7_pdu + 10;\n"
                    f"{s7_fc_checks}"
                    "    }\n"
                )
            elif l7_inspection.protocol == "fhir" and fhir_methods:
                # FHIR: HTTP method first-byte filter at TCP payload offset 0
                # 0x44='D' (DELETE), 0x50='P' (PUT)
                fhir_checks = ""
                for mb in fhir_methods:
                    fhir_checks += (
                        f"        if (*method_ptr == 0x{mb:02x}) {{\n"
                        "            struct fhir_block_event *fevt =\n"
                        "                bpf_ringbuf_reserve(&fhir_block_events,\n"
                        "                    sizeof(struct fhir_block_event), 0);\n"
                        "            if (fevt) {\n"
                        "                fevt->method_byte = *method_ptr;\n"
                        "                fevt->_pad[0] = 0; fevt->_pad[1] = 0; fevt->_pad[2] = 0;\n"
                        "                bpf_ringbuf_submit(fevt, 0);\n"
                        "            }\n"
                        "            record_proto_block(4, *method_ptr); /* sealed OT evidence */\n"
                        "            return 2; /* TC_ACT_SHOT — blocked HTTP method */\n"
                        "        }\n"
                    )
                modbus_block = (
                    "    /* FHIR HTTP method filter (ports 80/443) */\n"
                    "    if ((dport == 80 || dport == 443) && tcp_start != 0) {\n"
                    "        /* HTTP method byte at offset 0 of TCP payload */\n"
                    "        __u8 *method_ptr = (__u8 *)tcp_start;\n"
                    "        if ((void *)(method_ptr + 1) > data_end) "
                    "return 0; /* TC_ACT_OK — short packet, pass */\n"
                    f"{fhir_checks}"
                    "    }\n"
                )
            elif l7_inspection.protocol == "custom" and modbus_fcs:
                gate_port = l7_inspection.port
                fc_checks = ""
                for fc in modbus_fcs:
                    fc_checks += (
                        f"        if (*fc_ptr == 0x{fc:02x}) {{\n"
                        "            struct modbus_block_event *mevt =\n"
                        "                bpf_ringbuf_reserve(&modbus_block_events,\n"
                        "                    sizeof(struct modbus_block_event), 0);\n"
                        "            if (mevt) {\n"
                        "                mevt->function_code = *fc_ptr;\n"
                        "                mevt->_pad[0] = 0; mevt->_pad[1] = 0; mevt->_pad[2] = 0;\n"
                        "                bpf_ringbuf_submit(mevt, 0);\n"
                        "            }\n"
                        "            record_proto_block(1, *fc_ptr); /* sealed OT evidence */\n"
                        "            return 2; /* TC_ACT_SHOT — blocked FC */\n"
                        "        }\n"
                    )
                modbus_block = (
                    f"    /* Custom protocol function code filter (port {gate_port}) */\n"
                    f"    if (dport == {gate_port} && tcp_start != 0) {{\n"
                    "        /* MBAP header: 2B TxID + 2B ProtoID "
                    "+ 2B Length + 1B UnitID = 7 bytes */\n"
                    "        __u8 *fc_ptr = (__u8 *)tcp_start + 7;\n"
                    "        if ((void *)(fc_ptr + 1) > data_end) "
                    "return 0; /* TC_ACT_OK — short packet, pass */\n"
                    f"{fc_checks}"
                    "    }\n"
                )

        # Sampling logic — only on allowed (not-dropped) packets
        sample_block = ""
        if inspect_enabled:
            # Sample sizes are CONSTANTS, tried largest first.
            #
            # The obvious code — read `payload_len` bytes — cannot be loaded on
            # this kernel, and not because of how it is written. Reduced to a
            # four-line program it still fails: mask a value to 0..1023, test it
            # against zero, pass it to bpf_skb_load_bytes, and the verifier
            # answers "R4 invalid zero-sized read: u64=[0,1023]" — the `!= 0`
            # does not narrow the register that reaches the helper. Removing the
            # mask trades that for "R4 min value is negative", because a
            # difference of two packet pointers has no proven lower bound. The
            # two refusals exclude each other.
            #
            # A constant size sidesteps the argument entirely: the verifier has
            # nothing to prove about it. The cost is that a sample is now a
            # PREFIX whose length is a power of two — 1024, 512, … down to 16 —
            # and payloads under the smallest rung are not sampled. For what
            # reads these buffers (secret-pattern scanning over 1-in-1000
            # packets) a prefix is what was already being read; the difference
            # is that its length is now one of six values instead of any value.
            rungs = []
            size = sample_buf_size
            while size >= 16:
                rungs.append(size)
                size //= 2
            ladder_parts = []
            for n, r in enumerate(rungs):
                lead = "if" if n == 0 else "} else if"
                ladder_parts.append(
                    f"                    {lead} (payload_len >= {r}) {{\n"
                    f"                        evt->len = {r};\n"
                    f"                        if (bpf_skb_load_bytes(skb, off,\n"
                    f"                                evt->data, {r}) == 0)\n"
                    f"                            bpf_ringbuf_submit(evt, 0);\n"
                    f"                        else\n"
                    f"                            bpf_ringbuf_discard(evt, 0);\n"
                )
            ladder = "".join(ladder_parts)
            sample_block = (
                "    /* Rate-limited sampling: 1 in SAMPLE_RATE packets */\n"
                "    if ((skb->hash % SAMPLE_RATE) == 0 && tcp_start != 0) {\n"
                "        if (tcp_start < data_end) {\n"
                "            /* Scalars first — see the note above: a pointer difference\n"
                "               cast to __u32 becomes a shift on a pointer register,\n"
                "               which the verifier rejects. */\n"
                "            volatile __u64 _end = (__u64)(long)data_end;\n"
                "            volatile __u64 _start = (__u64)(long)tcp_start;\n"
                "            __u32 payload_len = (__u32)(_end - _start);\n"
                "            __u32 off = (__u32)((void *)tcp_start - data);\n"
                "            struct egress_event *evt =\n"
                "                bpf_ringbuf_reserve(&events,\n"
                "                    sizeof(struct egress_event), 0);\n"
                "            if (evt) {\n"
                "                /* Constant-size rungs — see the comment in the\n"
                "                   generator: a variable length cannot be loaded\n"
                "                   on this kernel, whatever the formulation. */\n"
                + ladder +
                "                    } else {\n"
                "                        bpf_ringbuf_discard(evt, 0);\n"
                "                    }\n"
                "            }\n"
                "        }\n"
                "    }\n"
            )

        protocol_blocks_defs = ""
        if l7_inspection is not None:
            protocol_blocks_defs = (
                "/* Sealed OT protocol-block evidence: the enforcer counts each\n"
                " * forbidden protocol operation it blocked (e.g. a Modbus function\n"
                " * code), keyed by (kind, code). Parallel to egress_drops — this is\n"
                " * proof the policy took effect at the PROTOCOL boundary. */\n"
                "struct proto_block_key { __u8 kind; __u8 code; __u16 _pad; };\n"
                "struct {\n"
                "    __uint(type, BPF_MAP_TYPE_HASH);\n"
                "    __uint(max_entries, 256);\n"
                "    __type(key, struct proto_block_key);\n"
                "    __type(value, __u64);\n"
                "} protocol_blocks SEC(\".maps\");\n"
                "static __always_inline void record_proto_block(__u8 kind, __u8 code) {\n"
                "    struct proto_block_key pk;\n"
                "    __builtin_memset(&pk, 0, sizeof(pk));\n"
                "    pk.kind = kind; pk.code = code;\n"
                "    __u64 *c = bpf_map_lookup_elem(&protocol_blocks, &pk);\n"
                "    if (c) { __sync_fetch_and_add(c, 1); }\n"
                "    else { __u64 one = 1;"
                " bpf_map_update_elem(&protocol_blocks, &pk, &one, BPF_ANY); }\n"
                "}\n"
            )
        return (
            f"{headers}"
            f"{drop_map_def}"
            f"{ringbuf_defs}"
            f"{protocol_blocks_defs}"
            "// SEC(\"tc\"), not \"classifier/egress\": libbpf in strict mode\n"
            "// refuses to guess a program type from a sectioned name and\n"
            "// fails the load with 'failed to guess program type from ELF\n"
            "// section'. `tc` is the modern spelling of the same thing, and\n"
            "// the tc attach references the PINNED program rather than the\n"
            "// section, so nothing downstream depends on the old name.\n"
            "SEC(\"tc\")\n"
            "int nazelo_egress(struct __sk_buff *skb) {\n"
            f"{parse_block}"
            f"{dest_decl}"
            f"{allow_block}"
            f"{modbus_block}"
            f"{sample_block}"
            "    return 0; /* TC_ACT_OK */\n"
            "}\n"
            "char _license[] SEC(\"license\") = \"GPL\";\n"
        )

    # -- CAN eBPF program generation ----------------------------------------

    @staticmethod
    def _generate_can_bpf_program(
        blocked_can_ids: list[int] | tuple[int, ...],
    ) -> str:
        """Generate a BPF C program for CAN bus frame filtering.

        Unlike :meth:`_generate_bpf_program` (a TC classifier on TCP/IP
        interfaces), this generates a ``BPF_PROG_TYPE_XDP`` program so it can
        be attached to the SocketCAN device (``vcan0``) with
        ``bpftool net attach xdp`` — the mechanism :meth:`attach` uses for
        CAN.  A previous revision emitted a ``SEC("socket")``
        ``BPF_PROG_TYPE_SOCKET_FILTER`` program yet attached it via XDP; the
        kernel would reject that type mismatch at attach time.  The program
        type and the attachment mechanism now agree (both XDP).

        The program reads ``struct can_frame`` directly from the XDP data
        window (bounds-checked), masks the ID with ``CAN_EFF_MASK`` for
        correct extended-frame handling, and drops (``XDP_DROP``) any frame
        whose ID matches a blocked entry — emitting a ring-buffer evidence
        event first.  Non-matching (and too-short) frames pass (``XDP_PASS``).

        When *blocked_can_ids* is empty, a pass-through program is generated.
        """
        if not blocked_can_ids:
            return (
                "#include <linux/bpf.h>\n"
                "#include <linux/can.h>\n"
                "#include <bpf/bpf_helpers.h>\n"
                "\n"
                "SEC(\"xdp\")\n"
                "int nazelo_can_filter(struct xdp_md *ctx) {\n"
                "    return XDP_PASS; /* pass all frames */\n"
                "}\n"
                "char _license[] SEC(\"license\") = \"GPL\";\n"
            )

        # Build the blocked-ID filter program with ring-buffer evidence
        id_checks = ""
        for can_id in blocked_can_ids:
            id_checks += (
                f"    if (masked_id == 0x{can_id:x}) {{\n"
                "        struct can_block_event *evt =\n"
                "            bpf_ringbuf_reserve(&can_block_events,\n"
                "                sizeof(struct can_block_event), 0);\n"
                "        if (evt) {\n"
                "            evt->can_id = masked_id;\n"
                "            evt->_pad[0] = 0; evt->_pad[1] = 0;\n"
                "            evt->_pad[2] = 0; evt->_pad[3] = 0;\n"
                "            bpf_ringbuf_submit(evt, 0);\n"
                "        }\n"
                "        return XDP_DROP; /* drop — blocked CAN ID */\n"
                "    }\n"
            )

        return (
            "#include <linux/bpf.h>\n"
            "#include <linux/can.h>\n"
            "#include <bpf/bpf_helpers.h>\n"
            "\n"
            "#ifndef CAN_EFF_MASK\n"
            "#define CAN_EFF_MASK 0x1FFFFFFFU\n"
            "#endif\n"
            "\n"
            "struct can_block_event {\n"
            "    __u32 can_id;\n"
            "    __u8 _pad[4];\n"
            "};\n"
            "\n"
            "struct {\n"
            "    __uint(type, BPF_MAP_TYPE_RINGBUF);\n"
            "    __uint(max_entries, 64 * 1024); /* 64 KB ring */\n"
            "} can_block_events SEC(\".maps\");\n"
            "\n"
            "SEC(\"xdp\")\n"
            "int nazelo_can_filter(struct xdp_md *ctx) {\n"
            "    void *data = (void *)(long)ctx->data;\n"
            "    void *data_end = (void *)(long)ctx->data_end;\n"
            "    struct can_frame *frame = data;\n"
            "    if ((void *)(frame + 1) > data_end)\n"
            "        return XDP_PASS; /* pass — frame too short to read */\n"
            "    __u32 masked_id = frame->can_id & CAN_EFF_MASK;\n"
            f"{id_checks}"
            "    return XDP_PASS; /* pass — no match */\n"
            "}\n"
            "char _license[] SEC(\"license\") = \"GPL\";\n"
        )

    # -- attach / detach ----------------------------------------------------

    def attach(
        self,
        sandbox_id: str,
        capabilities: frozenset[str],
        netns_pid: int,
        network_rules: tuple = (),
        inspection_interface: Optional[str] = None,
        inspection_interface_is_tap: bool = False,
        l7_inspection: L7InspectionRule | None = None,
    ) -> None:
        """Load and attach an egress eBPF program for *sandbox_id*.

        The allow-list is derived from *network_rules* (preferred) or
        *capabilities* (legacy fallback):

        **network_rules** (recommended):
            A tuple of :class:`NetworkRule` instances describing allowed
            domains, CIDRs, or ports.  Domains are resolved via DNS.

        **capabilities** (legacy):
            - ``"egress"`` alone -> allow all outbound traffic.
            - ``"egress:<port>"`` -> allow only the listed TCP ports.

        ``"egress:inspect"`` is **refused** here (see
        :func:`_refuse_unreadable_inspection`): its events land in a ring
        buffer this reader cannot consume, so a profile requesting it fails
        rather than silently delivering no inspection. L7 *deny* rules stay
        enforced in-kernel regardless.

        The attach workflow is **atomic**: if any step fails, all
        preceding steps are rolled back before raising ``RuntimeError``.
        Both IPv4 and IPv6 are enforced by the same classifier program.

        Raises ``RuntimeError`` when eBPF tooling is unavailable or
        attachment fails — never silently degrades to unfiltered access.
        """
        reason = self.unavailable_reason()
        if reason is not None:
            code, detail = reason
            raise RuntimeError(
                f"cannot enforce egress here [{code}]: {detail} Refusing to "
                "grant network egress without enforcement."
            )

        # inspection_interface, when the caller names one, is the single
        # interface this filter will land on — so it is what decides
        # whether the host's namespace is acceptable.
        _refuse_host_netns(sandbox_id, netns_pid, inspection_interface or "")
        _refuse_unreadable_inspection(sandbox_id, capabilities)

        inspect_enabled = "egress:inspect" in capabilities

        # Prefer NetworkRule-based resolution (structured clauses that keep
        # each destination paired with its ports) over raw capability strings.
        if network_rules:
            from nazelo.network_rules import resolve_rules
            clauses = resolve_rules(network_rules)
            self._resolved_hosts[sandbox_id] = {
                c.source_host: c.cidrs for c in clauses if c.source_host
            }
            # Rules were supplied: an empty clause list means every rule was
            # a deny (or failed to resolve) → drop-all, never allow-all.
            allow_all_when_empty = False
            rule_labels = [str(r) for r in network_rules]
            policy = f"network_rules:[{', '.join(rule_labels)}]"
        else:
            from nazelo.network_rules import EgressClause
            allowed_ports = _parse_allowed_ports(capabilities)
            # Legacy egress:<port> → one any-destination clause per port.
            # Bare "egress" (no ports) → allow-all.
            clauses = [
                EgressClause(
                    cidrs=(), ports=(p,), transport="any",
                    any_dest=True, any_port=False,
                )
                for p in allowed_ports
            ]
            allow_all_when_empty = not allowed_ports
            policy = "allow_all" if not allowed_ports else f"allow_ports:{allowed_ports}"

        # No range reaches the host itself or naZelo's anchor pool (see
        # network_rules.exclude_host_reach); a single address named on purpose
        # still does.
        if clauses:
            from nazelo.network_rules import exclude_host_reach
            clauses = exclude_host_reach(clauses, _host_exclusions())

        logger.info(
            "Attaching eBPF egress filter for sandbox %s (pid %d, policy=%s, inspect=%s)",
            sandbox_id,
            netns_pid,
            policy,
            inspect_enabled,
        )

        modbus_fcs = (
            list(l7_inspection.blocked_functions)
            if l7_inspection is not None and l7_inspection.protocol in ("modbus", "custom")
            else []
        )
        fhir_active = (
            l7_inspection is not None
            and l7_inspection.protocol == "fhir"
            and bool(l7_inspection.blocked_functions)
        )
        fhir_methods = list(l7_inspection.blocked_functions) if fhir_active else []
        # Derive MQTT activation from effective blocked topics, not protocol
        # alone. This matches the eligibility criteria in _generate_bpf_program()
        # which disables MQTT filtering when no supported topics remain.
        # `all`, not `any`: with `any`, one short topic was enough to declare
        # the MQTT policy active while the over-long ones were dropped from the
        # compiled filter — a partially applied policy reported as a whole one.
        # Every topic must be enforceable, or _generate_bpf_program refuses.
        mqtt_active = (
            l7_inspection is not None
            and l7_inspection.protocol == "mqtt"
            and bool(l7_inspection.blocked_topics)
            and all(
                len((t[:-1] if t.endswith("#") or t.endswith("+") else t).encode("utf-8")) <= 128
                for t in l7_inspection.blocked_topics
            )
        )
        s7_fcs = (
            list(l7_inspection.blocked_functions)
            if l7_inspection is not None and l7_inspection.protocol == "s7"
            else []
        )
        can_active = (
            l7_inspection is not None
            and l7_inspection.protocol == "can"
            and bool(l7_inspection.blocked_can_ids)
        )
        bpf_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}"
        drops_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_drops"
        protocol_blocks_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_protocol_blocks"
        events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_events"
        modbus_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_modbus_events"
        mqtt_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_mqtt_events"
        s7_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_s7_events"
        can_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_can_events"
        fhir_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_fhir_events"
        can_map_pinned = False
        fhir_map_pinned = False
        attached_ifaces: list[str] = []
        tmpdir = None

        # Determine if this is a CAN-specific attach (socket filter, not TC)
        is_can_attach = (
            can_active
            and l7_inspection is not None
            and l7_inspection.protocol == "can"
            and bool(l7_inspection.blocked_can_ids)
        )

        if is_can_attach:
            # A CAN attach loads the XDP CAN-ID filter and installs no tc
            # classifier at all, so the IP allow-list resolved above would be
            # accepted, recorded in the grant evidence, and never enforced.
            # Refuse instead of silently dropping it (an accepted rule is
            # enforced or the attach fails). Callers have no legitimate use
            # for both: a CAN sandbox's namespace has no route off-box.
            if network_rules:
                raise RuntimeError(
                    f"Sandbox {sandbox_id}: network_rules were supplied "
                    f"alongside CAN filtering ({len(network_rules)} rule(s)), "
                    f"but a CAN attach installs only the CAN-ID filter — the "
                    f"IP allow-list would never be enforced. Refusing rather "
                    f"than granting a policy this attach cannot apply."
                )
            # The grant evidence must describe what is actually enforced.
            blocked = ",".join(hex(i) for i in l7_inspection.blocked_can_ids)
            policy = f"can_filter:blocked_ids=[{blocked}]"

        try:
            # Step 1: Generate, compile, and load the BPF program
            if is_can_attach:
                src = self._generate_can_bpf_program(
                    l7_inspection.blocked_can_ids,
                )
            else:
                src = self._generate_bpf_program(
                    clauses,
                    allow_all_when_empty=allow_all_when_empty,
                    inspect_enabled=inspect_enabled,
                    l7_inspection=l7_inspection,
                )
            tmpdir = tempfile.mkdtemp(prefix=f"nazelo_ebpf_{sandbox_id}_")
            src_path = os.path.join(tmpdir, "egress.c")
            obj_path = os.path.join(tmpdir, "egress.o")

            with open(src_path, "w", encoding="utf-8") as f:
                f.write(src)

            # Compile with clang targeting BPF.
            #
            # The arch include directory is not optional on a Debian/Ubuntu
            # multiarch system, which is every devcontainer and most CI images:
            # `linux/bpf.h` includes `linux/types.h`, which includes
            # `asm/types.h`, and `asm/` lives under /usr/include/<triplet>/
            # there rather than /usr/include/. Without the -I the compile dies
            # with "fatal error: 'asm/types.h' file not found" — and because
            # attach fails closed, the sandbox then refuses to run the workload
            # at all. The egress filter looked broken; only the include path was.
            #
            # Added conditionally so a distribution that puts asm/ directly in
            # /usr/include (Alpine, Fedora) is not handed a directory that does
            # not exist.
            # -g emits BTF, which libbpf REQUIRES for the map definitions the
            # inspecting variant declares (`__uint(type, BPF_MAP_TYPE_RINGBUF)`
            # is a BTF-encoded declaration). Without it the load fails with
            # "BTF is required, but is missing or corrupted" — long after the
            # compile succeeded. It costs nothing on the variants that declare
            # no map.
            compile_cmd = ["clang", "-O2", "-g", "-target", "bpf"]
            arch_include = f"/usr/include/{platform.machine()}-linux-gnu"
            if os.path.isdir(arch_include):
                compile_cmd.append(f"-I{arch_include}")
            compile_cmd += ["-c", src_path, "-o", obj_path]
            # The clang→BPF compile is bounded (fail-closed: a run that cannot
            # compile its filter gets no egress). 10 s is ample on an idle host
            # but too tight on a loaded one (CI, a shared dev box), where a
            # legitimate run would then be refused. Env-overridable so load, not
            # a fixed constant, sets the bound.
            self._run_cmd(compile_cmd, timeout=_EBPF_COMPILE_TIMEOUT_S)

            # Load the compiled program into the kernel and pin it
            self._run_cmd([
                "bpftool", "prog", "load", obj_path, bpf_pin_path,
            ])

            # Pin the per-destination drop-counter map by NAME (robust to map
            # ordering) so the enforcer's own drop counts are readable at
            # teardown. Best-effort: a pin failure loses evidence, never the drop.
            try:
                _pi = json.loads(self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path, "--json",
                ]).stdout)
                for _mid in _pi.get("map_ids", []):
                    _mi = json.loads(self._run_cmd([
                        "bpftool", "map", "show", "id", str(_mid), "--json",
                    ]).stdout)
                    _name = _mi.get("name")
                    if _name == "egress_drops":
                        self._run_cmd([
                            "bpftool", "map", "pin", "id", str(_mid), drops_pin_path,
                        ])
                    elif _name == "protocol_blocks":
                        self._run_cmd([
                            "bpftool", "map", "pin", "id", str(_mid),
                            protocol_blocks_pin_path,
                        ])
                    elif _name == "egress_allowed":
                        self._run_cmd([
                            "bpftool", "map", "pin", "id", str(_mid),
                            f"/sys/fs/bpf/nazelo_{sandbox_id}_allowed",
                        ])
            except Exception:  # noqa: BLE001 — evidence is best-effort
                # Enforcement is unaffected (the program drops either way), but
                # the drop counts will not be readable at detach. Said in the
                # chain, not only in a log: detach then seals
                # `sandbox.network.blocked` with block_evidence_available=False,
                # so "no block recorded" cannot be read as "nothing blocked".
                logger.warning(
                    "could not pin egress_drops map for sandbox %s; "
                    "enforcer drop evidence will be unavailable", sandbox_id,
                    exc_info=True,
                )

            # Step 1b: Pin the ringbuf map for userspace consumption
            if inspect_enabled:
                # Discover the map id from the pinned program and pin it
                # bpftool prog show pinned <path> lists map_ids
                prog_info = self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path,
                    "--json",
                ])
                prog_data = json.loads(prog_info.stdout)
                map_ids = prog_data.get("map_ids", [])
                if map_ids:
                    self._run_cmd([
                        "bpftool", "map", "pin", "id", str(map_ids[0]),
                        events_pin_path,
                    ])
                else:
                    logger.warning(
                        "No maps found in loaded BPF program for sandbox %s; "
                        "content inspection will be unavailable",
                        sandbox_id,
                    )

            # Step 1c: Pin the Modbus block ringbuf map for userspace consumption
            if modbus_fcs and _BLOCK_EVENT_DELIVERY_SUPPORTED:
                prog_info_mb = self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path,
                    "--json",
                ])
                prog_data_mb = json.loads(prog_info_mb.stdout)
                mb_map_ids = prog_data_mb.get("map_ids", [])
                # The modbus_block_events map is the second map when inspect
                # is also enabled (events is first), or the first map otherwise.
                mb_map_idx = 1 if inspect_enabled and len(mb_map_ids) > 1 else 0
                if mb_map_idx < len(mb_map_ids):
                    self._run_cmd([
                        "bpftool", "map", "pin", "id", str(mb_map_ids[mb_map_idx]),
                        modbus_events_pin_path,
                    ])
                else:
                    logger.warning(
                        "No Modbus block map found in loaded BPF program for sandbox %s; "
                        "Modbus FC filtering evidence will be unavailable",
                        sandbox_id,
                    )

            # Step 1d: Pin the MQTT block ringbuf map for userspace consumption
            if mqtt_active and _BLOCK_EVENT_DELIVERY_SUPPORTED:
                prog_info_mq = self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path,
                    "--json",
                ])
                prog_data_mq = json.loads(prog_info_mq.stdout)
                mq_map_ids = prog_data_mq.get("map_ids", [])
                # The mqtt_block_events map index depends on how many maps
                # precede it: events (if inspect_enabled), modbus (if modbus_fcs).
                mq_map_idx = sum([inspect_enabled, bool(modbus_fcs)])
                if mq_map_idx < len(mq_map_ids):
                    self._run_cmd([
                        "bpftool", "map", "pin", "id", str(mq_map_ids[mq_map_idx]),
                        mqtt_events_pin_path,
                    ])
                else:
                    logger.warning(
                        "No MQTT block map found in loaded BPF program for sandbox %s; "
                        "MQTT topic-level filtering evidence will be unavailable",
                        sandbox_id,
                    )

            # Step 1e: Pin the S7 block ringbuf map for userspace consumption
            if s7_fcs and _BLOCK_EVENT_DELIVERY_SUPPORTED:
                prog_info_s7 = self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path,
                    "--json",
                ])
                prog_data_s7 = json.loads(prog_info_s7.stdout)
                s7_map_ids = prog_data_s7.get("map_ids", [])
                # The s7_block_events map index depends on how many maps
                # precede it: events (if inspect_enabled), mqtt (if mqtt_active),
                # modbus (if modbus_fcs).
                s7_map_idx = sum([inspect_enabled, bool(modbus_fcs), mqtt_active])
                if s7_map_idx < len(s7_map_ids):
                    self._run_cmd([
                        "bpftool", "map", "pin", "id", str(s7_map_ids[s7_map_idx]),
                        s7_events_pin_path,
                    ])
                else:
                    logger.warning(
                        "No S7 block map found in loaded BPF program for sandbox %s; "
                        "S7 FC filtering evidence will be unavailable",
                        sandbox_id,
                    )

            # Step 1f: Pin the CAN block ringbuf map for userspace consumption
            if can_active and _BLOCK_EVENT_DELIVERY_SUPPORTED:
                prog_info_can = self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path,
                    "--json",
                ])
                prog_data_can = json.loads(prog_info_can.stdout)
                can_map_ids = prog_data_can.get("map_ids", [])
                # When using the dedicated CAN BPF program (_generate_can_bpf_program),
                # can_block_events is the only map, always at index 0.
                # When using the TCP/TC program, the index depends on preceding maps.
                if is_can_attach:
                    can_map_idx = 0
                else:
                    can_map_idx = sum(
                        [inspect_enabled, bool(modbus_fcs), mqtt_active, bool(s7_fcs)]
                    )
                if can_map_idx < len(can_map_ids):
                    self._run_cmd([
                        "bpftool", "map", "pin", "id", str(can_map_ids[can_map_idx]),
                        can_events_pin_path,
                    ])
                    can_map_pinned = True
                else:
                    logger.warning(
                        "No CAN block map found in loaded BPF program for sandbox %s; "
                        "CAN ID filtering evidence will be unavailable",
                        sandbox_id,
                    )

            # Step 1g: Pin the FHIR block ringbuf map for userspace consumption
            if fhir_methods and _BLOCK_EVENT_DELIVERY_SUPPORTED:
                prog_info_fhir = self._run_cmd([
                    "bpftool", "prog", "show", "pinned", bpf_pin_path,
                    "--json",
                ])
                prog_data_fhir = json.loads(prog_info_fhir.stdout)
                fhir_map_ids = prog_data_fhir.get("map_ids", [])
                # The fhir_block_events map index depends on preceding maps:
                # events (if inspect_enabled), modbus (if modbus_fcs), mqtt,
                # s7, can — FHIR is mutually exclusive with modbus/custom but
                # follows the same ordering convention.
                fhir_map_idx = sum(
                    [inspect_enabled, bool(modbus_fcs), mqtt_active,
                     bool(s7_fcs), can_active]
                )
                if fhir_map_idx < len(fhir_map_ids):
                    self._run_cmd([
                        "bpftool", "map", "pin", "id", str(fhir_map_ids[fhir_map_idx]),
                        fhir_events_pin_path,
                    ])
                    fhir_map_pinned = True
                else:
                    logger.warning(
                        "No FHIR block map found in loaded BPF program for sandbox %s; "
                        "FHIR method filtering evidence will be unavailable",
                        sandbox_id,
                    )

            # Step 2: Discover egress interfaces (or use explicit override)
            if inspection_interface is not None:
                interfaces = [inspection_interface]
            else:
                interfaces = self._discover_egress_interfaces(netns_pid)

            # Which tc hook carries the sandbox's OUTBOUND traffic.
            #
            # On an ordinary interface inside the sandbox's own namespace it is
            # egress, and that is the whole story. On a TAP it is the opposite:
            # the sandbox is the far side, so a frame it sends is written into
            # the tap by the VMM and the kernel sees it ARRIVE — ingress. A
            # filter on the tap's egress hook polices what the host sends TO the
            # sandbox, which is the reverse of an allow-list of destinations: it
            # lets every outbound packet through unfiltered, and then drops the
            # replies, whose ports are swapped and so match no clause.
            hook = "ingress" if inspection_interface_is_tap else "egress"
            if inspection_interface_is_tap:
                self._refuse_if_not_a_tap(netns_pid, interfaces[0], sandbox_id)
            if not interfaces:
                raise RuntimeError(
                    f"No enforceable network interfaces found in namespace of pid {netns_pid} "
                    f"for sandbox {sandbox_id}. Refusing to grant egress — fail closed."
                )

            # Step 3: Attach the BPF program
            if is_can_attach:
                # CAN path: the generated program is BPF_PROG_TYPE_XDP
                # (SEC("xdp")), so it is attached to the SocketCAN device
                # via XDP — not via TC (CAN is Layer-2, non-IP). The program
                # type and this attach mechanism agree by construction.
                can_iface = interfaces[0]
                self._run_cmd([
                    "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                    "bpftool", "net", "attach", "xdp",
                    "pinned", bpf_pin_path,
                    "dev", can_iface,
                ])
                attached_ifaces.append(can_iface)
            else:
                # TCP/IP path: Add clsact qdisc and attach BPF filter on each interface
                # Covers both IPv4 and IPv6 since the classifier inspects
                # the EtherType header directly.
                try:
                    for iface in interfaces:
                        self._run_cmd([
                            "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                            "tc", "qdisc", "add", "dev", iface, "clsact",
                        ])
                        self._run_cmd([
                            "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                            "tc", "filter", "add", "dev", iface, hook,
                            "bpf", "da", "pinned", bpf_pin_path,
                        ])
                        attached_ifaces.append(iface)
                except Exception:
                    # Rollback already-attached interfaces before re-raising
                    for rollback_iface in attached_ifaces:
                        try:
                            self._run_cmd([
                                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                                "tc", "filter", "del", "dev", rollback_iface, hook,
                            ])
                        except Exception:
                            pass
                        try:
                            self._run_cmd([
                                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                                "tc", "qdisc", "del", "dev", rollback_iface, "clsact",
                            ])
                        except Exception:
                            pass
                    raise

        except Exception as exc:
            # Atomic rollback: undo any partially-completed steps
            logger.error(
                "Failed to attach eBPF egress for sandbox %s: %s — rolling back",
                sandbox_id,
                exc,
            )
            if attached_ifaces:
                if is_can_attach:
                    for rollback_iface in attached_ifaces:
                        try:
                            self._run_cmd([
                                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                                "bpftool", "net", "detach", "xdp",
                                "dev", rollback_iface,
                            ])
                        except Exception:
                            pass
                else:
                    for rollback_iface in attached_ifaces:
                        try:
                            self._run_cmd([
                                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                                "tc", "filter", "del", "dev", rollback_iface, hook,
                            ])
                        except Exception:
                            pass
                        try:
                            self._run_cmd([
                                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                                "tc", "qdisc", "del", "dev", rollback_iface, "clsact",
                            ])
                        except Exception:
                            pass
            # Every object this attach may have pinned, not only those it
            # remembered pinning: a map pinned by a step that then failed was
            # left in /sys/fs/bpf, for good, by a rollback that skipped it.
            for pin in pinned_paths(sandbox_id):
                try:
                    os.unlink(pin)
                except FileNotFoundError:
                    pass
                except OSError:
                    logger.warning("Rollback: failed to unpin %s", pin)
            raise RuntimeError(
                f"eBPF egress attachment failed for sandbox {sandbox_id}: {exc}. "
                f"Network egress NOT granted — fail closed."
            ) from exc
        finally:
            # Clean up temporary build artifacts
            if tmpdir is not None:
                try:
                    shutil.rmtree(tmpdir, ignore_errors=True)
                except Exception:
                    pass

        # Attachment succeeded — record state and evidence
        self._active[sandbox_id] = netns_pid
        self._attached_interfaces[sandbox_id] = attached_ifaces
        self._attached_hook[sandbox_id] = hook
        if is_can_attach:
            self._can_attached.add(sandbox_id)

        self._verifier.record_sandbox_event(
            "sandbox.network.grant",
            {
                "sandbox_id": sandbox_id,
                "netns_pid": netns_pid,
                "policy": policy,
                # Always False: _refuse_unreadable_inspection() rejects the
                # capability outright, because the ring buffer its events land
                # in cannot be read back by this reader.
                "inspect_enabled": False,
                # The L7 deny rules are enforced in-kernel, but the block
                # events they emit go to the same unreadable ring buffer — so
                # a blocked write IS stopped and is NOT attested. Say so here
                # rather than let a reader infer that no block event means no
                # block happened.
                "block_evidence_available": False,
                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            },
        )

        # Start inspection consumer if egress:inspect is requested
        if "egress:inspect" in capabilities:
            consumer = _InspectionConsumer(
                sandbox_id=sandbox_id,
                netns_pid=netns_pid,
                capabilities=capabilities,
                verifier=self._verifier,
            )
            consumer.start()
            self._inspectors[sandbox_id] = consumer

        # Start Modbus block consumer if FC filtering is active
        if modbus_fcs and _BLOCK_EVENT_DELIVERY_SUPPORTED:
            iface_for_modbus = attached_ifaces[0] if attached_ifaces else "lo"
            mb_consumer = _ModbusBlockConsumer(
                sandbox_id=sandbox_id,
                netns_pid=netns_pid,
                interface=iface_for_modbus,
                verifier=self._verifier,
            )
            mb_consumer.start()
            self._modbus_inspectors[sandbox_id] = mb_consumer

        # Start MQTT block consumer if MQTT filtering is active
        if mqtt_active and _BLOCK_EVENT_DELIVERY_SUPPORTED:
            iface_for_mqtt = attached_ifaces[0] if attached_ifaces else "lo"
            mqtt_consumer = _MqttBlockConsumer(
                sandbox_id=sandbox_id,
                netns_pid=netns_pid,
                interface=iface_for_mqtt,
                verifier=self._verifier,
            )
            mqtt_consumer.start()
            self._mqtt_inspectors[sandbox_id] = mqtt_consumer

        # Start S7 block consumer if S7 FC filtering is active
        if s7_fcs and _BLOCK_EVENT_DELIVERY_SUPPORTED:
            iface_for_s7 = attached_ifaces[0] if attached_ifaces else "lo"
            s7_consumer = _S7BlockConsumer(
                sandbox_id=sandbox_id,
                netns_pid=netns_pid,
                interface=iface_for_s7,
                verifier=self._verifier,
            )
            s7_consumer.start()
            self._s7_inspectors[sandbox_id] = s7_consumer

        # Start CAN block consumer only if CAN map was successfully pinned
        if can_active and can_map_pinned and _BLOCK_EVENT_DELIVERY_SUPPORTED:
            iface_for_can = attached_ifaces[0] if attached_ifaces else "vcan0"
            can_consumer = _CANBlockConsumer(
                sandbox_id=sandbox_id,
                interface=iface_for_can,
                verifier=self._verifier,
            )
            can_consumer.start()
            self._can_inspectors[sandbox_id] = can_consumer

        # Start FHIR block consumer if FHIR method filtering is active
        if fhir_active and fhir_map_pinned and _BLOCK_EVENT_DELIVERY_SUPPORTED:
            iface_for_fhir = attached_ifaces[0] if attached_ifaces else "lo"
            fhir_consumer = _FhirBlockConsumer(
                sandbox_id=sandbox_id,
                netns_pid=netns_pid,
                interface=iface_for_fhir,
                verifier=self._verifier,
            )
            fhir_consumer.start()
            self._fhir_inspectors[sandbox_id] = fhir_consumer

    def resolved_hosts(self, sandbox_id: str) -> dict[str, tuple[str, ...]]:
        """The hostname → address map the attached filter was compiled from.

        The caller writes it into the sandbox as ``/etc/hosts`` so the workload
        resolves the manifest's names locally, without a DNS query. Two things
        follow, and both are the point:

        * DNS stays closed. A resolver is a destination like any other, and
          leaving UDP/53 open to satisfy name lookups would reopen the
          tunnelling channel this filter exists to close.
        * The workload and the filter cannot disagree. They share one
          resolution, so a name that moves between the attach and the connect
          cannot send the workload to an address its own policy drops.
        """
        return dict(self._resolved_hosts.get(sandbox_id, {}))

    def reconfigure(self, sandbox_id: str, netns_pid: int, network_rules: tuple) -> None:
        """Atomically swap the running egress filter to a NEW (reduced) allow-list
        — ``permit ∩ Overlay`` — with no window where the old and new policies both
        apply or neither does. This is the enforcement side of JAQ adaptive
        containment: when drift signs a tightening overlay, the kernel is
        re-programmed live, mid-run.

        ``tc filter replace`` is a single netlink operation: the egress hook goes
        from the old program to the new one in one step, never through 'no filter'.
        Fail-closed: if the new filter cannot be built or loaded, this raises and
        the OLD filter stays in force — a run is never left un-governed by a failed
        tightening. When the running filter's pref/handle cannot be read, the new
        program is added ahead of it instead of "replacing" by defaults (which
        adds beside it). Either way the hook is read back afterwards, and a first
        filter that is not the new program raises — and is sealed as
        ``sandbox.network.reconfigure_failed``. CAN attaches (Layer-2) cannot be
        reconfigured with IP rules.
        """
        if sandbox_id not in self._active:
            raise RuntimeError(
                f"reconfigure: sandbox {sandbox_id} has no attached egress filter")
        if sandbox_id in self._can_attached:
            raise RuntimeError(
                f"reconfigure: sandbox {sandbox_id} is a CAN attach; an IP "
                f"allow-list cannot replace a Layer-2 CAN-ID filter")

        from nazelo.network_rules import exclude_host_reach, resolve_rules

        clauses = exclude_host_reach(resolve_rules(network_rules), _host_exclusions())
        # Reduction-only overlay: the L3/L4 allow-list, no inspection maps (the
        # base program's evidence maps keep counting; the overlay only narrows).
        src = self._generate_bpf_program(
            clauses, allow_all_when_empty=False, inspect_enabled=False,
            l7_inspection=None)

        tmpdir = tempfile.mkdtemp(prefix=f"nazelo_rcfg_{sandbox_id}_")
        rcfg_pin = f"/sys/fs/bpf/nazelo_{sandbox_id}_rcfg"
        try:
            src_path = os.path.join(tmpdir, "egress.c")
            obj_path = os.path.join(tmpdir, "egress.o")
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(src)
            compile_cmd = ["clang", "-O2", "-g", "-target", "bpf"]
            arch_include = f"/usr/include/{platform.machine()}-linux-gnu"
            if os.path.isdir(arch_include):
                compile_cmd.append(f"-I{arch_include}")
            compile_cmd += ["-c", src_path, "-o", obj_path]
            self._run_cmd(compile_cmd, timeout=_EBPF_COMPILE_TIMEOUT_S)

            # A load can only pin to a free path; clear any residue from a prior
            # reconfigure before loading the new program.
            try:
                os.unlink(rcfg_pin)
            except OSError:
                pass
            self._run_cmd(["bpftool", "prog", "load", obj_path, rcfg_pin])
            new_id = self._pinned_prog_id(rcfg_pin)

            interfaces = self._attached_interfaces.get(sandbox_id, [])
            hook = self._attached_hook.get(sandbox_id, "egress")
            for iface in interfaces:
                pref, handle = self._egress_filter_ref(netns_pid, iface, hook)
                cmd = ["nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                       "tc", "filter"]
                if pref and handle:
                    # The running filter, swapped in place in one operation.
                    cmd += ["replace", "dev", iface, hook, "pref", pref,
                            "handle", handle]
                else:
                    # Its pref/handle could not be read. A `replace` without
                    # them does not replace: it ADDS a filter beside the old
                    # one, and the old, wider program can still answer first —
                    # the tightening reported done and not in force. Instead the
                    # new program goes in AHEAD of whatever is there (pref 1 is
                    # consulted first, and a direct-action verdict ends the
                    # walk), which is in force whatever the old filter is.
                    cmd += ["add", "dev", iface, hook, "pref", "1"]
                cmd += ["bpf", "da", "pinned", rcfg_pin]
                self._run_cmd(cmd)
                # Checked, not assumed: the first filter the hook consults must
                # now be the program just loaded.
                first = self._first_filter_prog_id(netns_pid, iface, hook)
                if new_id is None or first != new_id:
                    raise RuntimeError(
                        f"reconfigure: sandbox {sandbox_id} on {iface}: the hook's "
                        f"first filter runs program {first}, not the tightened one "
                        f"({new_id}). The tightening is NOT in force.")
        except Exception as exc:
            # The JAQ tick that called this swallows what it raises, so the
            # chain is where a tightening that did not take is said.
            self._verifier.record_sandbox_event(
                "sandbox.network.reconfigure_failed",
                {"sandbox_id": sandbox_id, "netns_pid": netns_pid,
                 "error": str(exc)[:500], "outcome": "failed",
                 "timestamp": datetime.now(tz=timezone.utc).isoformat()})
            raise
        finally:
            # The tc hook holds its own reference to the loaded program, so the
            # pin is no longer needed once the replace succeeded — unpin it to
            # avoid leaking a pin per reconfigure. On a failed load the pin may
            # not exist; ignore.
            try:
                os.unlink(rcfg_pin)
            except OSError:
                pass
            shutil.rmtree(tmpdir, ignore_errors=True)

        self._verifier.record_sandbox_event(
            "sandbox.network.reconfigured",
            {
                "sandbox_id": sandbox_id,
                "netns_pid": netns_pid,
                "policy": f"network_rules:[{', '.join(str(r) for r in network_rules)}]",
                "atomic": True,
                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            },
        )

    def _refuse_if_not_a_tap(self, netns_pid: int, iface: str,
                             sandbox_id: str) -> None:
        """Fail closed when *iface* is claimed to be a tap and is not.

        The claim decides which tc hook carries the sandbox's outbound traffic.
        Get it wrong and the filter polices the opposite direction: every
        outbound packet leaves unfiltered while the replies are dropped. That
        looks like a broken network, not like an open one, so nobody goes
        looking for a missing filter. Checking the device kind costs one
        command and turns a silent inversion into a refusal.
        """
        try:
            out = self._run_cmd([
                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                "ip", "-details", "link", "show", "dev", iface,
            ]).stdout
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                f"Cannot read the kind of interface {iface!r} for sandbox "
                f"{sandbox_id} ({exc}). It was declared a tap, and that decides "
                f"which direction is filtered. Refusing to attach — fail closed."
            ) from exc
        # A tap reports "tun type tap"; a tun reports "tun type tun" and
        # carries no Ethernet header, so it is not this either.
        if "tun type tap" not in out:
            raise RuntimeError(
                f"Interface {iface!r} for sandbox {sandbox_id} was declared a "
                f"tap but the kernel does not report one. On a tap the "
                f"sandbox's outbound traffic arrives as INGRESS; on anything "
                f"else it leaves as egress. Attaching on the wrong assumption "
                f"would let every outbound packet through. Refusing — fail "
                f"closed."
            )

    def _pinned_prog_id(self, pin: str) -> Optional[int]:
        """The kernel id of the program pinned at *pin*, ``None`` if unreadable."""
        try:
            info = json.loads(self._run_cmd(
                ["bpftool", "prog", "show", "pinned", pin, "--json"]).stdout)
            return int(info["id"])
        except Exception:  # noqa: BLE001 — None fails the check that reads it
            return None

    def _first_filter_prog_id(self, netns_pid: int, iface: str,
                              hook: str = "egress") -> Optional[int]:
        """The program id of the filter *hook* consults first on *iface* (the
        lowest pref), ``None`` when it cannot be read."""
        import re

        try:
            out = self._run_cmd([
                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                "tc", "filter", "show", "dev", iface, hook,
            ]).stdout
        except Exception:  # noqa: BLE001
            return None
        best: Optional[tuple[int, int]] = None
        for line in out.splitlines():
            m_pref = re.search(r"pref (\d+)", line)
            m_id = re.search(r"\bid (\d+)", line)
            if m_pref and m_id:
                entry = (int(m_pref.group(1)), int(m_id.group(1)))
                if best is None or entry[0] < best[0]:
                    best = entry
        return best[1] if best else None

    def _egress_filter_ref(self, netns_pid: int, iface: str,
                           hook: str = "egress"):
        """The (pref, handle) of the egress bpf filter on ``iface`` — what
        ``tc filter replace`` needs to swap that exact filter in place. Returns
        ``(None, None)`` if it cannot be read (replace then uses the defaults)."""
        import re

        try:
            out = self._run_cmd([
                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                "tc", "filter", "show", "dev", iface, hook,
            ]).stdout
        except Exception:  # noqa: BLE001
            return (None, None)
        pref = re.search(r"pref (\d+)", out)
        handle = re.search(r"handle (0x[0-9a-f]+)", out)
        return (pref.group(1) if pref else None,
                handle.group(1) if handle else None)

    def detach(self, sandbox_id: str, netns_pid: int,
               netns_path: Optional[str] = None) -> None:
        """Remove the eBPF egress filter for *sandbox_id*.

        Safe to call even if no filter was attached (idempotent).

        *netns_path* names the namespace when the process *netns_pid* is gone:
        a caller that stops its workload BEFORE removing the filter — the only
        safe order — keeps the namespace by an open descriptor and passes
        ``/proc/<own pid>/fd/<fd>`` here.
        """
        if sandbox_id not in self._active:
            return
        ns = netns_path or f"/proc/{netns_pid}/ns/net"

        logger.info(
            "Detaching eBPF egress filter for sandbox %s (pid %d)",
            sandbox_id,
            netns_pid,
        )

        # Stop the FHIR block consumer (if running)
        fhir_consumer = self._fhir_inspectors.pop(sandbox_id, None)
        if fhir_consumer is not None:
            fhir_consumer.stop()

        # Stop the CAN block consumer (if running)
        can_consumer = self._can_inspectors.pop(sandbox_id, None)
        if can_consumer is not None:
            can_consumer.stop()

        # Stop the S7 block consumer (if running)
        s7_consumer = self._s7_inspectors.pop(sandbox_id, None)
        if s7_consumer is not None:
            s7_consumer.stop()

        # Stop the MQTT block consumer (if running)
        mqtt_consumer = self._mqtt_inspectors.pop(sandbox_id, None)
        if mqtt_consumer is not None:
            mqtt_consumer.stop()

        # Stop the Modbus block consumer (if running)
        mb_consumer = self._modbus_inspectors.pop(sandbox_id, None)
        if mb_consumer is not None:
            mb_consumer.stop()

        # Stop the inspection consumer (if running)
        consumer = self._inspectors.pop(sandbox_id, None)
        if consumer is not None:
            consumer.stop()

        # Step 1: Remove BPF attachment from all attached interfaces
        self._resolved_hosts.pop(sandbox_id, None)
        interfaces = self._attached_interfaces.pop(sandbox_id, ["lo"])
        hook = self._attached_hook.pop(sandbox_id, "egress")
        is_can = sandbox_id in self._can_attached
        self._can_attached.discard(sandbox_id)

        if is_can:
            # CAN path: detach XDP/socket filter (no TC involved)
            for iface in interfaces:
                try:
                    self._run_cmd([
                        "nsenter", f"--net={ns}", "--",
                        "bpftool", "net", "detach", "xdp",
                        "dev", iface,
                    ])
                except Exception:
                    logger.debug("CAN BPF detach failed for %s/%s", sandbox_id, iface)
        else:
            # TCP/IP path: remove tc filter and qdisc
            for iface in interfaces:
                try:
                    self._run_cmd([
                        "nsenter", f"--net={ns}", "--",
                        "tc", "filter", "del", "dev", iface, hook,
                    ])
                except Exception:
                    logger.debug("tc filter del failed for %s/%s", sandbox_id, iface)

                try:
                    self._run_cmd([
                        "nsenter", f"--net={ns}", "--",
                        "tc", "qdisc", "del", "dev", iface, "clsact",
                    ])
                except Exception:
                    logger.debug("tc qdisc del failed for %s/%s", sandbox_id, iface)

        # Step 2a-drops: collect the enforcer's OWN drop counts and seal them
        # BEFORE any map is torn down. This is the enforcer observing the block
        # (distinct from the workload's self-report). Best-effort: a collection
        # failure loses evidence, never enforcement — the drops already happened
        # in-kernel. Emitted before sandbox.destroy and before the map is unpinned.
        drops_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_drops"
        _drops, _drop_ok = self._read_drop_counts(drops_pin_path)
        # Sealed when there are drops, AND when they could not be read: an
        # empty chain must not read as "nothing was blocked" when the truth is
        # "the counts were lost" (the map was not pinned, or its dump failed).
        if _drops or not _drop_ok:
            self._verifier.record_sandbox_event(
                "sandbox.network.blocked",
                {
                    "sandbox_id": sandbox_id,
                    "drops": _drops,
                    "block_evidence_available": _drop_ok,
                    "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                },
            )
        # Seal the enforcer's OWN allowed-egress volume per destination (the
        # egress_allowed counter) BEFORE the map is unpinned, so JAQ adaptive
        # containment can judge drift on what the workload actually sent — a real
        # observation, not the count of decisions. Best-effort; keyed by IP with
        # the resolved host name attached where known.
        _allowed = self.allowed_egress_counts(sandbox_id)
        if _allowed:
            _hosts = {}
            try:
                for _h, _ips in (self.resolved_hosts(sandbox_id) or {}).items():
                    for _ip in _ips:
                        _hosts[_ip] = _h
            except Exception:  # noqa: BLE001
                pass
            self._verifier.record_sandbox_event(
                "sandbox.egress.allowed",
                {
                    "sandbox_id": sandbox_id,
                    "volumes": [{"dst": _ip, "host": _hosts.get(_ip),
                                 "bytes": _b} for _ip, _b in _allowed.items()],
                    "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                },
            )
        try:
            os.unlink(drops_pin_path)
        except OSError:
            logger.debug("drops map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2a-proto: seal the enforcer's OT protocol-block counts (Modbus
        # function codes it blocked, etc.) — proof the policy took effect at the
        # PROTOCOL boundary. Same best-effort, before the map is unpinned.
        protocol_blocks_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_protocol_blocks"
        _pblocks, _pb_ok = self._read_protocol_blocks(protocol_blocks_pin_path)
        # As for the drops — except that only OT programs pin this map, so its
        # absence is "not applicable"; a map that exists and cannot be read is
        # lost evidence, and sealed as such.
        if _pblocks or (not _pb_ok and os.path.exists(protocol_blocks_pin_path)):
            self._verifier.record_sandbox_event(
                "sandbox.protocol.blocked",
                {
                    "sandbox_id": sandbox_id,
                    "blocks": _pblocks,
                    "block_evidence_available": _pb_ok,
                    "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                },
            )
        try:
            os.unlink(protocol_blocks_pin_path)
        except OSError:
            logger.debug("protocol_blocks map unpin failed for %s", sandbox_id)

        # Step 2a-fhir: Unpin the FHIR block events ringbuf map (if present)
        fhir_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_fhir_events"
        try:
            os.unlink(fhir_events_pin_path)
        except OSError:
            logger.debug("FHIR events map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2a-can: Unpin the CAN block events ringbuf map (if present)
        can_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_can_events"
        try:
            os.unlink(can_events_pin_path)
        except OSError:
            logger.debug("CAN events map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2a-0: Unpin the S7 block events ringbuf map (if present)
        s7_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_s7_events"
        try:
            os.unlink(s7_events_pin_path)
        except OSError:
            logger.debug("S7 events map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2a-1: Unpin the MQTT block events ringbuf map (if present)
        mqtt_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_mqtt_events"
        try:
            os.unlink(mqtt_events_pin_path)
        except OSError:
            logger.debug("MQTT events map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2a-2: Unpin the Modbus block events ringbuf map (if present)
        modbus_events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_modbus_events"
        try:
            os.unlink(modbus_events_pin_path)
        except OSError:
            logger.debug("Modbus events map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2b: Unpin the events ringbuf map (if present)
        events_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_events"
        try:
            os.unlink(events_pin_path)
        except OSError:
            logger.debug("Events map unpin failed for %s (may not exist)", sandbox_id)

        # Step 2c: Unpin the allowed-egress telemetry counter (JAQ live view).
        allowed_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}_allowed"
        try:
            os.unlink(allowed_pin_path)
        except OSError:
            logger.debug("allowed-egress map unpin failed for %s", sandbox_id)

        # Step 3: Unpin the BPF program
        bpf_pin_path = f"/sys/fs/bpf/nazelo_{sandbox_id}"
        try:
            os.unlink(bpf_pin_path)
        except OSError:
            logger.debug("BPF unpin failed for %s (may already be removed)", sandbox_id)

        del self._active[sandbox_id]

        self._verifier.record_sandbox_event(
            "sandbox.network.revoke",
            {
                "sandbox_id": sandbox_id,
                "netns_pid": netns_pid,
                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            },
        )

    def _read_drop_counts(self, drops_pin_path: str):
        """Read the enforcer's drop-evidence map, or ``([], False)``.

        Returns ``(drops, ok)`` where each drop is
        ``{"family", "dst", "proto", "dport", "reason", "dropped_packets"}``
        (plus a ``dst_ip`` alias for IPv4, back-compat), and ``ok`` is whether the
        map read succeeded (``block_evidence_available``). The key is the v2
        ``struct drop_key`` the kernel stores little-endian; the value is a u64
        packet count. All best-effort — never raises.
        """
        import ipaddress

        if not os.path.exists(drops_pin_path):
            return [], False
        try:
            out = self._run_cmd([
                "bpftool", "map", "dump", "pinned", drops_pin_path, "--json",
            ]).stdout
            rows = json.loads(out)
        except Exception:  # noqa: BLE001 — evidence is best-effort
            return [], False

        def _w(kb, o):  # a little-endian u32 word at byte offset o
            return kb[o] | (kb[o + 1] << 8) | (kb[o + 2] << 16) | (kb[o + 3] << 24)

        proto_names = {6: "tcp", 17: "udp"}
        reason_names = {
            1: "no_allow_clause",
            2: "non_tcp_udp_ipv4",
            3: "unsupported_ipv6_extension_header",
            4: "blocked_icmpv6",
            5: "truncated_or_fragmented",
        }
        drops = []
        for row in rows:
            try:
                kb = [int(x, 16) for x in row.get("key", [])]
                vb = [int(x, 16) for x in row.get("value", [])]
                if len(kb) < 24:
                    continue
                family, proto, reason = kb[0], kb[1], kb[2]
                dport = kb[4] | (kb[5] << 8)
                count = sum(b << (8 * i) for i, b in enumerate(vb))
                if not count:
                    continue
                if family == 4:
                    dst = str(ipaddress.IPv4Address(_w(kb, 8)))
                    fam = "ipv4"
                elif family == 6:
                    v6 = (_w(kb, 8) << 96) | (_w(kb, 12) << 64) | (_w(kb, 16) << 32) | _w(kb, 20)
                    dst = str(ipaddress.IPv6Address(v6))
                    fam = "ipv6"
                else:
                    continue  # unknown family — enforced, but not keyable here
                d = {
                    "family": fam,
                    "dst": dst,
                    "proto": proto_names.get(proto, str(proto)),
                    "dport": dport,
                    "reason": reason_names.get(reason, str(reason)),
                    "dropped_packets": count,
                }
                if fam == "ipv4":
                    d["dst_ip"] = dst  # back-compat alias
                drops.append(d)
            except (ValueError, TypeError):
                continue
        return drops, True

    def allowed_egress_counts(self, sandbox_id: str) -> dict:
        """Live per-destination ALLOWED-egress byte counts, ``{dst_ip: bytes}``.

        Reads the enforcer's own ``egress_allowed`` map (pinned at attach) so JAQ
        can watch how much a workload is actually sending where WHILE it runs — a
        destination whose volume climbs far above baseline is drift. Best-effort:
        returns ``{}`` if the map is unavailable (never raises), so a missing
        counter reads as 'no telemetry', never as 'no egress'."""
        import ipaddress

        pin = f"/sys/fs/bpf/nazelo_{sandbox_id}_allowed"
        if not os.path.exists(pin):
            return {}
        try:
            rows = json.loads(self._run_cmd([
                "bpftool", "map", "dump", "pinned", pin, "--json",
            ]).stdout)
        except Exception:  # noqa: BLE001 — telemetry is best-effort
            return {}

        def _w(kb, o):
            return kb[o] | (kb[o + 1] << 8) | (kb[o + 2] << 16) | (kb[o + 3] << 24)

        counts: dict = {}
        for row in rows:
            try:
                kb = [int(x, 16) for x in row.get("key", [])]
                vb = [int(x, 16) for x in row.get("value", [])]
                if len(kb) < 24:
                    continue
                family = kb[0]
                nbytes = sum(b << (8 * i) for i, b in enumerate(vb))
                if not nbytes:
                    continue
                if family == 4:
                    dst = str(ipaddress.IPv4Address(_w(kb, 8)))
                elif family == 6:
                    v6 = ((_w(kb, 8) << 96) | (_w(kb, 12) << 64)
                          | (_w(kb, 16) << 32) | _w(kb, 20))
                    dst = str(ipaddress.IPv6Address(v6))
                else:
                    continue
                counts[dst] = counts.get(dst, 0) + nbytes
            except (ValueError, TypeError):
                continue
        return counts

    def _read_protocol_blocks(self, pin_path: str):
        """Read the sealed OT protocol-block counter, or ``([], False)``.

        Each block is ``{"protocol", "function_code", "reason", "blocked_ops"}``
        — the enforcer's own count of forbidden protocol operations it blocked
        (e.g. Modbus function codes). Key is ``struct proto_block_key
        {u8 kind; u8 code; u16 pad}``; value a u64 count. Best-effort — never
        raises. This is the OT differentiator: proof the policy took effect at
        the PROTOCOL boundary, not just the IP one.
        """
        if not os.path.exists(pin_path):
            return [], False
        try:
            out = self._run_cmd([
                "bpftool", "map", "dump", "pinned", pin_path, "--json",
            ]).stdout
            rows = json.loads(out)
        except Exception:  # noqa: BLE001 — evidence is best-effort
            return [], False

        kinds = {1: "modbus", 2: "s7", 3: "mqtt", 4: "fhir", 5: "can"}
        blocks = []
        for row in rows:
            try:
                kb = [int(x, 16) for x in row.get("key", [])]
                vb = [int(x, 16) for x in row.get("value", [])]
                if len(kb) < 4:
                    continue
                kind, code = kb[0], kb[1]
                count = sum(b << (8 * i) for i, b in enumerate(vb))
                if not count:
                    continue
                blocks.append({
                    "protocol": kinds.get(kind, str(kind)),
                    "function_code": code,
                    "reason": "forbidden_operation",
                    "blocked_ops": count,
                })
            except (ValueError, TypeError):
                continue
        return blocks, True

    def inspect_egress(
        self,
        sandbox_id: str,
        data_sample: bytes,
        capabilities: frozenset[str],
    ) -> None:
        """Run content-aware inspection on *data_sample* if enabled.

        Inspection is only performed when ``"egress:inspect"`` is present
        in *capabilities*.
        """
        if "egress:inspect" not in capabilities:
            return
        _inspect_egress_content(data_sample, sandbox_id, self._verifier)


# ---------------------------------------------------------------------------
# Inspection consumer — reads eBPF ring-buffer events in a background thread
# ---------------------------------------------------------------------------


class _InspectionConsumer:
    """Background thread that reads outbound payload samples from the eBPF
    ring-buffer map and feeds them into :func:`_inspect_egress_content`.

    The eBPF program emits ``struct egress_event { char data[1024]; __u32 len; }``
    records into a ``BPF_MAP_TYPE_RINGBUF`` map pinned at
    ``/sys/fs/bpf/nazelo_{sandbox_id}_events``.  This consumer drains the
    ring buffer using ``bpftool map dump`` and parses the raw binary output.

    Lifecycle is managed by :meth:`EbpfEgressController.attach` (start)
    and :meth:`EbpfEgressController.detach` (stop).
    """

    _RINGBUF_PIN = "/sys/fs/bpf/nazelo_{sandbox_id}_events"
    # Must match the eBPF struct: 1024-byte data buffer + 4-byte __u32 len.
    _EVENT_DATA_SIZE = EbpfEgressController._SAMPLE_BUF_SIZE
    _EVENT_STRUCT_SIZE = _EVENT_DATA_SIZE + 4  # data[1024] + __u32 len

    def __init__(
        self,
        sandbox_id: str,
        netns_pid: int,
        capabilities: frozenset[str],
        verifier: EvidenceRecorder,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._netns_pid = netns_pid
        self._capabilities = capabilities
        self._verifier = verifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background inspection thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._consume_loop,
            name=f"ebpf-inspect-{self._sandbox_id}",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started inspection consumer for sandbox %s", self._sandbox_id,
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                logger.warning(
                    "Inspection consumer thread for %s did not stop within timeout",
                    self._sandbox_id,
                )
            self._thread = None
        logger.info(
            "Stopped inspection consumer for sandbox %s", self._sandbox_id,
        )

    @staticmethod
    def _parse_ringbuf_events(raw: bytes, event_struct_size: int, data_size: int) -> list[bytes]:
        """Extract payload samples from raw ``bpftool map dump`` output.

        ``bpftool map dump --raw pinned <path>`` writes raw ring-buffer
        records back-to-back.  Each record is ``struct egress_event``
        (1024-byte ``data`` followed by a little-endian ``__u32 len``).
        Returns a list of ``bytes`` payloads trimmed to their actual
        length.
        """
        events: list[bytes] = []
        offset = 0
        while offset + event_struct_size <= len(raw):
            chunk = raw[offset : offset + event_struct_size]
            # Last 4 bytes are __u32 len (little-endian)
            payload_len = struct.unpack_from("<I", chunk, data_size)[0]
            if payload_len > data_size:
                payload_len = data_size
            if payload_len > 0:
                events.append(chunk[:payload_len])
            offset += event_struct_size
        return events

    def _consume_loop(self) -> None:
        """Poll for eBPF ring-buffer events and run content inspection."""
        ringbuf_path = self._RINGBUF_PIN.format(sandbox_id=self._sandbox_id)

        while not self._stop_event.is_set():
            try:
                # Drain the ring buffer — raw binary dump of all pending
                # egress_event structs.
                result = subprocess.run(
                    [
                        "bpftool", "map", "dump", "pinned", ringbuf_path,
                        "--raw",
                    ],
                    capture_output=True,
                    timeout=2,
                )
                if result.returncode == 0 and result.stdout:
                    events = self._parse_ringbuf_events(
                        result.stdout,
                        self._EVENT_STRUCT_SIZE,
                        self._EVENT_DATA_SIZE,
                    )
                    for payload in events:
                        _inspect_egress_content(
                            payload,
                            self._sandbox_id,
                            self._verifier,
                        )
            except subprocess.TimeoutExpired:
                pass
            except (subprocess.SubprocessError, OSError) as exc:
                if not self._stop_event.is_set():
                    logger.debug(
                        "Inspection read error for %s: %s",
                        self._sandbox_id,
                        exc,
                    )

            # Brief sleep between polls
            self._stop_event.wait(timeout=0.5)


# ---------------------------------------------------------------------------
# Modbus block consumer — reads blocked FC events from eBPF ring buffer
# ---------------------------------------------------------------------------


class _ModbusBlockConsumer:
    """Background thread that reads Modbus function-code block events from the
    eBPF ring-buffer map and emits evidence via :class:`EvidenceRecorder`.

    The eBPF program emits ``struct modbus_block_event { __u8 function_code;
    __u8 _pad[3]; }`` records into a ``BPF_MAP_TYPE_RINGBUF`` map pinned at
    ``/sys/fs/bpf/nazelo_{sandbox_id}_modbus_events``.

    Lifecycle is managed by :meth:`EbpfEgressController.attach` (start)
    and :meth:`EbpfEgressController.detach` (stop).
    """

    _RINGBUF_PIN = "/sys/fs/bpf/nazelo_{sandbox_id}_modbus_events"
    # Must match the eBPF struct: 1 byte FC + 3 bytes padding.
    _EVENT_STRUCT_SIZE = 4

    def __init__(
        self,
        sandbox_id: str,
        netns_pid: int,
        interface: str,
        verifier: EvidenceRecorder,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._netns_pid = netns_pid
        self._interface = interface
        self._verifier = verifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background Modbus block event consumer thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._consume_loop,
            name=f"ebpf-modbus-block-{self._sandbox_id}",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started Modbus block consumer for sandbox %s", self._sandbox_id,
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                logger.warning(
                    "Modbus block consumer thread for %s did not stop within timeout",
                    self._sandbox_id,
                )
            self._thread = None
        logger.info(
            "Stopped Modbus block consumer for sandbox %s", self._sandbox_id,
        )

    def _consume_loop(self) -> None:
        """Poll for eBPF ring-buffer Modbus block events and emit evidence."""
        ringbuf_path = self._RINGBUF_PIN.format(sandbox_id=self._sandbox_id)

        while not self._stop_event.is_set():
            try:
                result = subprocess.run(
                    [
                        "bpftool", "map", "dump", "pinned", ringbuf_path,
                        "--raw",
                    ],
                    capture_output=True,
                    timeout=2,
                )
                if result.returncode == 0 and result.stdout:
                    raw = result.stdout
                    offset = 0
                    while offset + self._EVENT_STRUCT_SIZE <= len(raw):
                        function_code = raw[offset]
                        self._verifier.record_sandbox_event(
                            "sandbox.network.modbus_blocked",
                            {
                                "sandbox_id": self._sandbox_id,
                                "function_code": hex(function_code),
                                "interface": self._interface,
                                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                            },
                        )
                        offset += self._EVENT_STRUCT_SIZE
            except subprocess.TimeoutExpired:
                pass
            except (subprocess.SubprocessError, OSError) as exc:
                if not self._stop_event.is_set():
                    logger.debug(
                        "Modbus block read error for %s: %s",
                        self._sandbox_id,
                        exc,
                    )

            # Brief sleep between polls
            self._stop_event.wait(timeout=0.5)


# ---------------------------------------------------------------------------
# MQTT block consumer — reads blocked packet-type events from eBPF ring buffer
# ---------------------------------------------------------------------------


class _MqttBlockConsumer:
    """Background thread that reads MQTT topic block events from the
    eBPF ring-buffer map and emits evidence via :class:`EvidenceRecorder`.

    The eBPF program emits ``struct mqtt_block_event { __u8 packet_type;
    __u8 topic_len; __u8 _pad[2]; char topic[128]; }`` records into a
    ``BPF_MAP_TYPE_RINGBUF`` map pinned at
    ``/sys/fs/bpf/nazelo_{sandbox_id}_mqtt_events``.

    Lifecycle is managed by :meth:`EbpfEgressController.attach` (start)
    and :meth:`EbpfEgressController.detach` (stop).
    """

    _RINGBUF_PIN = "/sys/fs/bpf/nazelo_{sandbox_id}_mqtt_events"
    # Must match the eBPF struct: 1 + 1 + 2 + 128 = 132 bytes.
    _EVENT_STRUCT_SIZE = 132
    _MQTT_TOPIC_MAX = 128

    def __init__(
        self,
        sandbox_id: str,
        netns_pid: int,
        interface: str,
        verifier: EvidenceRecorder,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._netns_pid = netns_pid
        self._interface = interface
        self._verifier = verifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background MQTT block event consumer thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._consume_loop,
            name=f"ebpf-mqtt-block-{self._sandbox_id}",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started MQTT block consumer for sandbox %s", self._sandbox_id,
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                logger.warning(
                    "MQTT block consumer thread for %s did not stop within timeout",
                    self._sandbox_id,
                )
            self._thread = None
        logger.info(
            "Stopped MQTT block consumer for sandbox %s", self._sandbox_id,
        )

    def _consume_loop(self) -> None:
        """Poll for eBPF ring-buffer MQTT block events and emit evidence."""
        ringbuf_path = self._RINGBUF_PIN.format(sandbox_id=self._sandbox_id)

        while not self._stop_event.is_set():
            try:
                result = subprocess.run(
                    [
                        "bpftool", "map", "dump", "pinned", ringbuf_path,
                        "--raw",
                    ],
                    capture_output=True,
                    timeout=2,
                )
                if result.returncode == 0 and result.stdout:
                    raw = result.stdout
                    offset = 0
                    while offset + self._EVENT_STRUCT_SIZE <= len(raw):
                        packet_type = raw[offset]
                        topic_len = min(raw[offset + 1], self._MQTT_TOPIC_MAX)
                        topic_bytes = raw[offset + 4 : offset + 4 + topic_len]
                        topic_str = topic_bytes.decode("utf-8", errors="replace")
                        self._verifier.record_sandbox_event(
                            "sandbox.network.mqtt_blocked",
                            {
                                "sandbox_id": self._sandbox_id,
                                "packet_type": hex(packet_type),
                                "topic": topic_str,
                                "interface": self._interface,
                                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                            },
                        )
                        offset += self._EVENT_STRUCT_SIZE
            except subprocess.TimeoutExpired:
                pass
            except (subprocess.SubprocessError, OSError) as exc:
                if not self._stop_event.is_set():
                    logger.debug(
                        "MQTT block read error for %s: %s",
                        self._sandbox_id,
                        exc,
                    )

            # Brief sleep between polls
            self._stop_event.wait(timeout=0.5)


# ---------------------------------------------------------------------------
# S7 block consumer — reads blocked FC events from eBPF ring buffer
# ---------------------------------------------------------------------------


class _S7BlockConsumer:
    """Background thread that reads S7 function-code block events from the
    eBPF ring-buffer map and emits evidence via :class:`EvidenceRecorder`.

    The eBPF program emits ``struct s7_block_event { __u8 function_code;
    __u8 _pad[3]; }`` records into a ``BPF_MAP_TYPE_RINGBUF`` map pinned at
    ``/sys/fs/bpf/nazelo_{sandbox_id}_s7_events``.

    Lifecycle is managed by :meth:`EbpfEgressController.attach` (start)
    and :meth:`EbpfEgressController.detach` (stop).
    """

    _RINGBUF_PIN = "/sys/fs/bpf/nazelo_{sandbox_id}_s7_events"
    # Must match the eBPF struct: 1 byte FC + 3 bytes padding.
    _EVENT_STRUCT_SIZE = 4

    def __init__(
        self,
        sandbox_id: str,
        netns_pid: int,
        interface: str,
        verifier: EvidenceRecorder,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._netns_pid = netns_pid
        self._interface = interface
        self._verifier = verifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background S7 block event consumer thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._consume_loop,
            name=f"ebpf-s7-block-{self._sandbox_id}",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started S7 block consumer for sandbox %s", self._sandbox_id,
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                logger.warning(
                    "S7 block consumer thread for %s did not stop within timeout",
                    self._sandbox_id,
                )
            self._thread = None
        logger.info(
            "Stopped S7 block consumer for sandbox %s", self._sandbox_id,
        )

    def _consume_loop(self) -> None:
        """Poll for eBPF ring-buffer S7 block events and emit evidence."""
        ringbuf_path = self._RINGBUF_PIN.format(sandbox_id=self._sandbox_id)

        while not self._stop_event.is_set():
            try:
                result = subprocess.run(
                    [
                        "bpftool", "map", "dump", "pinned", ringbuf_path,
                        "--raw",
                    ],
                    capture_output=True,
                    timeout=2,
                )
                if result.returncode == 0 and result.stdout:
                    raw = result.stdout
                    offset = 0
                    while offset + self._EVENT_STRUCT_SIZE <= len(raw):
                        function_code = raw[offset]
                        self._verifier.record_sandbox_event(
                            "sandbox.network.s7_blocked",
                            {
                                "sandbox_id": self._sandbox_id,
                                "function_code": hex(function_code),
                                "interface": self._interface,
                                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                            },
                        )
                        offset += self._EVENT_STRUCT_SIZE
            except subprocess.TimeoutExpired:
                pass
            except (subprocess.SubprocessError, OSError) as exc:
                if not self._stop_event.is_set():
                    logger.debug(
                        "S7 block read error for %s: %s",
                        self._sandbox_id,
                        exc,
                    )

            # Brief sleep between polls
            self._stop_event.wait(timeout=0.5)


# ---------------------------------------------------------------------------
# CAN block consumer — reads blocked CAN ID events from eBPF ring buffer
# ---------------------------------------------------------------------------


class _CANBlockConsumer:
    """Background thread that reads CAN frame block events from the
    eBPF ring-buffer map and emits evidence via :class:`EvidenceRecorder`.

    The eBPF program emits ``struct can_block_event { __u32 can_id;
    __u8 _pad[4]; }`` records into a ``BPF_MAP_TYPE_RINGBUF`` map pinned at
    ``/sys/fs/bpf/nazelo_{sandbox_id}_can_events``.

    Lifecycle is managed by :meth:`EbpfEgressController.attach` (start)
    and :meth:`EbpfEgressController.detach` (stop).
    """

    _RINGBUF_PIN = "/sys/fs/bpf/nazelo_{sandbox_id}_can_events"
    # Must match the eBPF struct: 4 byte can_id + 4 bytes padding.
    _EVENT_STRUCT_SIZE = 8

    def __init__(
        self,
        sandbox_id: str,
        interface: str,
        verifier: EvidenceRecorder,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._interface = interface
        self._verifier = verifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background CAN block event consumer thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._consume_loop,
            name=f"ebpf-can-block-{self._sandbox_id}",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started CAN block consumer for sandbox %s", self._sandbox_id,
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                logger.warning(
                    "CAN block consumer thread for %s did not stop within timeout",
                    self._sandbox_id,
                )
            self._thread = None
        logger.info(
            "Stopped CAN block consumer for sandbox %s", self._sandbox_id,
        )

    def _consume_loop(self) -> None:
        """Poll for eBPF ring-buffer CAN block events and emit evidence."""
        ringbuf_path = self._RINGBUF_PIN.format(sandbox_id=self._sandbox_id)

        while not self._stop_event.is_set():
            try:
                result = subprocess.run(
                    [
                        "bpftool", "map", "dump", "pinned", ringbuf_path,
                        "--raw",
                    ],
                    capture_output=True,
                    timeout=2,
                )
                if result.returncode == 0 and result.stdout:
                    raw = result.stdout
                    offset = 0
                    while offset + self._EVENT_STRUCT_SIZE <= len(raw):
                        can_id = struct.unpack_from("<I", raw, offset)[0]
                        self._verifier.record_sandbox_event(
                            "sandbox.network.can_blocked",
                            {
                                "sandbox_id": self._sandbox_id,
                                "can_id": hex(can_id),
                                "interface": self._interface,
                                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                            },
                        )
                        offset += self._EVENT_STRUCT_SIZE
            except subprocess.TimeoutExpired:
                pass
            except (subprocess.SubprocessError, OSError) as exc:
                if not self._stop_event.is_set():
                    logger.debug(
                        "CAN block read error for %s: %s",
                        self._sandbox_id,
                        exc,
                    )

            # Brief sleep between polls
            self._stop_event.wait(timeout=0.5)


# ---------------------------------------------------------------------------
# FHIR block consumer — reads blocked HTTP method events from eBPF ring buffer
# ---------------------------------------------------------------------------

# Mapping of HTTP method first bytes to their ASCII names
_FHIR_METHOD_NAMES: dict[int, str] = {
    0x44: "DELETE",
    0x47: "GET",
    0x48: "HEAD",
    0x4F: "OPTIONS",
    0x50: "PUT",  # also PATCH/POST but first byte suffices for block semantics
}


class _FhirBlockConsumer:
    """Background thread that reads FHIR HTTP method block events from the
    eBPF ring-buffer map and emits evidence via :class:`EvidenceRecorder`.

    The eBPF program emits ``struct fhir_block_event { __u8 method_byte;
    __u8 _pad[3]; }`` records into a ``BPF_MAP_TYPE_RINGBUF`` map pinned at
    ``/sys/fs/bpf/nazelo_{sandbox_id}_fhir_events``.

    Lifecycle is managed by :meth:`EbpfEgressController.attach` (start)
    and :meth:`EbpfEgressController.detach` (stop).
    """

    _RINGBUF_PIN = "/sys/fs/bpf/nazelo_{sandbox_id}_fhir_events"
    # Must match the eBPF struct: 1 byte method_byte + 3 bytes padding.
    _EVENT_STRUCT_SIZE = 4

    def __init__(
        self,
        sandbox_id: str,
        netns_pid: int,
        interface: str,
        verifier: EvidenceRecorder,
    ) -> None:
        self._sandbox_id = sandbox_id
        self._netns_pid = netns_pid
        self._interface = interface
        self._verifier = verifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start the background FHIR block event consumer thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._consume_loop,
            name=f"ebpf-fhir-block-{self._sandbox_id}",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started FHIR block consumer for sandbox %s", self._sandbox_id,
        )

    def stop(self) -> None:
        """Signal the background thread to stop and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                logger.warning(
                    "FHIR block consumer thread for %s did not stop within timeout",
                    self._sandbox_id,
                )
            self._thread = None
        logger.info(
            "Stopped FHIR block consumer for sandbox %s", self._sandbox_id,
        )

    def _consume_loop(self) -> None:
        """Poll for eBPF ring-buffer FHIR block events and emit evidence."""
        ringbuf_path = self._RINGBUF_PIN.format(sandbox_id=self._sandbox_id)

        while not self._stop_event.is_set():
            try:
                result = subprocess.run(
                    [
                        "bpftool", "map", "dump", "pinned", ringbuf_path,
                        "--raw",
                    ],
                    capture_output=True,
                    timeout=2,
                )
                if result.returncode == 0 and result.stdout:
                    raw = result.stdout
                    offset = 0
                    while offset + self._EVENT_STRUCT_SIZE <= len(raw):
                        method_byte = raw[offset]
                        ascii_name = _FHIR_METHOD_NAMES.get(
                            method_byte, chr(method_byte) if 0x20 <= method_byte < 0x7F else "?"
                        )
                        self._verifier.record_sandbox_event(
                            "sandbox.network.fhir_blocked",
                            {
                                "sandbox_id": self._sandbox_id,
                                "method_byte": hex(method_byte),
                                "ascii": ascii_name,
                                "interface": self._interface,
                                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
                            },
                        )
                        offset += self._EVENT_STRUCT_SIZE
            except subprocess.TimeoutExpired:
                pass
            except (subprocess.SubprocessError, OSError) as exc:
                if not self._stop_event.is_set():
                    logger.debug(
                        "FHIR block read error for %s: %s",
                        self._sandbox_id,
                        exc,
                    )

            # Brief sleep between polls
            self._stop_event.wait(timeout=0.5)
