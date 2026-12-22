"""
Sandboxed execution backends — TrustLevel 1 (bwrap), TrustLevel 2 (unshare),
TrustLevel 3 (gVisor/runsc), and TrustLevel 4 (Firecracker microVM).

``TrustLevel1Backend`` uses bubblewrap (``bwrap``) for filesystem-first
isolation with <10 ms overhead.  ``TrustLevel2Backend`` uses Linux
``unshare`` for full namespace + optional cgroup isolation.
``GVisorExecutionBackend`` uses gVisor's ``runsc`` for user-space kernel
isolation.  ``MicroVMExecutionBackend`` uses Firecracker microVMs for
hardware-level isolation.

All backends emit evidence entries (``sandbox.create``, ``sandbox.exec``,
``sandbox.destroy``) and maintain atomic state files under a configurable
state directory on the host, never under the workspace (default:
``/run/nazelo/sandboxes`` for root, ``$XDG_STATE_HOME/nazelo/sandboxes``
otherwise; ``NAZELO_STATE_DIR`` overrides).
"""

from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import logging
import os
import platform
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, Optional

from nazelo import microvm_channel as mvm
from nazelo._types import VerificationResult
from nazelo.ebpf_egress import PINNED_SUFFIXES, EbpfEgressController
from nazelo.metrics_poller import (
    DEFAULT_CGROUP_PREFIX,
    DEFAULT_STATE_DIR,
    StateDirRefused,
    check_state_dir_trusted,
    check_state_file_trusted,
    resolve_state_dir,
)
from nazelo.network_rules import ANCHOR_POOL
from nazelo.protocols import (
    EvidenceRecorder,
    ExecutionRequest,
    ExecutionResult,
    NullEvidenceRecorder,
    RunRefusal,
    SealTrackingRecorder,
    VerificationStatus,
)
from nazelo.service_doors import (
    DOORS_IN_SANDBOX,
    RELAY_IN_SANDBOX,
    ServiceDoors,
    door_wrapped,
    doors_for,
    relay_module_path,
)
from nazelo.tokens import (
    SandboxProfile,
    TrustLevel,
    authorized_read_deadline,
    issue_token,
    new_execution_profile,
    token_covers_duration,
    token_remaining_seconds,
    verify_token,
)

logger = logging.getLogger(__name__)


# Sandbox environment construction.
#
# The host ``os.environ`` must NOT be inherited wholesale: it holds the
# orchestrator's signing key (``NAZELO_SIGNING_KEY``, read by
# ``tokens._get_signing_key``) and whatever cloud/API credentials the operator
# exported. Untrusted sandbox code that could read those would be able to forge
# CapabilityTokens or exfiltrate secrets — which defeats the whole token model.
#
# But the bwrap/unshare/gVisor backends run *host binaries*, so the sandbox
# still needs the execution vars that let the shell find ``python``/``make`` and
# the interpreter find its venv. The rule is therefore a fail-closed **name
# allowlist**: only these non-secret var names are inherited from the host;
# every other host var (the signing key, ``AWS_*``, tokens, …) is dropped. The
# caller's ``request.env`` is layered last and always wins. (The Firecracker
# backend needs none of this — its guest rootfs sets its own PATH — so it keeps
# passing ``request.env`` alone.)
_SANDBOX_ENV_ALLOWLIST: frozenset[str] = frozenset({
    "PATH", "HOME", "TMPDIR", "TERM", "TZ", "SHELL", "USER", "LOGNAME",
    "LANG", "LC_ALL", "LC_CTYPE", "LANGUAGE",
    "PYTHONPATH", "VIRTUAL_ENV", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
})

# Fallback defaults for names the host itself does not set.
_SANDBOX_ENV_DEFAULTS: dict[str, str] = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/tmp",
    "TMPDIR": "/tmp",
    "LANG": "C.UTF-8",
    "TERM": "xterm",
}


# The minimal names a host-binary sandbox cannot run without — kept even under
# permit env governance so a declared workload still starts. A secret is never in
# this floor, so narrowing the rest to the permit's env_allow still strips secrets.
_ENV_EXECUTION_FLOOR: frozenset[str] = frozenset({
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "SHELL",
})


def build_sandbox_env(
    request: ExecutionRequest,
    *,
    env_allow: Optional[list[str]] = None,
) -> dict[str, str]:
    """Environment for a sandboxed process, without leaking host secrets.

    Only allow-listed names are inherited from the host (with
    :data:`_SANDBOX_ENV_DEFAULTS` filling any the host omits); everything else —
    the signing key and every credential — is dropped. ``request.env`` is applied
    last and overrides.

    ``env_allow`` (permit process/secrets governance) makes the allow-list the
    permit's own: the workload keeps only the execution floor plus the exactly
    declared names, and even ``request.env`` is filtered to it — so a secret env
    var the permit did not declare never reaches the workload. When ``None`` the
    v1 behaviour (the built-in allow-list + ``NAZELO_ENV_PASSTHROUGH``) holds.
    """
    env = dict(_SANDBOX_ENV_DEFAULTS)
    if env_allow is not None:
        allowed = set(_ENV_EXECUTION_FLOOR) | set(env_allow)
    else:
        allowed = set(_SANDBOX_ENV_ALLOWLIST)
        passthrough = os.environ.get("NAZELO_ENV_PASSTHROUGH", "")
        allowed.update(n.strip() for n in passthrough.split(",") if n.strip())
    for name in allowed:
        val = os.environ.get(name)
        if val is not None:
            env[name] = val
    if request.env:
        updates = ({k: v for k, v in request.env.items() if k in allowed}
                   if env_allow is not None else request.env)
        env.update(updates)
    return env


def parse_env_allow(capabilities) -> Optional[list[str]]:
    """The permit's env allow-list from the profile caps, or ``None`` when process
    governance is not in force. ``proc:governed`` marks that it IS (so an empty
    list means 'strip everything but the execution floor', not 'no governance')."""
    caps = set(capabilities or ())
    if "proc:governed" not in caps:
        return None
    return [c[len("env:allow:"):] for c in caps if c.startswith("env:allow:")]


def no_spawn(capabilities) -> bool:
    """Whether the permit forbids the workload from spawning any child process."""
    return "proc:no-spawn" in set(capabilities or ())


#: The capability that replaces naZelo's default read-only mounts of the
#: host's programs and libraries (TL1: ``/usr``, ``/lib``, ``/lib64``; TL2:
#: :data:`_FS_RUNTIME_DIRS`; TL3: :data:`_RUNSC_HOST_DIRS`) by what the permit
#: grants (``fs:read:``) and :func:`_root_links` alone.
NO_DEFAULT_BINDS = "fs:no-default-binds"


#: The capability that lets a TL1/TL2 workload create user namespaces of its
#: own inside the sandbox. Without it — the default — they are blocked
#: (bwrap_launcher: bwrap's ``--disable-userns`` without root, a seccomp
#: program as root): a user namespace hands its creator every
#: capability over what it then makes (mounts, network namespaces, netfilter
#: tables), which opens kernel code to an unprivileged workload; many of the
#: kernel's local privilege escalations of recent years were reached that way
#: (Ubuntu restricts them for that reason). What needs
#: them asks for them: Chromium's and Electron's own sandbox, Flatpak, rootless
#: Podman or Buildah inside, some build tools. Granted in the signed profile,
#: so it is in the token, and recorded with the run (``sandbox.create``:
#: ``capabilities`` and ``nested_userns``).
NESTED_USERNS = "proc:nested-userns"


def nested_userns(capabilities) -> bool:
    """Whether the permit lets the workload make user namespaces of its own
    (:data:`NESTED_USERNS`); no by default."""
    return NESTED_USERNS in set(capabilities or ())


#: ``fs:scratch:<bytes>``: a writable tmpfs of at most that many bytes at
#: :data:`SCRATCH_MOUNT` (TL2, and TL3 where the supervisor of the job also
#: keeps :data:`SCRATCH_SUPERVISOR_CAPS`). Its pages are charged to the
#: sandbox's memory cgroup, so ``memory.max`` bounds it too.
SCRATCH_CAP_PREFIX = "fs:scratch:"
SCRATCH_MOUNT = "/nazelo-scratch"


def scratch_bytes(capabilities) -> Optional[int]:
    """The size the permit's :data:`SCRATCH_CAP_PREFIX` grant asks for, or
    ``None`` without one. A malformed or non-positive size raises: a ceiling
    that cannot be read is refused, never read as "none"."""
    sizes = [c[len(SCRATCH_CAP_PREFIX):] for c in (capabilities or ())
             if c.startswith(SCRATCH_CAP_PREFIX)]
    if not sizes:
        return None
    if len(sizes) > 1 or not sizes[0].isdigit() or int(sizes[0]) <= 0:
        raise PermissionError(f"malformed {SCRATCH_CAP_PREFIX} grant: {sizes}")
    return int(sizes[0])


def default_binds(capabilities) -> bool:
    """Whether the sandbox gets naZelo's default host mounts: yes, unless the
    permit says :data:`NO_DEFAULT_BINDS`."""
    return NO_DEFAULT_BINDS not in set(capabilities or ())


#: The top-level directories a merged-/usr host makes links into ``/usr``.
_ROOT_LINK_DIRS = ("/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")


def _root_links() -> list[tuple[str, str]]:
    """The strict minimum a sandbox without default mounts starts with, as
    ``(path, target)``: each of :data:`_ROOT_LINK_DIRS` that is a link on the
    host (``/lib64`` → ``usr/lib64``), made again in the sandbox. A link, not a
    mount: it shows nothing of the host until what it leads to is granted, and
    without it no dynamically linked program starts — its loader is named
    ``/lib64/ld-linux-x86-64.so.2``. Measured on Ubuntu 26.04, 2026-11-13, at
    TL1, TL2 (root) and TL3: with these links, ``/usr/bin/dash`` granted, and
    its loader's and libc's directories (``/usr/lib64``,
    ``/usr/lib/x86_64-linux-gnu``), dash runs and sees nothing else of
    ``/usr``; with dash alone, or dash and the loader's directory, it does not
    start (tests/test_no_default_binds.py)."""
    return [(d, os.readlink(d)) for d in _ROOT_LINK_DIRS if os.path.islink(d)]


def _read_spawn_denials(path: Path) -> list[dict]:
    """Read the USER_NOTIF supervisor's denials file (one JSON object per line)."""
    denials: list[dict] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                denials.append(json.loads(line))
    except (OSError, json.JSONDecodeError):
        return denials
    return denials


def _make_seccomp_no_spawn_fd() -> int:
    """An inheritable, rewound fd holding the no-spawn seccomp program for bwrap
    to read via ``--seccomp <fd>``. Raises ``OSError`` if it cannot be built."""
    from nazelo.seccomp_filter import no_spawn_program

    r, w = os.pipe()
    try:
        program = no_spawn_program()
        os.write(w, program)
    finally:
        os.close(w)
    # pass_fds clears CLOEXEC on the child's copy; the read end carries the
    # whole (small) program, already fully written, so bwrap reads it in one go.
    os.set_inheritable(r, True)
    return r


#: Descriptors naZelo made for a bwrap command line it built — the seccomp
#: program that blocks nested user namespaces as root (bwrap_launcher) — and
#: has not yet handed over. Whoever starts that command line passes them to
#: the child and then closes them (launch_fds, release_launch_fds):
#: launch_in_cgroup does, so a caller composing build_fs_restricted_argv
#: (naZelo Critical) needs no change; TL1 and the probe do it themselves.
_LAUNCH_FDS: set = set()


def _nested_userns_block_fd() -> int:
    """A fresh descriptor holding seccomp_filter.no_nested_userns_program,
    for ``--add-seccomp-fd``: bwrap reads it to the end, so one per command
    line. Registered in :data:`_LAUNCH_FDS`."""
    from nazelo.seccomp_filter import no_nested_userns_program

    r, w = os.pipe()
    try:
        os.write(w, no_nested_userns_program())
    except BaseException:
        os.close(r)
        raise
    finally:
        os.close(w)
    os.set_inheritable(r, True)
    _LAUNCH_FDS.add(r)
    return r


def launch_fds(argv: list) -> tuple:
    """The descriptors bwrap's options in *argv* name that naZelo made for it
    (:data:`_LAUNCH_FDS`) — to pass to the child. Only bwrap's own options
    are read, up to its command: the workload's arguments name nothing."""
    at = bwrap_index(argv)
    if at is None:
        return ()
    found = []
    for i in range(at + 1, len(argv) - 1):
        if argv[i] == "--":
            break
        if argv[i] == "--add-seccomp-fd" and argv[i + 1].isdigit() \
                and int(argv[i + 1]) in _LAUNCH_FDS:
            found.append(int(argv[i + 1]))
    return tuple(found)


def release_launch_fds(fds) -> None:
    """Close what :func:`launch_fds` found, once the child has its copy (or
    will never start). Idempotent."""
    for fd in fds:
        if fd in _LAUNCH_FDS:
            _LAUNCH_FDS.discard(fd)
            with contextlib.suppress(OSError):
                os.close(fd)


# ---------------------------------------------------------------------------
# Network anchor — the namespace a sandbox's egress policy can apply to
# ---------------------------------------------------------------------------
#
# The egress classifier matches on packet headers and has no notion of *which*
# sandbox a packet came from (no cgroup id, no pid, no uid). A tc filter
# therefore governs every packet leaving the interface it is attached to — so
# the policy is only "this sandbox's" if the interface belongs to a namespace
# only this sandbox uses. Attached inside the host's namespace it would govern
# the whole machine's traffic instead (see ebpf_egress._refuse_host_netns).
#
# An "anchor" is a container that exists to own that namespace, and nothing
# else: it runs `sleep`. The workload is nsenter'd into it, and the filter is
# attached to its interfaces. Three properties follow, and each fixes a defect
# the shared-namespace design had:
#
#   * the filter has a subject — it governs this sandbox only;
#   * `lo` is the sandbox's own loopback, so leaving it unfiltered exposes
#     nothing (and is what lets container DNS work), instead of exposing every
#     host-local service;
#   * the anchor OUTLIVES the workload, so teardown has a live namespace to
#     detach from. Keying teardown on the workload's own pid could not work:
#     by the time the `finally` block runs, the child has been reaped and
#     /proc/<pid>/ns/net is gone.
#
# `connected=False` gives an isolated namespace with only loopback (the
# critical-systems sandboxes: their simulated PLC lives in the same namespace
# and is reached over that loopback — they never need a route off-box).
# `connected=True` puts the anchor on the container runtime's bridge network,
# which supplies the address, route, NAT and DNS a general-purpose sandbox
# needs — none of which we should be hand-rolling.

# The anchor only runs `sleep`, so any tiny image does. Pin it per deployment
# (ideally by digest) with NAZELO_ANCHOR_IMAGE.
_ANCHOR_IMAGE = os.environ.get("NAZELO_ANCHOR_IMAGE", "alpine:3.20")
_ANCHOR_START_TIMEOUT_S = float(os.environ.get("NAZELO_ANCHOR_START_TIMEOUT_S", "30"))
_ANCHOR_CMD_TIMEOUT_S = float(os.environ.get("NAZELO_ANCHOR_CMD_TIMEOUT_S", "10"))

# Execution / resource caps. Each is a named constant with an env override, so
# an operator never has to patch source to run a long build or a memory-hungry
# test — the failure mode this replaces is a 40-minute build killed at the
# hardcoded 300 s with no knob to raise. A per-run override still wins where one
# exists (``request.timeout``).
_DEFAULT_EXEC_TIMEOUT_S = float(os.environ.get("NAZELO_EXEC_TIMEOUT_S", "300"))
# cgroup v2 CPU quota "quota period" (µs); "100000 100000" == one full CPU.
_CGROUP_CPU_MAX = os.environ.get("NAZELO_CGROUP_CPU_MAX", "100000 100000")
_CGROUP_MEMORY_MAX_BYTES = int(
    os.environ.get("NAZELO_CGROUP_MEMORY_MAX_BYTES", str(512 * 1024 * 1024))
)
# Tasks (processes and threads) a limited sandbox may hold at once: a fork
# bomb is stopped by the cgroup, not by the host running out.
_CGROUP_PIDS_MAX = int(os.environ.get("NAZELO_CGROUP_PIDS_MAX", "1024"))


def default_cgroup_root() -> Path:
    """Where sandboxes' cgroups are made: ``NAZELO_CGROUP_ROOT`` — a subtree
    delegated to the user naZelo runs as, which a non-root host needs
    (``systemd-run --user -p Delegate=yes``, a CI runner's own) — else the
    cgroup v2 mount itself. Read at each call."""
    return Path(os.environ.get("NAZELO_CGROUP_ROOT") or "/sys/fs/cgroup")
# Firecracker microVM sizing (TL4).
_FIRECRACKER_VCPU_COUNT = int(os.environ.get("NAZELO_FIRECRACKER_VCPU_COUNT", "1"))
_FIRECRACKER_MEM_MIB = int(os.environ.get("NAZELO_FIRECRACKER_MEM_MIB", "256"))

# Content digests of the immutable VM images, cached by (path, size, mtime) so
# the same read-only image is hashed once, not on every run. "A VMM configured
# to isolate" is not proof; the digest of the image that actually booted is.
_IMAGE_DIGEST_CACHE: dict = {}


def _image_blake3(path: str) -> Optional[str]:
    """``blake3:<hex>`` of a file's content, or ``None`` if unreadable.

    Streamed and cached on the image's (path, size, mtime) — the rootfs and
    kernel are read-only, so re-hashing them each run would be wasted I/O."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (path, st.st_size, st.st_mtime_ns)
    cached = _IMAGE_DIGEST_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        import blake3
        h = blake3.blake3()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        digest = "blake3:" + h.hexdigest()
    except (OSError, ImportError):
        return None
    _IMAGE_DIGEST_CACHE[key] = digest
    return digest


def _firecracker_version() -> Optional[str]:
    """The VMM version string, or ``None`` if it cannot be read — part of the
    sealed config so a verifier pins the exact hypervisor that ran."""
    try:
        out = subprocess.run(
            ["firecracker", "--version"],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = (out.stdout or out.stderr or "").splitlines()
    return lines[0].strip() if lines else None
# Cap on captured stdout/stderr (each), default 10 MiB. request.max_output_bytes
# overrides per-run.
_MAX_OUTPUT_BYTES = int(os.environ.get("NAZELO_MAX_OUTPUT_BYTES", str(10 * 1024 * 1024)))


_CAP_SYS_ADMIN_BIT = 21


def can_join_network_namespace() -> tuple[bool, str]:
    """Whether this process can `nsenter` into the anchor's namespace.

    Returns ``(ok, why_not)``. Checked up front because the alternative is the
    raw failure the caller actually gets — ``nsenter: cannot open
    /proc/<pid>/ns/net: Permission denied`` — after a container has already been
    started, with nothing saying which privilege was missing or why it is
    needed.

    Not a uid test: a process granted CAP_SYS_ADMIN without being root joins a
    namespace perfectly well, and refusing it would be wrong.
    """
    if os.geteuid() == 0:
        return True, ""
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    if int(line.split()[1], 16) >> _CAP_SYS_ADMIN_BIT & 1:
                        return True, ""
                    break
    except OSError:  # pragma: no cover - no procfs
        pass
    return False, (
        "granting egress needs CAP_SYS_ADMIN: the workload is placed in a "
        "network namespace of its own (so the filter governs this sandbox and "
        "not the machine), and joining a namespace is a privileged operation. "
        "Run as root, or grant CAP_SYS_ADMIN. Note this is not an extra "
        "barrier: creating that namespace already requires access to the "
        "container runtime, which is itself root-equivalent."
    )


# Anchors created WITHOUT a container runtime, keyed by the name the caller
# holds. An isolated namespace needs no image, no daemon and no network setup —
# `unshare --net` is the whole of it — so on a host with no runtime the
# critical-systems sandboxes still work.
_LOCAL_ANCHORS: dict[str, "_LocalAnchor"] = {}

# Anchors built as containers, by name, the same way: what this process
# created, so its records say what each one is.
_CONTAINER_ANCHORS: set[str] = set()

# Private range for the point-to-point links a connected local anchor builds.
# /30 per sandbox: two usable addresses, one each end, and no room for a third
# party by construction.
#: One definition, in network_rules, because the egress filter carves the same
#: range out of every allowed range it compiles (exclude_host_reach).
_LOCAL_ANCHOR_POOL = ANCHOR_POOL


@dataclass
class _LocalAnchor:
    """A namespace this process built, and everything it must undo.

    Recorded rather than recomputed: teardown that re-derives what it thinks it
    created is teardown that leaks the day the derivation and the creation
    disagree.
    """

    process: "subprocess.Popen"
    host_veth: str = ""
    subnet: str = ""


def _forward_rules(host_veth: str, subnet: str) -> list[list[str]]:
    """The FORWARD rules a connected local anchor needs: out from its /30
    through its veth, and the replies back."""
    return [
        ["FORWARD", "-i", host_veth, "-s", subnet, "-j", "ACCEPT"],
        ["FORWARD", "-o", host_veth, "-d", subnet, "-m", "conntrack",
         "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
    ]


def _remove_forward_rules(host_veth: str, subnet: str) -> None:
    for rule in _forward_rules(host_veth, subnet):
        # Each rule once, and until none is left: a delete removes one copy.
        for _ in range(8):
            done = subprocess.run(["iptables", "-D", *rule], capture_output=True,
                                  timeout=_ANCHOR_CMD_TIMEOUT_S)
            if done.returncode != 0:
                break


def _forward_rule_present(host_veth: str, subnet: str) -> bool:
    """Whether any of this anchor's FORWARD rules is still installed; raises
    :class:`_Uninspectable` when ``iptables`` cannot answer."""
    for rule in _forward_rules(host_veth, subnet):
        try:
            out = subprocess.run(["iptables", "-C", *rule], capture_output=True,
                                 timeout=_ANCHOR_CMD_TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001
            raise _Uninspectable(f"iptables: {exc}") from exc
        if out.returncode == 0:
            return True
        if out.returncode != 1:
            raise _Uninspectable(f"iptables: {out.stderr.decode(errors='replace').strip()}")
    return False


def _run_net(argv: list[str], what: str) -> None:
    """Run a network-setup command, raising with its stderr on failure."""
    result = subprocess.run(argv, capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S)
    if result.returncode != 0:
        raise RuntimeError(
            f"{what} failed: {' '.join(argv)}: "
            f"{result.stderr.decode(errors='replace').strip()}"
        )


#: Set inside every namespace :func:`start_network_anchor` builds, never on the
#: host. See :func:`_allow_low_ports_in_namespace`.
_UNPRIVILEGED_PORT_START = "net.ipv4.ip_unprivileged_port_start=0"


def _allow_low_ports_in_namespace(netns_pid: int, sandbox_id: str) -> None:
    """Let a process with no capability bind a port below 1024 - in the
    sandbox's own network namespace only.

    Why: the workload, and the simulators that share its namespace (the Ghost
    PLC listens on 502, Modbus's port), run with ``--cap-drop ALL`` even as uid
    0, so they no longer hold CAP_NET_BIND_SERVICE, and the kernel refuses them
    any port under ``ip_unprivileged_port_start`` (1024 by default). Handing a
    capability back to get the port would undo the drop; this sysctl is the
    narrower answer.

    Why it is safe: the value is per network namespace, so writing it through
    ``nsenter --net`` changes this sandbox's namespace and leaves the host's
    (and every other sandbox's) as it was. What the 1024 boundary protects on
    a host - a non-root user squatting a system service's port - does not
    exist in a namespace that holds only this sandbox, where the workload can
    already bind every port above 1024.

    Not fatal: a namespace where it cannot be set is still isolated and still
    filtered; a workload that needs a low port then fails with EACCES, which
    the warning explains. A sandbox with no network (bwrap ``--unshare-net``)
    gets its namespace from bwrap, after the capability drop, and is not
    covered: it keeps the kernel default.
    """
    try:
        _run_net(["nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                  "sysctl", "-q", "-w", _UNPRIVILEGED_PORT_START],
                 "letting the capability-less workload bind ports below 1024")
    except Exception as exc:  # noqa: BLE001 - a convenience, not isolation
        logger.warning(
            "Sandbox %s: could not set %s in its network namespace (%s); a "
            "workload binding a port below 1024 there will be refused.",
            sandbox_id, _UNPRIVILEGED_PORT_START, exc,
        )


def _addresses_in_use() -> set[str]:
    """Every IPv4 network already configured on this host.

    Read at allocation time rather than kept in a counter: two naZelo processes,
    or a naZelo and a Docker, must not hand out the same /30 — and the kernel is
    the only party that knows about both.
    """
    try:
        out = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S,
        )
    except Exception:  # pragma: no cover - no iproute2
        return set()
    taken: set[str] = set()
    for line in out.stdout.decode(errors="replace").splitlines():
        for token in line.split():
            if "/" in token and token.count(".") == 3:
                try:
                    taken.add(str(ipaddress.ip_interface(token).network))
                except ValueError:
                    continue
    return taken


def _pick_local_subnet() -> ipaddress.IPv4Network:
    taken = _addresses_in_use()
    pool = ipaddress.ip_network(_LOCAL_ANCHOR_POOL)
    for candidate in pool.subnets(new_prefix=30):
        if str(candidate) not in taken and not any(
            candidate.overlaps(ipaddress.ip_network(t, strict=False)) for t in taken
        ):
            return candidate
    raise RuntimeError(
        f"No free /30 left in {_LOCAL_ANCHOR_POOL} for a sandbox link — "
        f"either thousands of sandboxes are live, or teardown is leaking."
    )


def network_anchor_available() -> bool:
    """``True`` when an anchor namespace can be created and entered."""
    return shutil.which("docker") is not None and shutil.which("nsenter") is not None


def _anchor_backend() -> str:
    """Which implementation builds a CONNECTED namespace: "local" or "docker".

    Two implementations, one seam, and the choice made by what the host can do
    rather than by a setting nobody reads. ``NAZELO_NETWORK_ANCHOR`` forces one —
    "local" or "docker" — for the case where an operator knows better than the
    detection, which is the only reason a knob earns its place.

    Local is preferred when its tooling is there: it needs no daemon, and access
    to a container runtime is root-equivalent on any host, so a deployment that
    can avoid requiring it should.
    """
    forced = os.environ.get("NAZELO_NETWORK_ANCHOR", "auto").strip().lower()
    if forced in ("local", "docker"):
        return forced
    if forced not in ("auto", ""):
        logger.warning(
            "NAZELO_NETWORK_ANCHOR=%r is not one of auto/local/docker — "
            "falling back to auto", forced,
        )
    if all(shutil.which(tool) for tool in ("unshare", "nsenter", "ip", "iptables")):
        return "local"
    return "docker"


def _start_local_anchor(sandbox_id: str, *, connected: bool) -> tuple[str, int]:
    """Build the namespace with kernel tools only — no container runtime.

    Disconnected: `unshare --net` and nothing else.

    Connected: the same, plus the wiring a container runtime would otherwise
    have done — a veth pair with one end inside, a /30 across it, a default
    route, and one MASQUERADE rule. Every step is undone by
    :func:`stop_network_anchor` from what was recorded, not from what teardown
    can re-derive.
    """
    name = f"nazelo_anchor_local_{sandbox_id}_{uuid.uuid4().hex[:8]}"
    # unshare execs the program in the new namespace without forking, so the
    # Popen pid IS the process whose /proc/<pid>/ns/net the caller joins.
    # `sleep infinity` because the namespace must outlive the workload:
    # teardown detaches from a namespace that is still alive.
    proc = subprocess.Popen(
        ["unshare", "--net", "sleep", "infinity"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    netns = Path(f"/proc/{proc.pid}/ns/net")

    # Wait for the namespace to be a DIFFERENT one, not merely for the path to
    # exist. `unshare --net sleep infinity` execs: between Popen returning and
    # that exec running, the child still shares OUR namespace — and
    # /proc/<pid>/ns/net already exists, pointing at it. Waiting for existence
    # therefore proves nothing and returns immediately, roughly always.
    #
    # What that cost, measured in CI: every setup command then raced against the
    # exec and could land in the HOST namespace. `ip link set lo up` is a no-op
    # there (the host's loopback is already up), so the sandbox kept a DOWN
    # loopback and the workload got ENETUNREACH connecting to 127.0.0.1; an
    # interface "moved into the sandbox" never left the host, and the probe
    # later found no such device. One race, two intermittent failures, neither
    # reproducible on replay.
    #
    # The namespace's inode is the honest signal: it changes exactly when the
    # unshare takes effect.
    ours = os.stat("/proc/self/ns/net")

    def _namespace_is_distinct() -> bool:
        try:
            theirs = os.stat(netns)
        except OSError:
            return False
        return (theirs.st_ino, theirs.st_dev) != (ours.st_ino, ours.st_dev)

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if _namespace_is_distinct() or proc.poll() is not None:
            break
        time.sleep(0.005)

    if proc.poll() is not None or not _namespace_is_distinct():
        proc.kill()
        raise RuntimeError(
            f"Failed to create a local network namespace for sandbox "
            f"{sandbox_id}: unshare exited, or its namespace never became "
            f"distinct from this process's own. Refusing to continue — the "
            f"setup that follows would run against the HOST namespace."
        )

    anchor = _LocalAnchor(process=proc)
    _LOCAL_ANCHORS[name] = anchor
    _allow_low_ports_in_namespace(proc.pid, sandbox_id)

    if not connected:
        _run_net(
            ["nsenter", f"--net=/proc/{proc.pid}/ns/net", "ip", "link", "set", "lo", "up"],
            "bringing up loopback",
        )
        return name, proc.pid

    suffix = uuid.uuid4().hex[:6]
    host_veth, peer_veth = f"zv{suffix}h", f"zv{suffix}p"
    try:
        subnet = _pick_local_subnet()
        host_ip, peer_ip = list(subnet.hosts())[:2]
        netns_arg = f"--net=/proc/{proc.pid}/ns/net"

        _run_net(["ip", "link", "add", host_veth, "type", "veth",
                  "peer", "name", peer_veth], "creating the veth pair")
        anchor.host_veth = host_veth
        _run_net(["ip", "link", "set", peer_veth, "netns", str(proc.pid)],
                 "moving the peer into the namespace")
        _run_net(["ip", "addr", "add", f"{host_ip}/{subnet.prefixlen}",
                  "dev", host_veth], "addressing the host end")
        _run_net(["ip", "link", "set", host_veth, "up"], "bringing up the host end")

        for argv, what in (
            (["ip", "addr", "add", f"{peer_ip}/{subnet.prefixlen}", "dev", peer_veth],
             "addressing the sandbox end"),
            (["ip", "link", "set", peer_veth, "up"], "bringing up the sandbox end"),
            (["ip", "link", "set", "lo", "up"], "bringing up loopback"),
            (["ip", "route", "add", "default", "via", str(host_ip)],
             "setting the default route"),
        ):
            _run_net(["nsenter", netns_arg, *argv], what)

        # Recorded first, so teardown removes whatever of the rules below
        # exists if one of them fails (deleting a rule that is absent is a
        # harmless error).
        anchor.subnet = str(subnet)
        # One MASQUERADE for this sandbox's /30 only — not for the pool, so a
        # rule left behind by a crash cannot silently cover a later sandbox.
        _run_net(["iptables", "-t", "nat", "-A", "POSTROUTING",
                  "-s", str(subnet), "-j", "MASQUERADE"], "adding the NAT rule")
        # NAT is not enough: the sandbox's packets are FORWARDED, and a host
        # with Docker sets the FORWARD policy to DROP. Measured on a GitHub
        # runner: the eBPF filter allowed the packet, it left the namespace,
        # and FORWARD dropped it — no egress at all, even to an allowed host.
        # Inserted first, so no earlier rule can drop it, and keyed on this
        # sandbox's veth as well as its /30: a rule a crash leaves behind
        # names an interface that no longer exists, and covers nothing.
        for rule in _forward_rules(host_veth, str(subnet)):
            _run_net(["iptables", "-I", rule[0], "1", *rule[1:]],
                     "opening FORWARD for the sandbox link")
    except Exception:
        stop_network_anchor(name)
        raise

    return name, proc.pid


def start_network_anchor(sandbox_id: str, *, connected: bool) -> tuple[str, int]:
    """Create the network namespace *sandbox_id* will run in.

    Returns ``(container_name, netns_pid)``. The caller owns the container and
    must pass the name to :func:`stop_network_anchor` — the namespace lives
    exactly as long as it does, which is the point: teardown needs it alive.

    Raises ``RuntimeError`` if the namespace cannot be created or entered.
    Never returns a half-built anchor: any failure after `docker run` removes
    the container before propagating, so a failed attach cannot leak one.
    """
    can_join, why_not = can_join_network_namespace()
    if not can_join:
        raise RuntimeError(f"Sandbox {sandbox_id}: {why_not}")

    if not connected:
        # Loopback-only namespace: no route off-box is wanted, so there is
        # nothing a container runtime would provide. `unshare --net` creates it
        # directly, and the pid it returns is the same one nsenter and the tc
        # attach already expect. This is what lets an air-gapped or OT host —
        # where a daemon is often absent or forbidden — run these sandboxes at
        # all.
        if shutil.which("unshare") is None or shutil.which("nsenter") is None:
            raise RuntimeError(
                f"Sandbox {sandbox_id} needs its own network namespace: "
                f"'unshare' and 'nsenter' are required and one is missing."
            )
        return _start_local_anchor(sandbox_id, connected=False)

    if _anchor_backend() == "local":
        return _start_local_anchor(sandbox_id, connected=True)

    if not network_anchor_available():
        raise RuntimeError(
            f"Sandbox {sandbox_id} needs its own network namespace, which "
            f"requires 'docker' and 'nsenter'. Refusing to fall back to the "
            f"host's namespace: the egress filter cannot distinguish this "
            f"sandbox's traffic there, so the policy would govern the whole "
            f"machine and host-local services would stay reachable."
        )

    can_join, why_not = can_join_network_namespace()
    if not can_join:
        # Checked BEFORE `docker run`: the failure would otherwise arrive after
        # a container exists, as a raw nsenter permission error, and leave that
        # container behind.
        raise RuntimeError(f"Sandbox {sandbox_id}: {why_not}")

    name = f"nazelo_anchor_{sandbox_id}_{uuid.uuid4().hex[:8]}"
    start = subprocess.run(
        [
            "docker", "run", "-d",
            "--name", name,
            "--network", "bridge" if connected else "none",
            _ANCHOR_IMAGE, "sleep", "infinity",
        ],
        capture_output=True,
        timeout=_ANCHOR_START_TIMEOUT_S,
    )
    if start.returncode != 0:
        raise RuntimeError(
            f"Failed to start network anchor for sandbox {sandbox_id}: "
            f"{start.stderr.decode(errors='replace').strip()}"
        )
    _CONTAINER_ANCHORS.add(name)

    try:
        inspect = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Pid}}", name],
            capture_output=True,
            timeout=_ANCHOR_CMD_TIMEOUT_S,
        )
        if inspect.returncode != 0:
            raise RuntimeError(
                f"Failed to inspect network anchor {name}: "
                f"{inspect.stderr.decode(errors='replace').strip()}"
            )
        raw_pid = inspect.stdout.decode().strip()
        try:
            netns_pid = int(raw_pid)
        except ValueError:
            raise RuntimeError(
                f"Network anchor {name} reported a non-numeric pid {raw_pid!r}"
            ) from None
        if netns_pid <= 0:
            # Docker reports 0 for a container that is not running.
            raise RuntimeError(
                f"Network anchor {name} is not running (pid {netns_pid})"
            )

        lo = subprocess.run(
            [
                "nsenter", f"--net=/proc/{netns_pid}/ns/net", "--",
                "ip", "link", "set", "lo", "up",
            ],
            capture_output=True,
            timeout=_ANCHOR_CMD_TIMEOUT_S,
        )
        if lo.returncode != 0:
            raise RuntimeError(
                f"Failed to bring up loopback in anchor {name}: "
                f"{lo.stderr.decode(errors='replace').strip()}"
            )
        # Docker sets it in a container's namespace already; set here anyway,
        # so both anchors promise the same whatever the daemon does.
        _allow_low_ports_in_namespace(netns_pid, sandbox_id)
        return name, netns_pid
    except Exception:
        stop_network_anchor(name)
        raise


def stop_network_anchor(name: Optional[str]) -> None:
    """Remove an anchor container, taking its namespace with it.

    Best-effort by design and safe to call twice: removing the container
    destroys the namespace, and the kernel destroys every qdisc and filter in
    it — so there is nothing left to leak even if a preceding detach failed.
    """
    if not name:
        return

    local = _LOCAL_ANCHORS.pop(name, None)
    if local is not None:
        # Undo in reverse, each step from what was RECORDED at creation, and
        # each independently: a NAT rule must not survive because deleting an
        # interface failed. Killing the process destroys the namespace, and the
        # kernel takes every qdisc, filter and remaining interface with it.
        if local.subnet:
            try:
                subprocess.run(
                    ["iptables", "-t", "nat", "-D", "POSTROUTING",
                     "-s", local.subnet, "-j", "MASQUERADE"],
                    capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S,
                )
            except Exception:  # pragma: no cover
                logger.warning("Failed to remove NAT rule for %s", name, exc_info=True)
        if local.subnet and local.host_veth:
            try:
                _remove_forward_rules(local.host_veth, local.subnet)
            except Exception:  # pragma: no cover
                logger.warning("Failed to remove FORWARD rules for %s", name,
                               exc_info=True)
        if local.host_veth:
            try:
                # Deleting one end deletes the pair.
                subprocess.run(
                    ["ip", "link", "del", local.host_veth],
                    capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S,
                )
            except Exception:  # pragma: no cover
                logger.warning("Failed to delete veth for %s", name, exc_info=True)
        try:
            local.process.kill()
            local.process.wait(timeout=_ANCHOR_CMD_TIMEOUT_S)
        except Exception:  # pragma: no cover - already gone
            logger.warning("Failed to stop local network anchor %s", name,
                           exc_info=True)
        return

    _CONTAINER_ANCHORS.discard(name)
    try:
        subprocess.run(
            ["docker", "rm", "-f", name],
            capture_output=True,
            timeout=_ANCHOR_CMD_TIMEOUT_S,
        )
    except Exception:  # pragma: no cover - teardown must not mask the real error
        logger.warning("Failed to remove network anchor %s", name, exc_info=True)


def anchor_confined_argv(netns_pid: int, argv: list[str]) -> list[str]:
    """Run *argv* inside the anchor's network namespace."""
    return ["nsenter", f"--net=/proc/{netns_pid}/ns/net", "--"] + argv


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


#: How long a finished launch's output may take to end before what still
#: holds it is killed (communicate_bounded's *reap_leftovers*).
_LEFTOVER_GRACE_S = 0.5


def communicate_bounded(proc, timeout, max_bytes: Optional[int] = None,
                        on_tick=None, tick_interval: float = 1.0,
                        reap_leftovers: bool = False):
    """Like ``proc.communicate(timeout=…)`` but caps captured output.

    Returns ``(stdout, stderr, truncated)``. Each stream is drained on its own
    thread into a buffer capped at *max_bytes*; when either exceeds the cap the
    process is killed and ``truncated`` is True. Draining continues after the
    cap (discarding the excess) so the child cannot block on a full pipe before
    it is killed. Preserves the caller's text-vs-bytes mode (whatever
    ``proc.stdout.read`` returns). Raises ``subprocess.TimeoutExpired`` — killing
    the child first — exactly like ``communicate`` so existing handlers work.

    This bounds the ORCHESTRATOR's memory: the sandbox cgroup caps the workload,
    but its *output* is buffered on the trusted supervisor side, where an
    untrusted `yes` would otherwise exhaust the heap.

    *reap_leftovers*: once *proc* has exited, a process still holding its
    output after a short grace is killed (:func:`_kill_pipe_holders`), so the
    output ends and is returned rather than lost behind a reader that never
    returns. For a launcher whose sandbox dies with it (bwrap's PID namespace).

    Incremental bounding needs real OS pipe streams (what ``subprocess.PIPE``
    always yields in production). If handed a proc whose streams are not real
    (a pre-buffered stand-in), it defers to ``proc.communicate`` unbounded —
    bounding is a property of draining real pipes.
    """
    if max_bytes is None:
        max_bytes = _MAX_OUTPUT_BYTES
    real_streams = isinstance(proc.stdout, io.IOBase) or isinstance(proc.stderr, io.IOBase)
    if not real_streams:
        out, err = proc.communicate(timeout=timeout)
        return out, err, False

    truncated = {"stdout": False, "stderr": False}
    chunks = {"stdout": [], "stderr": []}
    sizes = {"stdout": 0, "stderr": 0}
    # Thread-safe overflow signal shared by BOTH drainers: set the instant either
    # stream crosses the cap. It drives immediate termination (kill at the cap,
    # not at the timeout) and is observable by both drainers.
    overflow = threading.Event()

    def _kill_quietly() -> None:
        try:
            proc.kill()
        except Exception:
            pass

    def drain(name, stream):
        if stream is None:
            return
        try:
            _read_into(name, stream)
        except Exception:  # noqa: BLE001 — an abandoned pipe blocks the child
            # Whatever went wrong reading, the pipe still has to be emptied: a
            # child that blocks writing never reaches its own exit, and the run
            # is reported as a timeout instead of as itself. Keep reading raw and
            # discard, and record that the capture is incomplete.
            truncated[name] = True
            logger.warning("Draining %s failed; the rest of it is discarded",
                           name, exc_info=True)
            raw = getattr(stream, "buffer", None)
            if raw is not None:
                try:
                    while raw.read(65536):
                        pass
                except Exception:  # pragma: no cover - the pipe is already gone
                    pass

    def _read_into(name, stream):
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            if sizes[name] < max_bytes:
                room = max_bytes - sizes[name]
                chunks[name].append(chunk[:room])
                sizes[name] += len(chunk[:room])
                if len(chunk) > room:
                    truncated[name] = True
                    overflow.set()
                    _kill_quietly()  # terminate at the cap, not at the timeout
            else:
                # Already over the cap: discard the excess so the child cannot
                # block on a full pipe, and (idempotently) kill it.
                truncated[name] = True
                overflow.set()
                _kill_quietly()

    threads = [
        threading.Thread(target=drain, args=("stdout", proc.stdout), daemon=True),
        threading.Thread(target=drain, args=("stderr", proc.stderr), daemon=True),
    ]
    for t in threads:
        t.start()

    # Optional live tick, WHILE the workload runs (JAQ adaptive containment: sample
    # telemetry, and tighten the filter on drift). A daemon watcher fires on_tick
    # every tick_interval until the process exits; a tick that raises is swallowed
    # (best-effort observation must never affect the run). Fully additive — no
    # on_tick means the wait/drain behaviour below is exactly as before.
    tick_stop = threading.Event()

    def _ticker():
        while not tick_stop.wait(tick_interval):
            if proc.poll() is not None:
                return
            try:
                on_tick()
            except Exception:  # noqa: BLE001 — a tick never affects the run
                pass

    tick_thread = None
    if on_tick is not None:
        tick_thread = threading.Thread(target=_ticker, daemon=True)
        tick_thread.start()

    def _reap_leftovers() -> None:
        if not reap_leftovers:
            return
        deadline = time.monotonic() + _LEFTOVER_GRACE_S
        for t in threads:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        if any(t.is_alive() for t in threads):
            _kill_pipe_holders(proc)

    try:
        # Overflow kills the child from a drainer, so this returns as soon as the
        # cap is crossed — the timeout still bounds a child that neither exits nor
        # overflows, preserving the original TimeoutExpired contract.
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        tick_stop.set()
        _kill_quietly()
        proc.wait()
        _reap_leftovers()
        for t in threads:
            t.join(timeout=5)
        raise
    finally:
        tick_stop.set()

    _reap_leftovers()

    # If overflow tripped, make sure the child is fully reaped (a drainer already
    # asked for the kill; this also covers the normal-exit-then-late-overflow
    # race, where the child ended on its own but a pipe backlog still overran).
    if overflow.is_set():
        _kill_quietly()
        try:
            proc.wait()
        except Exception:
            pass

    # Join the drainers BEFORE reading the truncation flags: a late chunk that
    # crosses the cap while a post-exit pipe backlog is being drained must still
    # count. Computing the flag before the joins (as an earlier version did) could
    # miss that overflow entirely.
    for t in threads:
        t.join(timeout=5)

    was_truncated = truncated["stdout"] or truncated["stderr"]

    empty = "" if proc.text_mode else b""
    stdout = empty.join(chunks["stdout"]) if chunks["stdout"] else empty
    stderr = empty.join(chunks["stderr"]) if chunks["stderr"] else empty
    return stdout, stderr, was_truncated


def read_vsock_response(sock, *, frame_cap: int, read_deadline: float):
    """Read a guest-agent JSON response frame from *sock*, bounded to *frame_cap*
    bytes AND the monotonic *read_deadline*.

    Accumulates chunks in a LIST (not repeated ``bytes +=``, which is quadratic
    in the response size), stops at *frame_cap*, and returns
    ``(data, host_truncated)``. ``host_truncated`` is True when the frame hit the
    cap — the caller rejects such an oversized frame (a truncated JSON will not
    parse) rather than trusting a partial response. Raises ``TimeoutError`` once
    the deadline passes, so a guest dripping bytes cannot hold the host past the
    command/token budget.
    """
    chunks: list = []
    total = 0
    host_truncated = False
    while True:
        remaining = read_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("vsock read exceeded the command/token deadline")
        sock.settimeout(remaining)
        chunk = sock.recv(65536)
        if not chunk:
            break
        if total + len(chunk) > frame_cap:
            chunks.append(chunk[: max(0, frame_cap - total)])
            host_truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), host_truncated


def _final_verification_status(
    request, exit_code: int, *, command_started: bool = True
) -> "VerificationStatus":
    """The verification outcome of an execution.

    ``command_started=False`` → ERROR: setup failed and the workload/guest
    command never ran, so this is neither a pass nor a verification failure —
    a caller must not read it as "the command failed verification". Otherwise:
    NOT_REQUESTED when the caller did not ask to verify; PASSED / FAILED on the
    exit code of a command that actually ran.
    """
    if not command_started:
        return VerificationStatus.ERROR
    if not request.verify:
        return VerificationStatus.NOT_REQUESTED
    return VerificationStatus.PASSED if exit_code == 0 else VerificationStatus.FAILED


def _bind_and_check_profile(token, profile, expected_tier: TrustLevel, backend_name: str):
    """Resolve the authoritative profile/token and enforce the isolation tier.

    Returns ``(token, profile_template)``. The profile comes from the *token*
    when one is supplied — that is the signed, verified source — falling back to
    a freshly issued token around a directly-supplied ``profile`` (test/loopback
    path).

    Crucially, it then checks that the profile's ``trust_level`` matches the tier
    this backend *implements*. Without that check a token signed for a stronger
    tier (e.g. ``HARDENED`` = Firecracker) could be handed to a weaker backend
    class (e.g. ``TrustLevel1Backend`` = bwrap) and run under the weaker
    isolation while the evidence still claimed the granted tier — a silent
    downgrade of a signed grant. The token holder cannot forge the trust_level
    (it is under the signature), so pinning it to the class closes the gap.
    """
    if token is not None:
        resolved_token = token
        profile_template = token.profile
    elif profile is not None:
        resolved_token = issue_token(profile)
        profile_template = profile
    else:
        raise TypeError("Either 'profile' or 'token' must be provided")

    if profile_template.trust_level != expected_tier:
        raise ValueError(
            f"{backend_name}: profile trust_level {profile_template.trust_level.name} "
            f"does not match the tier this backend enforces "
            f"({expected_tier.name}). Refusing to run a grant for one isolation "
            f"tier under another — route it to the matching backend."
        )
    if scratch_bytes(profile_template.capabilities) is not None \
            and backend_name not in ("sandbox_tl2", "sandbox_tl3"):
        # A signed size the backend would not mount is a ceiling nobody holds.
        raise PermissionError(
            f"{backend_name}: {SCRATCH_CAP_PREFIX}<bytes> (a size-bounded scratch "
            f"tmpfs at {SCRATCH_MOUNT}) is implemented at TL2 and TL3 only.")
    return resolved_token, profile_template


def _resolve_state_dir(workspace_path: Path, state_dir: Optional[str]) -> Path:
    """Return (and create) the sandbox state directory: on the host, never
    under the workspace the sandbox can write (see
    :func:`nazelo.metrics_poller.resolve_state_dir`)."""
    return resolve_state_dir(workspace_path, state_dir)


def _write_state(state_dir: Path, sandbox_id: str, payload: dict) -> None:
    """Atomically write *payload* to ``<sandbox_id>.json`` with file locking.

    Uses the shared lock helpers from :mod:`sandbox_metrics_poller` so that
    concurrent writes from the poller and sandbox backends are serialised
    and merge-on-write semantics prevent field loss.
    """
    from nazelo.metrics_poller import _atomic_write_json

    target = state_dir / f"{sandbox_id}.json"
    # Convert all values via default=str so datetimes etc. are serialisable,
    # then pass through the locked atomic writer.
    serialisable = json.loads(json.dumps(payload, default=str))
    _atomic_write_json(target, serialisable)


#: The ``status`` of a sandbox whose teardown could not finish: its cgroup
#: still held a process, so its filter, namespace and cgroup were kept.
TEARDOWN_DEGRADED = "teardown_degraded"


def degraded_teardowns(state_dir: Path) -> list[dict]:
    """The state of every sandbox under *state_dir* left ``teardown_degraded``.

    For an operator: each names the cgroup, the network anchor and whether a
    filter is attached — what has to go, once the cgroup is empty, when the
    process that ran the sandbox is no longer there to recover it.
    """
    found = []
    # Only state this user wrote, in a directory no one else can write: a
    # state file is acted on as root by `sudo nazelo recover`, so one planted
    # by a workload or another user must never be listed as recoverable.
    why = check_state_dir_trusted(Path(state_dir))
    if why is not None:
        if not Path(state_dir).exists():
            return found
        raise StateDirRefused(f"refusing the state directory: {why}")
    for path in sorted(Path(state_dir).glob("*.json")):
        why = check_state_file_trusted(path)
        if why is not None:
            logger.warning("state file ignored: %s", why)
            continue
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(state, dict) and state.get("status") == TEARDOWN_DEGRADED:
            found.append(state)
    return found


# --- what a fresh process needs to finish a degraded teardown ---------------
#
# A sandbox left teardown_degraded is held by the process that ran it, in
# memory. That process can stop — a crash, a restart, an operator's Ctrl-C —
# and the sandbox's cgroup, namespace, veth, NAT rule and pinned filter outlive
# it. So its state file records each of them with what tells it from a later
# resource given the same name or pid, and recover_from_state() acts on a
# resource only when it is still the one recorded.

#: A sandbox id as naZelo makes them; anything else is refused before it can
#: reach a path or a glob.
_SANDBOX_ID_SHAPE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")

#: The objects the eBPF controller pins under /sys/fs/bpf for one sandbox:
#: ``nazelo_<id>`` and ``nazelo_<id>_<suffix>``. Listed, not globbed.
_BPF_PIN_SUFFIXES = PINNED_SUFFIXES
_BPF_ROOT = Path("/sys/fs/bpf")


def _valid_sandbox_id(sandbox_id) -> bool:
    return (isinstance(sandbox_id, str) and 0 < len(sandbox_id) <= 128
            and set(sandbox_id) <= _SANDBOX_ID_SHAPE)


class _Uninspectable(Exception):
    """A resource whose presence could not be established either way — the
    tool that would tell is missing, failed, or was refused. Never read as
    "absent": absence is what lets a record go."""


def _process_identity(pid) -> Optional[dict]:
    """What tells process *pid* from a later one given the same number: its
    start time (clock ticks since boot) and its network namespace's inode.

    ``None`` when there is no such live process (no entry in /proc, or a
    zombie, which has no namespace left). Raises :class:`_Uninspectable` when
    /proc answers something else.
    """
    if not pid:
        return None
    try:
        stat = Path(f"/proc/{int(pid)}/stat").read_text(encoding="utf-8")
        # Field 22 is the start time; the command name (field 2) may hold
        # spaces, so fields are counted from after its closing parenthesis.
        start_time = int(stat.rsplit(")", 1)[1].split()[19])
        netns_inode = os.stat(f"/proc/{int(pid)}/ns/net").st_ino
    except FileNotFoundError:
        return None
    except (OSError, ValueError, IndexError) as exc:
        raise _Uninspectable(f"process {pid}: {exc}") from exc
    return {"pid": int(pid), "start_time": start_time, "netns_inode": netns_inode}


def _ifindex(interface: str) -> Optional[int]:
    """The index of *interface*, ``None`` when it does not exist; raises
    :class:`_Uninspectable` when sysfs cannot be read."""
    try:
        return int(Path(f"/sys/class/net/{interface}/ifindex").read_text(
            encoding="utf-8").strip())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise _Uninspectable(f"interface {interface}: {exc}") from exc


#: What ``docker inspect`` says, in its several spellings, of a name it does
#: not know. Any other failure is not an answer.
_NO_SUCH_CONTAINER = ("no such object", "no such container")


def _container_id(name: str) -> Optional[str]:
    """The id of container *name* now; ``None`` when the runtime says there
    is no such container. Raises :class:`_Uninspectable` when it cannot say —
    no ``docker`` command, a daemon that does not answer, a timeout."""
    try:
        out = subprocess.run(["docker", "inspect", "-f", "{{.Id}}", name],
                             capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S)
        stdout = out.stdout.decode(errors="replace").strip()
        stderr = out.stderr.decode(errors="replace").strip()
    except Exception as exc:  # noqa: BLE001 — missing binary, timeout, …
        raise _Uninspectable(f"docker inspect {name}: {exc}") from exc
    if out.returncode == 0 and stdout:
        return stdout
    if out.returncode != 0 and any(s in stderr.lower() for s in _NO_SUCH_CONTAINER):
        return None
    raise _Uninspectable(f"docker inspect {name}: {stderr or 'no answer'}")


def _remove_container(container_id: str) -> bool:
    """``docker rm -f`` *container_id*; ``True`` when the runtime said it did."""
    try:
        out = subprocess.run(["docker", "rm", "-f", container_id],
                             capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S)
    except Exception:  # noqa: BLE001 — a runtime that cannot answer removed nothing
        return False
    return out.returncode == 0


def _known_or_none(probe, *args):
    """*probe* at record time: an answer, or ``None`` when it cannot tell —
    a record then holds no identity, and nothing is removed on its strength."""
    try:
        return probe(*args)
    except _Uninspectable:
        return None


def cgroup_record(cgroup_path: Optional[Path]) -> Optional[dict]:
    """The cgroup *cgroup_path* as a fresh process can recognise it."""
    if cgroup_path is None:
        return None
    try:
        inode = os.stat(cgroup_path).st_ino
    except OSError:
        inode = None
    return {"path": str(cgroup_path), "inode": inode}


def anchor_record(name: Optional[str], pid: Optional[int]) -> Optional[dict]:
    """Network anchor *name*, as a fresh process can remove it safely.

    A local anchor records its process (pid, start time, namespace inode),
    its host veth with the interface index it had, and its NAT subnet; a
    container anchor records its container id. An anchor this module did not
    build is recorded as ``unknown``: there is nothing of it to check.
    """
    if not name:
        return None
    local = _LOCAL_ANCHORS.get(name)
    record: dict = {"name": name, "process": _known_or_none(_process_identity, pid)}
    if local is not None:
        record.update(kind="local", host_veth=local.host_veth,
                      host_veth_ifindex=(_known_or_none(_ifindex, local.host_veth)
                                         if local.host_veth else None),
                      subnet=local.subnet)
    elif name in _CONTAINER_ANCHORS:
        record.update(kind="container", container_id=_known_or_none(_container_id, name))
    else:
        record.update(kind="unknown")
    return record


def container_record(name: Optional[str]) -> Optional[dict]:
    """Container *name* with the id it has now, so a later removal can check
    it is still the same container."""
    if not name:
        return None
    return {"name": name, "container_id": _known_or_none(_container_id, name)}


def _ip_networks() -> list:
    """Every IPv4 interface address on this host; raises
    :class:`_Uninspectable` when ``ip`` cannot list them."""
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"],
                             capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001
        raise _Uninspectable(f"ip addr: {exc}") from exc
    if out.returncode != 0:
        raise _Uninspectable(f"ip addr: {out.stderr.decode(errors='replace').strip()}")
    found = []
    for line in out.stdout.decode(errors="replace").splitlines():
        for token in line.split():
            if "/" in token and token.count(".") == 3:
                try:
                    found.append(ipaddress.ip_interface(token))
                except ValueError:
                    continue
    return found


def _nat_users(subnet: str) -> int:
    """How many interfaces on this host carry an address in *subnet*."""
    network = ipaddress.ip_network(subnet)
    return sum(1 for iface in _ip_networks() if iface.ip in network)


def _nat_rules(subnet: str) -> int:
    """How many MASQUERADE rules name *subnet*; raises
    :class:`_Uninspectable` when ``iptables`` cannot list them."""
    try:
        out = subprocess.run(["iptables", "-t", "nat", "-S", "POSTROUTING"],
                             capture_output=True, timeout=_ANCHOR_CMD_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001
        raise _Uninspectable(f"iptables: {exc}") from exc
    if out.returncode != 0:
        raise _Uninspectable(f"iptables: {out.stderr.decode(errors='replace').strip()}")
    rule = f"-A POSTROUTING -s {subnet} -j MASQUERADE"
    return sum(1 for line in out.stdout.decode(errors="replace").splitlines()
               if line.strip() == rule)


def _failure(failures: list[dict], resource: str, reason: str) -> bool:
    failures.append({"resource": resource, "reason": reason})
    return False


def _excess_nat_rule(subnet: str) -> bool:
    """Whether *subnet* has a MASQUERADE rule no live interface accounts for —
    that is, the one a removed anchor left. A later sandbox given the same
    /30 brings its own rule and its own interface, and is not counted."""
    return _nat_rules(subnet) > _nat_users(subnet)


def _remove_recorded_container(name: str, recorded: Optional[str], label: str,
                               skipped: list[str], failures: list[dict]) -> bool:
    """Remove container *name* if it is still *recorded*; ``True`` once it is
    confirmed gone or was never ours to remove."""
    if name not in _CONTAINER_ANCHORS and not str(name).startswith("nazelo"):
        # naZelo names every container it starts `nazelo…`; `docker rm -f` on
        # any other name a record holds would remove someone else's.
        skipped.append(f"{label} {name}: not a naZelo container")
        return True
    try:
        current = _container_id(name)
    except _Uninspectable:
        return _failure(failures, f"{label} {name}", "absence_unconfirmed")
    if current is None:
        return True
    if not recorded:
        # Its id could not be read when it was recorded: nothing proves the
        # container there now is the sandbox's, so it is neither removed nor
        # let go.
        return _failure(failures, f"{label} {name}", "identity_unconfirmed")
    if current != recorded:
        skipped.append(f"{label} {name}: not the one recorded")
        return True
    _remove_container(current)
    # The runtime's answer is not the proof; the container's absence is.
    try:
        after = _container_id(name)
    except _Uninspectable:
        return _failure(failures, f"{label} {name}", "absence_unconfirmed")
    if after == current:
        return _failure(failures, f"{label} {name}", "container_not_removed")
    return True


#: The host end of a local anchor's veth pair, as :func:`_start_local_anchor`
#: names it. Recovery deletes no other interface.
_OWN_VETH = re.compile(r"zv[0-9a-f]{6}h")


def _is_anchor_holder(pid: int) -> bool:
    """Whether *pid* runs ``sleep infinity`` — what ``unshare --net`` execs to
    hold a local anchor's namespace open."""
    try:
        cmdline = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except (OSError, ValueError):
        return False
    argv = cmdline.rstrip(b"\0").split(b"\0")
    return len(argv) == 2 and os.path.basename(argv[0]) == b"sleep" and argv[1] == b"infinity"


def _release_anchor_record(record: dict, skipped: list[str],
                           failures: list[dict]) -> bool:
    """Remove anchor *record*, touching only what is still the one recorded.

    ``True`` when nothing of it is left — confirmed removed, or found to be
    someone else's now (listed in *skipped*). ``False`` when a part of it
    survived, or its absence could not be confirmed; each part is named in
    *failures* with a stable reason.
    """
    name = record.get("name") or "?"
    kind = record.get("kind")
    if kind == "container":
        return _remove_recorded_container(name, record.get("container_id"),
                                          "anchor container", skipped, failures)
    if kind != "local":
        # Not built by this module: nothing of it was recorded, nothing to check.
        return True

    veth, ifindex = record.get("host_veth"), record.get("host_veth_ifindex")
    process = record.get("process")
    subnet = record.get("subnet")
    ok = True

    def probe(label, fn, *args):
        nonlocal ok
        try:
            return True, fn(*args)
        except _Uninspectable:
            ok = _failure(failures, label, "absence_unconfirmed")
            return False, None

    # Only what naZelo itself names: a host veth `zv<6 hex>h`, an anchor
    # `nazelo_anchor_local_…`. A record naming anything else — `eth0`, the
    # docker bridge — was not written by naZelo, and recovery runs as root.
    if veth and not _OWN_VETH.fullmatch(str(veth)):
        skipped.append(f"interface {veth}: not a naZelo interface")
        veth = None
    if name not in _LOCAL_ANCHORS and not str(name).startswith("nazelo_anchor_local_"):
        skipped.append(f"anchor {name}: not a naZelo anchor")
        return True

    if name in _LOCAL_ANCHORS:
        # Built by this process: it holds the exact undo list, and the Popen
        # to reap. What follows checks that each step took.
        stop_network_anchor(name)
    else:
        # From a process that is gone. The veth first: deleting it removes
        # its peer inside the namespace.
        if veth:
            known, now = probe(f"interface {veth}", _ifindex, veth)
            if known and now is not None and ifindex is not None and now == ifindex:
                subprocess.run(["ip", "link", "del", veth], capture_output=True,
                               timeout=_ANCHOR_CMD_TIMEOUT_S)
            elif known and now is not None:
                skipped.append(f"interface {veth}: not the one recorded")
        # The namespace goes with its process — if it is still that process.
        if process:
            known, now = probe(f"anchor process {process['pid']}",
                               _process_identity, process["pid"])
            if known and now == process and not _is_anchor_holder(process["pid"]):
                # The same pid, start time and namespace — but not the
                # `sleep infinity` an anchor is: never killed on a record's word.
                skipped.append(f"anchor process {process['pid']}: not a naZelo anchor")
            elif known and now == process:
                try:
                    os.kill(process["pid"], signal.SIGKILL)
                except OSError:
                    pass
                deadline = time.monotonic() + _ANCHOR_CMD_TIMEOUT_S
                while time.monotonic() < deadline:
                    try:
                        if _process_identity(process["pid"]) != process:
                            break
                    except _Uninspectable:
                        break        # the check below records it
                    time.sleep(0.05)
            elif known and now is not None:
                skipped.append(f"anchor process {process['pid']}: not the one recorded")

    # The NAT rule, only for a subnet of naZelo's own pool. The veth is gone by
    # now, so a rule nothing accounts for is the one this anchor left.
    nat_ours = False
    if subnet:
        try:
            network = ipaddress.ip_network(subnet)
            nat_ours = (network.prefixlen == 30
                        and network.subnet_of(ipaddress.ip_network(_LOCAL_ANCHOR_POOL)))
        except (ValueError, TypeError):
            nat_ours = False
        if not nat_ours:
            skipped.append(f"NAT subnet {subnet}: outside naZelo's pool")
        elif name not in _LOCAL_ANCHORS:
            known, excess = probe(f"NAT rule for {subnet}", _excess_nat_rule, subnet)
            if known and excess:
                subprocess.run(["iptables", "-t", "nat", "-D", "POSTROUTING", "-s", subnet,
                                "-j", "MASQUERADE"], capture_output=True,
                               timeout=_ANCHOR_CMD_TIMEOUT_S)
            # The FORWARD rules name this anchor's own veth, which no later
            # sandbox reuses: they are removed whatever else holds the /30.
            if veth:
                _remove_forward_rules(veth, subnet)

    # What is left, checked against the record — whichever path removed it.
    # Each check that cannot be made is a failure too: only a confirmed
    # absence lets the record go.
    if not ok:
        return False
    if veth and ifindex is not None:
        known, now = probe(f"interface {veth}", _ifindex, veth)
        if known and now == ifindex:
            ok = _failure(failures, f"interface {veth}", "interface_not_removed")
    if process:
        known, now = probe(f"anchor process {process['pid']}",
                           _process_identity, process["pid"])
        if known and now == process:
            ok = _failure(failures, f"anchor process {process['pid']}",
                          "anchor_process_alive")
    if subnet and nat_ours:
        known, excess = probe(f"NAT rule for {subnet}", _excess_nat_rule, subnet)
        if known and excess:
            ok = _failure(failures, f"NAT rule for {subnet}", "nat_rule_not_removed")
        if veth:
            known, present = probe(f"FORWARD rules for {veth}", _forward_rule_present,
                                   veth, subnet)
            if known and present:
                ok = _failure(failures, f"FORWARD rules for {veth}",
                              "forward_rule_not_removed")
    return ok


def recover_from_state(state_dir: Path, sandbox_id: str, *,
                       timeout: float = 5.0, before_release=None,
                       seen_empty: bool = False) -> dict:
    """Finish the teardown of a sandbox left ``teardown_degraded``, from its
    state file alone — whether the process that ran it is still there or not.

    Nothing is touched until the cgroup is the one recorded (same inode) and
    is seen empty within *timeout*. *before_release*, when given, runs then —
    the process that ran the sandbox detaches its filter there, so its drop
    counts are sealed. Then the anchors and containers go, each only if it is
    still the one recorded, then the pinned filter objects and the cgroup.

    Each removal is checked, not assumed. ``recovered`` is ``True`` and the
    state file goes only when nothing recorded is left. Otherwise the file
    keeps what is left — and only that — with ``recovery_failures``, one per
    resource with a stable ``reason``, and a later call retries just those.

    *seen_empty* says the caller has just seen the cgroup empty, so it is not
    killed again (its identity is still checked).

    Returns ``{"sandbox_id", "recovered", "reason", "failures", "skipped",
    "run_id"}``. ``reason`` is ``None`` on success, else ``sandbox_id_invalid``,
    ``state_untrusted`` (the file or its directory is not this user's alone,
    see :func:`nazelo.metrics_poller.check_state_file_trusted`; nothing is
    read), ``not_degraded``, ``cgroup_replaced``, ``cgroup_uninspectable``,
    ``workload_survivors`` (nothing was touched) or ``resources_left`` (see
    ``failures``; a resource whose absence could not be confirmed — its tool
    missing or failing — is one, as ``absence_unconfirmed``).
    """
    outcome = {"sandbox_id": sandbox_id, "recovered": False, "reason": None,
               "failures": [], "skipped": [], "run_id": None}
    if not _valid_sandbox_id(sandbox_id):
        outcome["reason"] = "sandbox_id_invalid"
        return outcome
    state_dir = Path(state_dir)
    state_file = state_dir / f"{sandbox_id}.json"
    # What follows deletes interfaces, firewall rules, cgroups and processes
    # as whoever runs it — root, for `sudo nazelo recover`. So the record must
    # be one this user wrote, where no one else could write: a file a workload
    # or another user planted is refused before a word of it is read.
    if state_file.exists() or state_file.is_symlink():
        why = check_state_file_trusted(state_file)
        if why is not None:
            logger.warning("sandbox %s: state refused: %s", sandbox_id, why)
            outcome["reason"] = "state_untrusted"
            return outcome
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = None
    if not isinstance(state, dict) or state.get("status") != TEARDOWN_DEGRADED:
        outcome["reason"] = "not_degraded"
        return outcome
    outcome["run_id"] = state.get("run_id")

    cgroup = state.get("cgroup") or {}
    cgroup_path = Path(cgroup["path"]) if cgroup.get("path") else None
    cgroup_inode = None
    if cgroup_path is not None:
        try:
            cgroup_inode = os.stat(cgroup_path).st_ino
        except FileNotFoundError:
            cgroup_inode = None
        except OSError:
            # Neither there nor gone, as far as this process can tell: nothing
            # is touched on that.
            outcome["reason"] = "cgroup_uninspectable"
            return outcome
    if cgroup_inode is not None:
        same = (cgroup_path.name.endswith(f"-{sandbox_id}")
                and cgroup_inode == cgroup.get("inode"))
        if not same:
            outcome["reason"] = "cgroup_replaced"
            return outcome
        if not seen_empty and not kill_cgroup(cgroup_path, timeout=timeout):
            outcome["reason"] = "workload_survivors"
            return outcome
    # A cgroup that no longer exists held no process: a populated one cannot
    # be removed.

    if before_release is not None:
        try:
            before_release()
        except Exception:  # noqa: BLE001 — the namespaces below take the filter along
            logger.warning("sandbox %s: detaching its filter failed", sandbox_id,
                           exc_info=True)

    skipped: list[str] = outcome["skipped"]
    failures: list[dict] = outcome["failures"]
    anchors_left = [record for record in state.get("anchors") or ()
                    if record and not _release_anchor_record(record, skipped, failures)]
    containers_left = [
        record for record in state.get("containers") or ()
        if record and record.get("name") and not _remove_recorded_container(
            record["name"], record.get("container_id"), "container", skipped, failures)]
    # The namespaces the filter sat in are gone; its pinned objects are named
    # after the sandbox and nothing else can hold them. No filter, no pins.
    for suffix in _BPF_PIN_SUFFIXES if state.get("filter_attached") else ():
        pin = _BPF_ROOT / f"nazelo_{sandbox_id}{suffix}"
        try:
            pin.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            _failure(failures, f"pinned object {pin}", "bpf_pin_not_removed")
    cgroup_left = cgroup_path is not None and not cleanup_cgroup(cgroup_path)
    if cgroup_left:
        _failure(failures, f"cgroup {cgroup_path}", "cgroup_not_removed")

    if failures:
        # Still degraded: what is left, and why, for the next attempt.
        _write_state(state_dir, sandbox_id, {
            **state, "anchors": anchors_left, "containers": containers_left,
            "cgroup": cgroup if cgroup_left else None,
            "recovery_failures": failures,
        })
        outcome["reason"] = "resources_left"
        return outcome
    _remove_state(state_dir, sandbox_id)
    outcome["recovered"] = True
    return outcome


def _verified_teardown(verifier, state_dir: Path, sandbox_id: str, *, trust_level: int,
                       run_id: Optional[str], cgroup_path: Optional[Path] = None,
                       anchors=(), containers=(), filter_attached: bool = False,
                       detach=None) -> list[dict]:
    """Remove what an ended sandbox holds, and check each piece is gone.

    For a sandbox whose workload is known to be gone (its cgroup seen empty,
    or a backend with no cgroup whose processes die with their namespace).
    *anchors* are ``(name, pid)`` pairs this process created with
    :func:`start_network_anchor`, *containers* names; *detach*, when given,
    removes the filter once nothing runs.

    The sandbox is recorded as ``teardown_degraded`` FIRST, with every
    resource and what identifies it, then released through
    :func:`recover_from_state` — so a process that stops halfway leaves a
    sandbox ``nazelo recover`` can finish, and a removal that fails leaves
    the rest recorded with its reason. Returns the failures; empty when
    nothing is left, and then the state file is gone too.
    """
    anchor_records = [r for r in (anchor_record(n, p) for n, p in anchors) if r]
    container_records = [r for r in (container_record(n) for n in containers) if r]
    if cgroup_path is None and not anchor_records and not container_records \
            and not filter_attached:
        return []          # nothing held: no cgroup, no namespace, no filter
    _write_state(state_dir, sandbox_id, {
        "sandbox_id": sandbox_id, "trust_level": trust_level, "run_id": run_id,
        "status": TEARDOWN_DEGRADED, "cgroup": cgroup_record(cgroup_path),
        "anchors": anchor_records, "containers": container_records,
        "filter_attached": bool(filter_attached),
    })
    # The process that built them removes them, with its own undo lists; the
    # records then check, resource by resource, that each removal took, and
    # take what is left.
    if detach is not None:
        try:
            detach()
        except Exception:  # noqa: BLE001 — the namespace's removal takes the filter along
            logger.warning("sandbox %s: detaching its filter failed", sandbox_id,
                           exc_info=True)
    for name, _pid in anchors:
        if name:
            stop_network_anchor(name)
    done = recover_from_state(state_dir, sandbox_id, timeout=1.0, seen_empty=True)
    if done["recovered"]:
        return []
    failures = done["failures"] or [{"resource": f"sandbox {sandbox_id}",
                                     "reason": done["reason"]}]
    logger.error("sandbox %s: its teardown left %s; recorded for `nazelo recover`",
                 sandbox_id, ", ".join(f["resource"] for f in failures))
    _emit_evidence(verifier, "sandbox.teardown.degraded", {
        "sandbox_id": sandbox_id,
        **({"run_id": run_id} if run_id else {}),
        "reason": "resources_left",
        "detail": "a resource of the sandbox would not go; it is kept recorded for retry",
        "failures": failures,
    })
    return failures


def refused_run(reason: RunRefusal, message: str) -> tuple[int, str, str, bool, RunRefusal]:
    """The four values a run reports when it has no exit status of its own,
    plus the code saying which refusal it was.

    Public because ``nazelo-critical``'s backends return the same
    ``ExecutionResult`` and must report the same codes: a caller reading
    ``reason`` cannot be made to care which package produced the run.

    One function, because the pairing is the thing that drifts: eight branches
    across four backends each assigned the exit code, the empty output and the
    sentence by hand, so a ninth would have reported the sentence and no code,
    and nothing would have failed. Unpacked as::

        exit_code, stdout, stderr, truncated, reason = refused_run(
            RunRefusal.TIMEOUT, f"Command timed out after {timeout}s")
    """
    return -1, "", message, False, reason


def _path_is_mounted(path: str) -> bool:
    """Whether something is mounted at exactly *path*.

    Read from ``/proc/self/mountinfo`` rather than ``os.path.ismount``, which
    answers for directories and not for a file with a bind mount on it — which
    is what gVisor's network-namespace sentinel is.

    ``False`` when the table cannot be read: the caller only unmounts on a
    ``True``, and guessing "probably mounted" would run an unmount nothing
    asked for.
    """
    try:
        with open("/proc/self/mountinfo", encoding="utf-8") as f:
            for line in f:
                fields = line.split(" ")
                # mountinfo field 5 is the mount point, with spaces escaped.
                if len(fields) > 4 and fields[4].replace("\\040", " ") == path:
                    return True
    except OSError:
        return False
    return False


def _sweep_abandoned_runsc_roots(state_dir: Path, keep: str) -> None:
    """Give back the gVisor state directories that dead runs left.

    A run killed between its start and its teardown — SIGKILL, the machine
    going down, the agent itself out of memory — leaves its directory behind,
    and ``nazelo recover`` structurally cannot take it: recovery walks the
    sandboxes recorded ``teardown_degraded``, and a run that was killed never
    got to record itself. So each run gives back what the dead ones left,
    which is the only place that can.

    Abandoned means the directory's sandbox has no state file at all, or has
    one whose recorded pid is gone. A sibling still starting has a state file
    with no pid yet and is left alone — its state is written before its
    directory exists, so there is no window where a live run looks dead.
    """
    parent = Path(state_dir) / "runsc"
    if not parent.is_dir():
        return
    for child in parent.iterdir():
        if not child.is_dir() or child.name == keep:
            continue
        try:
            state = json.loads(
                (Path(state_dir) / f"{child.name}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _release_runsc_root(str(child))     # no state at all: nobody owns it
            continue
        pid = state.get("pid")
        if pid is None:
            continue                            # starting, not dead
        try:
            os.kill(int(pid), 0)
        except (OSError, TypeError, ValueError):
            _release_runsc_root(str(child))     # the process that held it is gone
        # a live pid is a live run: leave it


def _release_runsc_root(runsc_root: str) -> None:
    """Give gVisor's own state directory back, and say so when it will not go.

    The directory is per sandbox, so the runtime's state files and its stopped
    container's registry entry go with it. The one thing that has to come off
    first is the network-namespace sentinel: gVisor unmounts its own only when
    the run was unprivileged, and a directory with a mount under it will not
    unlink.

    **Nothing is run unless there is something to release.** An unmount fired
    unconditionally reaches for a subprocess on every single run, which is both
    waste and a door for a failure that has nothing to do with the workload.

    Best effort, like the OCI bundle released beside it, and deliberately NOT
    through the verified teardown: what survives a failure here is an EMPTY
    network namespace — the sandbox ran with `--network=none`, so it has no
    interface and no route — and some state files. Neither reaches anything.
    Making a scratch directory's removal decide whether a run succeeded would
    turn a leak nobody can reach into a run that failed, which is the worse of
    the two.

    Not silent either: a leak nobody can find is a leak nobody fixes.
    """
    sentinel = os.path.join(runsc_root, "null-netns")
    if _path_is_mounted(sentinel):
        try:
            subprocess.run(["umount", sentinel], capture_output=True,
                           timeout=10, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("could not unmount %s: %s", sentinel, exc)
    shutil.rmtree(runsc_root, ignore_errors=True)
    if os.path.exists(runsc_root):
        logger.warning(
            "the gVisor state directory %s would not go; something it holds is "
            "still mounted. Nothing in it reaches the network, but it will not "
            "clear by itself.", runsc_root,
        )


def _degraded_result(command: str, stdout, stderr, backend_name: str, truncated: bool,
                     why: str) -> ExecutionResult:
    """The result of a run whose sandbox was not fully torn down: whatever the
    command returned, no success."""
    return ExecutionResult(
        command=command, exit_code=-1, stdout=stdout,
        stderr=f"{stderr}\n{why}" if stderr else why,
        backend_name=backend_name, verification_status=VerificationStatus.ERROR,
        verification_error=why, truncated=truncated,
        reason=RunRefusal.TEARDOWN_DEGRADED,
    )


def _remove_state(state_dir: Path, sandbox_id: str) -> None:
    """Remove the sandbox state file and its lock companion, ignoring absence.

    Acquires the same companion lock the metrics poller writes under, BEFORE
    unlinking, so removal and an in-flight metrics write are serialized. Without
    this, a poll that read/merged just before teardown would ``os.replace`` the
    state file back into existence after we deleted it — a phantom "running"
    sandbox with a dead pid. The poller's update-only write
    (``allow_create=False``) then finds the file gone and skips, so it cannot
    resurrect it even in the window after we release the lock.
    """
    from nazelo.metrics_poller import _lock_state_file

    target = state_dir / f"{sandbox_id}.json"
    lock_path = target.with_suffix(".json.lock")
    try:
        with _lock_state_file(target):
            try:
                target.unlink()
            except FileNotFoundError:
                pass
    except OSError:
        # Could not take the lock (e.g. dir already gone): fall back to a plain
        # unlink so teardown still makes progress.
        try:
            target.unlink()
        except FileNotFoundError:
            pass
    # The lock file is unlinked last, outside the lock: any poll that races in
    # after this recreates the lock but finds the state file absent and skips.
    try:
        lock_path.unlink()
    except FileNotFoundError:
        pass


class _RunStampedRecorder(SealTrackingRecorder):
    """Wraps an :class:`EvidenceRecorder` to stamp a ``run_id`` into every event.

    The ``run_id`` is the correlation key that ties one sandbox run to whatever
    else the caller correlates it with — PimaTika's egress decisions, a Litatoli
    chain — so an auditor can ask for everything about a single run (ADR-0005 in
    nazelo-critical). Wrapping the recorder means every lifecycle event carries it
    without threading the id through each emit call.

    And, as a :class:`SealTrackingRecorder`, it keeps each event that failed to
    seal, which :func:`_seal_checked` reads back into the run's result.
    """

    def __init__(self, inner: EvidenceRecorder, run_id: str) -> None:
        super().__init__(inner)
        self._run_id = run_id

    def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
        if "run_id" not in details:
            details = {**details, "run_id": self._run_id}
        return super().record_sandbox_event(event, details)


class _CreateUnsealed(Exception):
    """``sandbox.create`` could not be sealed: the run is refused before any
    state, process or filter of it exists. Caught by :func:`_seal_checked`."""


def _emit_evidence(
    recorder: EvidenceRecorder,
    event: str,
    details: dict,
) -> VerificationResult:
    """Persist a sandbox lifecycle event through an :class:`EvidenceRecorder`.

    Accepts any object satisfying the ``EvidenceRecorder`` protocol so
    that backends are not coupled to :class:`EvidenceVerifier` directly.

    A ``sandbox.create`` that does not seal raises :class:`_CreateUnsealed`:
    every backend emits it before it writes state or starts anything, and a
    run whose beginning is not in the chain is one nobody could later be
    shown — so it does not start. Every other event's failure is kept by the
    recorder and turns the run's result to ``ERROR`` (see :func:`_seal_checked`)
    without stopping the teardown.
    """
    tracker = recorder if isinstance(recorder, SealTrackingRecorder) else None
    before = len(tracker.seal_failures) if tracker is not None else 0
    result = recorder.record_sandbox_event(event, details)
    if event == "sandbox.create" and tracker is not None:
        new = [f for f in tracker.seal_failures[before:] if not f["tolerated"]]
        if new:
            raise _CreateUnsealed(new[0]["error"])
    return result


def _seal_lost(recorder, event: str, exc: BaseException) -> None:
    """Record that *event*'s evidence was lost on the way to the recorder —
    an exception before or around the seal, not the recorder's own answer —
    so the run's result carries it instead of a log line nobody reads."""
    logger.error("evidence for %s was not sealed: %s", event, exc, exc_info=True)
    if isinstance(recorder, SealTrackingRecorder):
        recorder.seal_failures.append({"event": event, "error": f"{type(exc).__name__}: {exc}",
                                       "tolerated": False})


def _seal_outcome(result: ExecutionResult, failures: list[dict]) -> ExecutionResult:
    """*result* with the run's unsealed events on it, and never ``PASSED``
    (nor ``FAILED``, which also claims a verified run) when one of them was
    not tolerated by the recorder."""
    if not failures:
        return result
    result.evidence_failures = tuple(result.evidence_failures) + tuple(failures)
    hard = [f["event"] for f in failures if not f["tolerated"]]
    if hard:
        why = "evidence not sealed: " + ", ".join(sorted(set(hard)))
        result.verification_status = VerificationStatus.ERROR
        result.verification_error = (f"{result.verification_error}; {why}"
                                     if result.verification_error else why)
    return result


def _seal_checked(execute):
    """Wrap a backend's ``execute`` so the seal outcome is on its result.

    One place for four backends and their dozen return paths: a branch added
    later cannot forget it. The failures read are this run's own (counted
    from where the run started), from the backend's recorder and from the
    egress controller's when it is a :class:`SealTrackingRecorder` too.
    """
    import functools

    @functools.wraps(execute)
    def wrapper(self, request):
        trackers: list = []
        for t in (getattr(self, "_verifier", None),
                  getattr(getattr(self, "_egress_controller", None), "_verifier", None)):
            if isinstance(t, SealTrackingRecorder) and all(t is not s for s in trackers):
                trackers.append(t)
        marks = [(t, len(t.seal_failures)) for t in trackers]
        try:
            result = execute(self, request)
        except _CreateUnsealed as exc:
            raw = request.command
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.EVIDENCE_UNSEALED,
                f"the evidence recorder could not seal sandbox.create ({exc}); "
                "nothing ran, because a run that is not in the chain could never "
                "be shown to have happened.")
            result = ExecutionResult(
                command=raw if isinstance(raw, str) else " ".join(raw),
                exit_code=exit_code, stdout=stdout, stderr=stderr,
                backend_name=self.backend_name,
                verification_status=VerificationStatus.ERROR,
                verification_error=stderr, truncated=truncated, reason=reason)
        failures = [f for t, n in marks for f in t.seal_failures[n:]]
        return _seal_outcome(result, failures)

    return wrapper


def _tokenize_command(request: ExecutionRequest) -> list[str]:
    """Turn *request.command* into a list of arguments.

    Mirrors :class:`SecureShell`'s ``shlex.split`` logic: strings are
    tokenized unless ``unsafe_shell`` is set; lists are used as-is.

    Raises ``ValueError`` on malformed input (e.g. unterminated quotes)
    so callers can handle cleanup in a guarded lifecycle section.
    """
    if isinstance(request.command, list):
        return list(request.command)
    if request.unsafe_shell:
        return ["sh", "-c", request.command]
    try:
        return shlex.split(request.command)
    except ValueError as exc:
        raise ValueError(f"Malformed command string: {exc}") from exc


# ---------------------------------------------------------------------------
# cgroup v2 subtree helpers (module-level — usable without a TL2 instance)
# ---------------------------------------------------------------------------


def setup_cgroup(cgroup_prefix: str, sandbox_id: str) -> Optional[Path]:
    """Create a cgroup v2 subtree for *sandbox_id* (best-effort).

    Builds the subtree at ``/sys/fs/cgroup/{cgroup_prefix}-{sandbox_id}``
    and applies conservative CPU/memory defaults. Returns the cgroup path
    if created, ``None`` when /sys/fs/cgroup is unavailable or the
    directory can't be created (e.g. non-root environments) — callers
    must tolerate ``None``.

    A created path is NOT proof the limits hold. A caller that promises
    resource limits uses :func:`setup_limited_cgroup`, which says whether they
    were verified.
    """
    return setup_limited_cgroup(cgroup_prefix, sandbox_id)[0]


def setup_limited_cgroup(
    cgroup_prefix: str, sandbox_id: str, *, cgroup_root: Optional[Path] = None,
    memory_max_bytes: int = 0, cpu_millicores: int = 0,
) -> tuple[Optional[Path], Optional[str]]:
    """Create the cgroup and install its CPU and memory limits, then READ THEM
    BACK. Returns ``(path, None)`` when both limits are in force, and
    ``(path_or_None, why)`` when either is not — no cgroup filesystem, no
    permission to create the subtree, a controller the parent does not
    delegate, or a value the kernel did not keep.

    Best-effort limits, with the directory alone returned, would let TL2 —
    whose whole difference from TL1 is "resource-limited" — run without a
    limit and say nothing anywhere a caller would look.

    Whether this will work here is what :func:`probe_cgroup_limits` answers,
    by running the same steps.
    """
    cgroup_path, why = _create_limited_cgroup(
        cgroup_prefix, sandbox_id, cgroup_root=cgroup_root or default_cgroup_root(),
        memory_max_bytes=memory_max_bytes, cpu_millicores=cpu_millicores,
    )
    if why is not None and cgroup_path is None:
        logger.debug("No cgroup for sandbox %s: %s", sandbox_id, why)
    elif why is not None:
        logger.warning(
            "cgroup %s created but resource limits are not enforced: %s",
            cgroup_path, why,
        )
    return cgroup_path, why


def _create_limited_cgroup(
    cgroup_prefix: str, sandbox_id: str, *, cgroup_root: Path,
    memory_max_bytes: int, cpu_millicores: int,
) -> tuple[Optional[Path], Optional[str]]:
    """:func:`setup_limited_cgroup` without its logging, so the probe runs the
    very same steps and a host that refuses them is not a warning per probe."""
    if not cgroup_root.is_dir():
        return None, f"no cgroup v2 filesystem at {cgroup_root}"

    cgroup_path = cgroup_root / f"{cgroup_prefix}-{sandbox_id}"
    try:
        cgroup_path.mkdir(exist_ok=True)
    except OSError as exc:
        return None, f"cannot create {cgroup_path} ({exc})"

    # The profile's ceilings when it names any, the environment's otherwise.
    # The environment values are read once at import, so they are one ceiling
    # for every sandbox this process runs — which is no ceiling at all when the
    # point is to keep one owner's workload off another's memory. A profile
    # that names its own is what makes the limit per sandbox.
    cpu_max = _CGROUP_CPU_MAX
    if cpu_millicores > 0:
        period = 100_000
        cpu_max = f"{max(1_000, cpu_millicores * period // 1000)} {period}"
    memory_max = memory_max_bytes if memory_max_bytes > 0 else _CGROUP_MEMORY_MAX_BYTES

    problems: list[str] = []
    for name, value in (("cpu.max", cpu_max),
                        ("memory.max", str(memory_max)),
                        ("pids.max", str(_CGROUP_PIDS_MAX))):
        try:
            (cgroup_path / name).write_text(value, encoding="utf-8")
            kept = (cgroup_path / name).read_text(encoding="utf-8").split()
        except OSError as exc:
            problems.append(f"{name} could not be set ({exc})")
            continue
        # The kernel keeps "max" for no limit, and rounds memory to a page.
        if not kept or kept[0] == "max":
            problems.append(f"{name} reads back {' '.join(kept) or 'empty'}")
    if problems:
        return cgroup_path, "; ".join(problems)
    return cgroup_path, None


def cgroup_events(cgroup_path: Optional[Path]) -> Optional[dict[str, int]]:
    """How often *cgroup_path*'s ceilings acted: ``{"oom_kill", "pids_max"}``
    from ``memory.events`` and ``pids.events`` — or ``None`` when there is no
    cgroup or either file is unreadable (not "nothing happened")."""
    if cgroup_path is None:
        return None
    try:
        mem = dict(line.split() for line in
                   (cgroup_path / "memory.events").read_text(encoding="utf-8").splitlines())
        pids = dict(line.split() for line in
                    (cgroup_path / "pids.events").read_text(encoding="utf-8").splitlines())
        return {"oom_kill": int(mem["oom_kill"]), "pids_max": int(pids["max"])}
    except (OSError, ValueError, KeyError):
        return None


def cgroup_limits(cgroup_path: Optional[Path]) -> Optional[dict[str, int]]:
    """The limits *cgroup_path* holds, read back from the kernel:
    ``{"cpu_millicores", "memory_bytes", "pids"}`` — or ``None`` when there
    is no cgroup, or one of the three is unreadable or ``max`` (none). What a
    result reports (``runtime_config["limits"]``) is this, never what was
    asked."""
    if cgroup_path is None:
        return None
    try:
        quota, period = (cgroup_path / "cpu.max").read_text(encoding="utf-8").split()[:2]
        memory = (cgroup_path / "memory.max").read_text(encoding="utf-8").strip()
        pids = (cgroup_path / "pids.max").read_text(encoding="utf-8").strip()
        if "max" in (quota, memory, pids):
            return None
        return {"cpu_millicores": int(quota) * 1000 // int(period),
                "memory_bytes": int(memory), "pids": int(pids)}
    except (OSError, ValueError):
        return None


def attach_to_cgroup(cgroup_path: Path, pid: int) -> None:
    """Write *pid* into ``cgroup.procs`` to apply resource limits.

    Logs a warning and continues if attachment fails (e.g. in
    non-root environments) — the sandbox still runs, just without
    cgroup constraints.

    .. deprecated::
        Attaching AFTER a process has started leaves a window in which the agent
        (and anything it forks) runs OUTSIDE the cgroup and escapes its resource
        limits. New code launches the agent already inside the cgroup via
        :func:`launch_in_cgroup`; this remains only for accounting-style attaches
        of an already-confined pid.
    """
    procs_file = cgroup_path / "cgroup.procs"
    try:
        procs_file.write_text(str(pid), encoding="utf-8")
        logger.debug("Attached PID %d to cgroup %s", pid, cgroup_path)
    except OSError as exc:
        logger.warning(
            "Failed to attach PID %d to cgroup %s: %s — "
            "sandbox runs without cgroup resource limits.",
            pid,
            cgroup_path,
            exc,
        )


def launch_in_cgroup(
    argv: list, cgroup_path: Optional[Path], **popen_kwargs
) -> subprocess.Popen:
    """``Popen`` *argv* already placed INSIDE *cgroup_path*, closing the
    launch-then-attach escape window.

    The child joins the cgroup in a ``preexec_fn`` — code that runs in the child
    after ``fork()`` but BEFORE ``exec()`` — by writing its own pid into
    ``cgroup.procs``. The agent therefore begins execution already confined, as
    does every process it forks; there is no interval in which user code runs
    outside the cgroup's CPU/memory/PID limits.

    Because the join happens in ``preexec_fn``, a FAILURE to join raises before
    ``exec()``, so ``Popen`` raises in the parent and the agent never runs user
    code — cgroup attachment failure is a refusal, not a silent unbounded run.

    When *cgroup_path* is ``None`` no cgroup could be prepared (e.g. rootless
    dev): the process is launched WITHOUT confinement (best-effort degradation).
    Callers whose profile promises resource isolation should treat a ``None``
    cgroup as a refusal BEFORE calling this.
    """
    preexec = None
    if cgroup_path is not None:
        procs_file = str(cgroup_path / "cgroup.procs")

        def _join_cgroup() -> None:  # runs in the child, pre-exec
            with open(procs_file, "w", encoding="utf-8") as f:
                f.write(str(os.getpid()))

        preexec = _join_cgroup
    # The descriptors naZelo made for this command line (launch_fds): passed,
    # then closed here, whether the child started or not.
    handed = launch_fds(argv)
    if handed:
        popen_kwargs["pass_fds"] = tuple(popen_kwargs.get("pass_fds", ())) + handed
    try:
        return subprocess.Popen(argv, preexec_fn=preexec, **popen_kwargs)
    finally:
        release_launch_fds(handed)


def kill_cgroup(cgroup_path: Optional[Path], timeout: float = 3.0) -> bool:
    """Kill every process in *cgroup_path* and wait until it is empty.

    Killing the agent's own pid leaves what it forked running — still on the
    network, once the filter is gone. ``cgroup.kill`` (Linux 5.14+) takes the
    whole subtree at once; on an older kernel each pid in ``cgroup.procs`` is
    sent SIGKILL. Returns ``True`` when the cgroup was seen empty, ``False``
    when it could not be read or still held a process at the deadline.

    No cgroup is ``False``: with nothing to read there is no proof the
    workload's processes are gone, and a caller removing a filter on that
    answer would remove it from under a survivor.
    """
    import signal
    import time

    if cgroup_path is None:
        return False
    procs = cgroup_path / "cgroup.procs"
    try:
        (cgroup_path / "cgroup.kill").write_text("1", encoding="utf-8")
    except OSError:
        try:
            for pid in procs.read_text(encoding="utf-8").split():
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except (OSError, ValueError):
                    pass
        except OSError:
            return False
    deadline = time.monotonic() + timeout
    while True:
        try:
            if not procs.read_text(encoding="utf-8").strip():
                return True
        except OSError:
            return False
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)


def cleanup_cgroup(cgroup_path: Optional[Path], timeout: float = 2.0) -> bool:
    """Remove the cgroup subtree if it was created. ``True`` once it is gone.

    A cgroup whose last process was just killed can still count as populated
    for a moment — the task is listed nowhere but has not finished exiting —
    and ``rmdir`` then fails with EBUSY. One attempt left a cgroup behind on
    a loaded host, silently, at debug level. It is retried until *timeout*,
    and a cgroup still there after it is a warning: it is a leak.
    """
    import errno
    import time

    if cgroup_path is None:
        return True
    deadline = time.monotonic() + timeout
    while True:
        try:
            cgroup_path.rmdir()
            return True
        except FileNotFoundError:
            return True
        except OSError as exc:
            if exc.errno != errno.EBUSY or time.monotonic() > deadline:
                logger.warning("Could not remove cgroup %s (%s) — it is left behind.",
                               cgroup_path, exc)
                return False
            time.sleep(0.05)


# ---------------------------------------------------------------------------
# TL2 availability, measured — the probe a caller chooses a trust level by
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Probe:
    """A capability measured on this host: ``ok``, or why not.

    ``reason`` is ``""`` when ``ok``; otherwise it names the step that failed,
    what the kernel answered, and what would make it pass.
    """

    ok: bool
    reason: str = ""


#: The cgroup trials that passed, by (root, prefix, memory, cpu, caller). Only a
#: pass is kept, as for bwrap: a refusal can be momentary — an ancestor's
#: ``cgroup.max.descendants`` taken up by running sandboxes, a cgroup still
#: dying — and keeping it would refuse TL2 until restart. Measuring a refusal
#: again is cheap: it mostly fails at its first step, the mkdir.
_CGROUP_PROBE_OK: set = set()


def _caller_identity() -> tuple:
    """What a probe's answer holds for: this process, as who, from where.

    A pass measured as root is no answer for the child it forks and drops to
    another uid, nor for this process once it has moved to another cgroup or
    changed its credentials — each of those decides whether the same steps
    succeed. So a cached answer is only given back to the same identity.
    """
    return (os.getpid(), os.geteuid(), os.getegid(), tuple(sorted(os.getgroups())),
            _own_cgroup(), _pid_namespace())


def probe_cgroup_limits(
    *, cgroup_prefix: str = DEFAULT_CGROUP_PREFIX, memory_max_bytes: int = 0,
    cpu_millicores: int = 0, cgroup_root: Optional[Path] = None,
    refresh: bool = False,
) -> Probe:
    """Will :func:`setup_limited_cgroup` work here, and a workload join the
    cgroup it makes? Answered by doing it.

    A cgroup ``{cgroup_prefix}-probe-<pidns>-<pid>-<start>-<hex>`` is created
    under *cgroup_root* by the same code as :func:`setup_limited_cgroup`, with
    the same limits, read back; a short-lived child of this process then writes
    its own pid into its ``cgroup.procs``, as :func:`launch_in_cgroup` does
    before exec, and says on a pipe whether the kernel took it; the child is
    killed and reaped, and the cgroup removed, pass, fail or interrupt. A cgroup
    that cannot be removed is a failure too: every run would leave one. A host
    where that child could not be supervised safely — no pidfd, and SIGCHLD
    ignored or ``SA_NOCLDWAIT`` — gets no child and ``ok=False``.

    Reading the tree instead cannot be exact. A writable root with ``cpu`` and
    ``memory`` delegated says nothing of ``cgroup.max.descendants`` and
    ``cgroup.max.depth`` on each ancestor, of an LSM or a read-only mount, nor
    of the rule that moving a process needs write access to ``cgroup.procs`` of
    the common ancestor of where it is and where it goes — a subtree delegated
    to this user while this process runs outside it is refused there.

    The answer is a measurement of this moment, for this process: the same run
    can still be refused later — the ancestors' descendants taken up by
    concurrent sandboxes, this process moved to another cgroup, delegation
    withdrawn, an LSM that judges the workload once it has exec'd. A pass is
    cached only for the same process, credentials, cgroup and pid namespace;
    ``refresh=True`` measures again.
    """
    cgroup_root = cgroup_root or default_cgroup_root()
    key = (str(cgroup_root.resolve()), cgroup_prefix, memory_max_bytes, cpu_millicores,
           _caller_identity())
    if not refresh and key in _CGROUP_PROBE_OK:
        return Probe(True)
    result = _cgroup_trial(cgroup_root, cgroup_prefix, memory_max_bytes, cpu_millicores)
    if result.ok:
        _CGROUP_PROBE_OK.add(key)
    else:
        _CGROUP_PROBE_OK.discard(key)
    return result


def probe_tl2(
    *, cgroup_prefix: str = DEFAULT_CGROUP_PREFIX, memory_max_bytes: int = 0,
    cpu_millicores: int = 0, refresh: bool = False,
) -> Probe:
    """Can :class:`TrustLevel2Backend` run here? ``Probe(ok, reason)``.

    Everything its ``execute()`` needs from the host, measured: Linux, bwrap
    that runs (:func:`fs_launcher_status`), and a cgroup with CPU and memory
    limits that can be created, joined and removed
    (:func:`probe_cgroup_limits`, under ``/sys/fs/cgroup`` as TL2 uses).
    *cgroup_prefix* and the limits are the backend's and its profile's; ``0``
    is the environment's default, as in :func:`setup_limited_cgroup`.

    This is what ``TrustLevel2Backend.is_available()`` answers. A caller that
    picks a trust level by it (an orchestrator does) gets ``ok=False`` with the reason
    on a host without cgroup delegation (a hosted CI runner, an unprivileged
    container) instead of a level that is then refused at run time.

    Passes are cached for the same process and identity, failures are not;
    ``refresh=True`` measures both again. Like every probe, it says what holds
    now (see :func:`probe_cgroup_limits`).
    """
    global _FS_LAUNCHER_WORKS
    if platform.system() != "Linux":
        return Probe(False, "TL2 needs Linux")
    if refresh:
        _FS_LAUNCHER_WORKS = False
    usable, why = fs_launcher_status()
    if not usable:
        return Probe(False, why)
    return probe_cgroup_limits(
        cgroup_prefix=cgroup_prefix, memory_max_bytes=memory_max_bytes,
        cpu_millicores=cpu_millicores, refresh=refresh,
    )


def _cgroup_trial(
    cgroup_root: Path, cgroup_prefix: str, memory_max_bytes: int, cpu_millicores: int,
) -> Probe:
    """One trial of :func:`probe_cgroup_limits`, uncached."""
    _sweep_probe_cgroups(cgroup_root, cgroup_prefix)
    name = _probe_cgroup_name(cgroup_prefix)
    sandbox_id = name[len(cgroup_prefix) + 1:]
    target = cgroup_root / name
    if target.exists():
        # setup_limited_cgroup reuses a directory; the probe removes its own,
        # and only its own.
        return Probe(False, f"{target} already exists")

    verdict = Probe(False, "the probe was interrupted")
    try:
        path, why = _create_limited_cgroup(
            cgroup_prefix, sandbox_id, cgroup_root=cgroup_root,
            memory_max_bytes=memory_max_bytes, cpu_millicores=cpu_millicores,
        )
        if why is not None:
            verdict = Probe(False, _explain_cgroup_refusal(cgroup_root, path, why))
        else:
            refused = _join_probe_child(target / "cgroup.procs")
            if refused is None:
                verdict = Probe(True)
            else:
                verdict = Probe(False, _explain_join_refusal(target, refused))
    finally:
        if not cleanup_cgroup(target):
            verdict = Probe(False, "; ".join(filter(None, (
                "" if verdict.ok else verdict.reason,
                f"the probe's cgroup {target} could not be removed, as no run's "
                f"would be"))))
    return verdict


#: What the probe's child runs: join, then say so on stdout. The answer travels
#: on the pipe, not in the exit status — with SIGCHLD ignored the kernel reaps
#: the child itself and no status can be read, while the join went through.
_PROBE_JOIN_CODE = (
    "import os, sys\n"
    "try:\n"
    "    with open(sys.argv[1], 'w') as f:\n"
    "        f.write(str(os.getpid()))\n"
    "except OSError as e:\n"
    "    os.write(1, ('refused %s' % e).encode())\n"
    "    sys.exit(1)\n"
    "os.write(1, b'joined')\n"
)


def _join_probe_child(procs_file: Path) -> Optional[str]:
    """Start a child that writes its own pid into *procs_file*; ``None`` when
    the kernel took it, else what the child was told.

    Spawned, like the bwrap probe, rather than through ``subprocess`` — a test
    that patches ``Popen`` must not answer for the host. The child is a fresh
    interpreter, of this process's uid and cgroup, as a workload's child is. It
    runs fixed code under ``-I -S`` and is given ``PATH`` alone: nothing of this
    process's environment is its business. It is dead and reaped when this
    returns or raises (:func:`_spawn_probe`), so the cgroup it joined is empty
    again for the removal that follows.
    """
    argv = [sys.executable, "-I", "-S", "-c", _PROBE_JOIN_CODE, str(procs_file)]
    try:
        done = _spawn_probe(argv, env={"PATH": os.environ.get("PATH", os.defpath)})
    except OSError as exc:
        return f"the probe's child could not be started: {exc}"
    if not done.stopped:
        return f"the probe's child pid {done.pid} could not be confirmed stopped"
    if done.stdout == "joined":
        return None
    if done.stdout.startswith("refused "):
        return done.stdout[len("refused "):]
    if done.timed_out:
        return (f"the probe's child did not answer within "
                f"{_FS_PROBE_TIMEOUT_S:.0f}s and was killed")
    lines = done.stderr.splitlines()
    return lines[-1] if lines else f"the probe's child exited {done.rc} without an answer"


def _explain_cgroup_refusal(cgroup_root: Path, created: Optional[Path], why: str) -> str:
    """*why* from :func:`setup_limited_cgroup`, with what would make it pass."""
    import errno

    def said(*codes: int) -> bool:
        return any(f"[Errno {code}]" in why for code in codes)

    if created is None:
        if said(errno.EACCES, errno.EPERM):
            return (f"{why}: {cgroup_root} is not delegated to uid "
                    f"{os.geteuid()} — run as root, or under a cgroup subtree "
                    f"delegated to this user that this process already runs in")
        if said(errno.EAGAIN):
            return (f"{why}: cgroup.max.descendants or cgroup.max.depth is "
                    f"reached at {cgroup_root} or one of its ancestors")
        if said(errno.EROFS):
            return f"{why}: the cgroup filesystem is mounted read-only here"
        return why
    absent = [controller for controller, name in (("cpu", "cpu.max"),
                                                 ("memory", "memory.max"))
              if not (created / name).exists()]
    if absent:
        return (f"{why}: {' and '.join(absent)} not enabled in "
                f"{cgroup_root}/cgroup.subtree_control")
    return why


def _explain_join_refusal(target: Path, refused: str) -> str:
    """What the probe's child was told by ``cgroup.procs``, and why."""
    import errno

    why = f"a process cannot join {target} through cgroup.procs ({refused})"
    if f"[Errno {errno.EACCES}]" in refused or f"[Errno {errno.EPERM}]" in refused:
        why += (f": moving a process needs write access to that file and to "
                f"cgroup.procs of the common ancestor of its cgroup "
                f"({_own_cgroup()}) and the new one, so a subtree delegated to "
                f"uid {os.geteuid()} is not enough while this process runs "
                f"outside it")
    return why


def _own_cgroup() -> str:
    """This process's cgroup v2 path, for a message."""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines():
            if line.startswith("0::"):
                return line[3:]
    except OSError:
        pass
    return "unknown"


#: ``<pidns>-<pid>-<start>-<hex>`` after ``{prefix}-probe-``: who made it.
_PROBE_NAME = re.compile(r"(\d+)-(\d+)-(\d+)-([0-9a-f]{32})")


def _probe_cgroup_name(cgroup_prefix: str) -> str:
    """``{prefix}-probe-<pidns>-<pid>-<start>-<hex>``: the probe's cgroup,
    named after the process that makes it, so a later sweep can tell whether
    that process is gone. ``0-0-0`` when this process cannot be identified
    (see :func:`_probe_maker`): such a name is never swept."""
    nsino, pid, start = _probe_maker() or (0, 0, 0)
    return f"{cgroup_prefix}-probe-{nsino}-{pid}-{start}-{uuid.uuid4().hex}"


def _sweep_probe_cgroups(cgroup_root: Path, cgroup_prefix: str) -> None:
    """Remove the probe cgroups a probe killed mid-trial left behind.

    Only what can be proven abandoned: a name of exactly the probe's form,
    made in THIS pid namespace, by a process proven gone
    (:func:`_probe_maker_gone`). A pid from another namespace means nothing
    here (``os.kill(pid, 0)`` asks this namespace about it), so such a cgroup
    is never removed, whatever it looks like; nor is one whose maker cannot be
    inspected. ``rmdir`` takes only an empty cgroup in any case.
    """
    me = _probe_maker()
    if me is None:
        return
    marker = f"{cgroup_prefix}-probe-"
    try:
        names = [p.name for p in cgroup_root.iterdir() if p.name.startswith(marker)]
    except OSError:
        return
    for name in names:
        found = _PROBE_NAME.fullmatch(name[len(marker):])
        if found is None:
            continue
        nsino, pid, start = (int(g) for g in found.groups()[:3])
        if nsino == 0 or nsino != me[0]:
            continue
        if not _probe_maker_gone(pid, start):
            continue              # still running, or nothing proves otherwise
        try:
            (cgroup_root / name).rmdir()
        except OSError:
            continue


def _probe_maker() -> Optional[tuple]:
    """``(pid namespace inode, pid, start time)`` of this process, or ``None``
    when ``/proc`` is not this pid namespace's (a namespace entered without
    remounting it): the pids it shows would be another namespace's."""
    try:
        if int(os.readlink("/proc/self")) != os.getpid():
            return None
    except (OSError, ValueError):
        return None
    nsino = _pid_namespace()
    try:
        start = _proc_start_time("self")
    except _Uninspectable:
        return None
    if not nsino:
        return None
    return nsino, os.getpid(), start


def _pid_namespace() -> int:
    """The inode of this process's pid namespace; ``0`` when unknown."""
    try:
        return os.stat("/proc/self/ns/pid").st_ino
    except OSError:
        return 0


def _proc_start_time(pid, proc: Path = Path("/proc")) -> Optional[int]:
    """When *pid* started (``/proc/<pid>/stat`` field 22, ticks since boot).
    Raises :class:`_Uninspectable` when it cannot be read — absent included:
    whether an absence means anything is :func:`_probe_maker_gone`'s call."""
    try:
        stat = (proc / str(pid) / "stat").read_text(encoding="utf-8")
        # Fields 3.. follow the command name, which may hold spaces or ")".
        return int(stat[stat.rindex(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError) as exc:
        raise _Uninspectable(f"process {pid}: {exc}") from exc


def _probe_maker_gone(pid: int, start: int, proc: Path = Path("/proc")) -> bool:
    """Whether the process that named a probe cgroup is PROVEN gone.

    Three answers, and only two are proof: no ``/proc/<pid>`` on a ``/proc``
    that shows every process (absent), or a ``/proc/<pid>`` that started at
    another time (the pid was reused). Anything else — refused, unreadable,
    malformed, or an absence on a ``/proc`` mounted ``hidepid``, which hides
    other users' processes — is unknown, and unknown is kept.
    """
    try:
        return _proc_start_time(pid, proc) != start
    except _Uninspectable as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return not _proc_hides_pids(proc)
        return False


def _proc_hides_pids(proc: Path = Path("/proc")) -> bool:
    """``True`` unless *proc*'s mount is seen to show every process: a
    ``hidepid`` other than 0/off, or a mount that cannot be read, may hide one
    that is alive."""
    try:
        mountinfo = (proc / "self" / "mountinfo").read_text(encoding="utf-8")
    except OSError:
        return True
    hides = True                  # no proc mount there: nothing is proven
    for line in mountinfo.splitlines():   # the last mount on the path is the one seen
        fields = line.split()
        if len(fields) < 6 or fields[4] != str(proc) or " - proc " not in line:
            continue
        options = ",".join((fields[5], line.split(" - ", 1)[1].split()[-1]))
        hidepid = [o.split("=", 1)[1] for o in options.split(",")
                   if o.startswith("hidepid=")]
        hides = bool(hidepid) and hidepid[-1] not in ("0", "off")
    return hides


def _parse_fs_capabilities(
    capabilities: frozenset[str],
) -> tuple[bool, bool, set[str], set[str]]:
    """Parse filesystem capability grants from a capability set.

    Returns ``(can_read_workspace, can_write_workspace,
    read_paths, write_paths)`` where ``read_paths`` / ``write_paths``
    are sets of explicit path grants beyond ``workspace``.
    """
    can_read_workspace = False
    can_write_workspace = False
    read_paths: set[str] = set()
    write_paths: set[str] = set()
    for cap in capabilities:
        if cap == "fs:read:workspace":
            can_read_workspace = True
        elif cap == "fs:write:workspace":
            can_write_workspace = True
        elif cap.startswith("fs:read:"):
            read_paths.add(cap[len("fs:read:"):])
        elif cap.startswith("fs:write:"):
            write_paths.add(cap[len("fs:write:"):])
    # Write implies read for the same scope
    if can_write_workspace:
        can_read_workspace = True
    return can_read_workspace, can_write_workspace, read_paths, write_paths


# The host directory the secrets broker resolves file-backed refs against. A
# deployment points it at its own credential store; the default keeps dev simple.
def _searchable_by_all(path: str) -> bool:
    """Every directory from / down to *path* lets any user pass (``o+x``)."""
    try:
        resolved = Path(path).resolve()
        return all(os.stat(d).st_mode & 0o001 for d in (resolved, *resolved.parents))
    except OSError:
        return False


def handed_base(identity) -> Optional[str]:
    """Where to make a run's directory that a root-run workload must reach (its
    launch gate, its doors, :func:`_workload_share`); ``None`` (the temporary
    directory) without an identity.

    The temporary directory when every user can pass through it, else
    ``/tmp``. Root's ``TMPDIR`` can be private (``0700``: a test harness's, a
    service's own): a gate made there is one the workload's user cannot reach,
    and bwrap, opening the mount source as that user, refuses the run."""
    if identity is None:
        return None
    for base in (tempfile.gettempdir(), "/tmp"):
        if _searchable_by_all(base):
            return base
    raise RuntimeError(
        f"neither {tempfile.gettempdir()} nor /tmp can be passed through by uid "
        f"{identity.uid}: the workload's launch gate and doors would be out of its "
        "reach. Refusing to run.")


def _workload_share(identity) -> Path:
    """A directory of this run's for what its workload is handed — the run's
    CA bundle, the proxy's OPC UA certificate, the spawn-denial log — removed
    with the run.

    Not in the state directory: that one is root's and ``0700`` when naZelo
    runs as root, and the workload is then another user (workload_identity),
    whose bwrap opens every mount source as that user. Its group may read and
    search this one (:func:`open_to_workload`)."""
    share = Path(tempfile.mkdtemp(prefix="nazelo-share-", dir=handed_base(identity)))
    open_to_workload(share, identity)
    return share


def _secrets_source_dir() -> Path:
    return Path(os.environ.get(
        "NAZELO_SECRETS_DIR", str(Path.home() / ".config" / "nazelo" / "secrets")))


def _secret_mounts(capabilities) -> list[tuple[Path, str]]:
    """The read-only credential binds the secrets broker grants: ONLY the refs the
    permit declared (``secret:<ref>`` caps), each resolved to a host file and mounted
    at ``/run/secrets/<name>``. A ref the broker cannot resolve to an existing
    file is skipped — fail-closed: the workload gets exactly the declared secrets
    and nothing else, and an undeclared secret is simply absent from the sandbox.

    A ref is either ``file:<abs-path>`` or a bare name resolved under
    :func:`_secrets_source_dir`."""
    src = _secrets_source_dir()
    mounts: list[tuple[Path, str]] = []
    for cap in capabilities or ():
        if not cap.startswith("secret:"):
            continue
        ref = cap[len("secret:"):]
        if ref.startswith("file:"):
            host = Path(ref[len("file:"):])
            name = host.name
        else:
            host = src / ref
            name = ref.replace("/", "_")
        if host.is_file():
            mounts.append((host, f"/run/secrets/{name}"))
    return mounts


_O_PATH = getattr(os, "O_PATH", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _granted_path(entry: str) -> Path:
    """The explicit path grant *entry* (``fs:read:<p>``, ``fs:write:<p>``),
    absolute, with no symbolic link in any component: a granted path is
    mounted where it leads, and a link would hand the workload wherever it
    points. Raises ``PermissionError``."""
    lexical = Path(os.path.abspath(entry))
    if not os.path.isabs(entry) or Path(os.path.realpath(lexical)) != lexical:
        raise PermissionError(
            f"granted path '{entry}' is not absolute or holds a symbolic link — refusing to "
            "mount where it leads")
    return lexical


_LIVE_LOCK = threading.Lock()
#: id(pins) → (its sandbox's read-write mounts, the paths it mounts by name),
#: for every sandbox of this process between its pins and the end of its run.
_LIVE: dict[int, tuple[frozenset[Path], frozenset[Path]]] = {}


def _rw_mounts(workspace: Path, can_write_ws: bool, allowed_write: set[Path] | None,
               ) -> frozenset[Path]:
    """What a sandbox mounts read-write from the host: its workspace when
    granted, and its write grants."""
    ws = {workspace.resolve()} if can_write_ws else set()
    return frozenset(ws | set(allowed_write or ()))


def _who_writes(mode: int) -> str:
    return " and ".join(w for w, bit in (("its group", 0o020), ("others", 0o002)) if mode & bit)


def _me() -> str:
    """This user's name, for a fix to type; its uid when it has none."""
    try:
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        return str(os.geteuid())


def _holds_a_parent(mount: Path, path: Path) -> bool:
    """*mount* contains a directory on the way to *path*: what is written in
    *mount* can swap a component of *path*."""
    return mount != path and path.is_relative_to(mount)


class _GrantPins:
    """Each explicit path grant opened once, component by component, without
    following a link (``O_PATH | O_NOFOLLOW``, every component's type
    checked), each directory on the way this user's or root's and writable
    by no one else — or sticky, like ``/tmp`` — so that no other user can
    swap a component of it. A grant absent when pinned is not mounted at
    all — never by its name, which may meanwhile have become a link.

    *by_descriptor* (bubblewrap): mounted from that descriptor
    (``--bind-fd``) rather than by its name, so a component swapped for a
    link between the check and the mount leads nowhere new. runsc can do
    neither — it follows a link in a mount source, and refuses a
    ``/proc/self/fd/<n>`` source, inherited or not (it does not start:
    measured with gVisor, 2026-11-11) — so TL3 mounts by name, and:

    - no read-write mount of a sandbox of this process — this one's
      (*rw_mounts*) or another's still running — contains a directory on the
      way to a path mounted by name: no sandbox can swap one of its
      components; each sandbox's are noted here for as long as it runs, and
      one that would break that is refused, whichever comes second;
    - :meth:`verify`, just before runsc starts, checks each path still leads,
      without a link, to the very directory pinned.

    What is left is the host's own: a process of this same user, outside
    any sandbox, swapping a component between :meth:`verify` and runsc's
    mount. That is accepted (docs/REFERENCE.md, "TL3 grants by name").

    The descriptors close, and the sandbox's mounts stop counting, when the
    pins are closed or dropped, once the run is over."""

    def __init__(self, paths: set[Path], workspace: Path, *, by_descriptor: bool = True,
                 rw_mounts: frozenset[Path] = frozenset(),
                 owner: Optional[int] = None) -> None:
        self._fds: dict[Path, int] = {}
        self._ids: dict[Path, tuple[int, int]] = {}
        self._by_descriptor = by_descriptor
        #: Whose grants these are: this process's user, or — naZelo run as
        #: root — the workload's (workload_identity). A write grant must be
        #: theirs: a root-owned one would be a grant the workload cannot use.
        self._owner = owner
        #: The grants mounted read-write: theirs must be this user's own.
        self._writable = frozenset(rw_mounts)
        ws = workspace.resolve()
        try:
            for p in sorted(paths):
                if p != ws and os.path.lexists(p):
                    fd = self._open(p, writable=p in self._writable, owner=owner)
                    self._fds[p] = fd
                    st = os.fstat(fd)
                    self._ids[p] = (st.st_dev, st.st_ino)
            self._register(frozenset(rw_mounts),
                           frozenset() if by_descriptor else frozenset(self._fds))
        except BaseException:
            self.close()
            raise

    def _register(self, rw: frozenset[Path], named: frozenset[Path]) -> None:
        with _LIVE_LOCK:
            live = list(_LIVE.values())
            every_rw = rw.union(*(r for r, _ in live))
            for path in named:
                for mount in every_rw:
                    if _holds_a_parent(mount, path):
                        raise PermissionError(
                            f"granted path '{path}' is mounted by name (TL3) and '{mount}', "
                            "mounted read-write in a sandbox, contains a directory on its way — "
                            "refusing it: that sandbox could swap it for a link")
            for path in frozenset().union(*(n for _, n in live)):
                for mount in rw:
                    if _holds_a_parent(mount, path):
                        raise PermissionError(
                            f"'{mount}' would be mounted read-write and contains a directory on "
                            f"the way to '{path}', mounted by name by a running TL3 sandbox — "
                            "refusing it: this sandbox could swap it for a link")
            _LIVE[id(self)] = (rw, named)

    def pinned(self, path: Path) -> bool:
        """*path* was there when pinned, and is mounted from its pin."""
        return path in self._fds

    def is_dir(self, path: Path) -> bool:
        import stat as _stat

        return _stat.S_ISDIR(os.fstat(self._fds[path]).st_mode)

    @staticmethod
    def _open(path: Path, *, writable: bool = False, owner: Optional[int] = None) -> int:
        """*path* opened as described above, and who may change it checked on
        the descriptor itself (``fstat``), never by name:

        - each directory on the way is root's or this user's, and writable by
          no one else — or sticky (``/tmp``), and then what is in it on the
          way is this user's or root's: another user's entry there is theirs
          to rename, and to swap for a link before a mount by name;
        - the grant itself is this user's, and writable by neither group nor
          others. A read-only grant may be root's instead — the interpreter
          and toolchain paths a sandbox reads (``/usr/lib/python3``), which
          only root can change. A write grant never: it is this user's own.

        "This user" is *owner* when given: naZelo runs as root and the
        workload as *owner* (:func:`workload_identity`).
        """
        import stat as _stat

        if not _O_PATH or not _O_NOFOLLOW:
            raise PermissionError(
                f"granted path '{path}': no O_PATH here to open it without following a link — "
                "refusing to mount it")
        euid = os.geteuid() if owner is None else owner
        fd = os.open("/", _O_PATH | os.O_DIRECTORY)
        try:
            parts = path.parts[1:]
            st = os.fstat(fd)
            for i, part in enumerate(parts):
                parent = os.fstat(fd)
                here = Path("/", *parts[:i])
                open_to_others = bool(parent.st_mode & 0o022)
                sticky = bool(parent.st_mode & _stat.S_ISVTX)
                if parent.st_uid not in (0, euid):
                    raise PermissionError(
                        f"granted path '{path}': '{here}', on the way to it, belongs to uid "
                        f"{parent.st_uid} — it can be changed by another user, who could swap "
                        "what is in it for a link; refusing to mount it. Fix: give it to root "
                        f"or to this user (`sudo chown root {here}`), or install what is "
                        "granted elsewhere")
                if open_to_others and not sticky:
                    raise PermissionError(
                        f"granted path '{path}': '{here}', on the way to it, is writable by "
                        f"{_who_writes(parent.st_mode)} (mode {parent.st_mode & 0o7777:o}) — it "
                        "can be changed by another user, who could swap what is in it for a "
                        f"link; refusing to mount it. Fix: `chmod go-w {here}`")
                nfd = os.open(part, _O_PATH | _O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nfd
                st = os.fstat(fd)
                if _stat.S_ISLNK(st.st_mode) or (i < len(parts) - 1
                                                 and not _stat.S_ISDIR(st.st_mode)):
                    raise PermissionError(
                        f"granted path '{path}': '{part}' became a symbolic link or not a "
                        "directory — refusing to mount where it leads")
                if open_to_others and st.st_uid not in (0, euid):
                    raise PermissionError(
                        f"granted path '{path}': '{here / part}', in '{here}' which anyone may "
                        f"write to, belongs to uid {st.st_uid} — who can swap it for a link; "
                        f"refusing to mount it. Fix: move it out of '{here}', or "
                        f"`sudo chown {_me()} {here / part}`")
            if st.st_uid != euid and (writable or st.st_uid != 0):
                raise PermissionError(
                    f"granted path '{path}' belongs to uid {st.st_uid}, not to "
                    f"{'this user' if owner is None else 'the workload'} "
                    f"({euid}){'' if writable else ' nor to root'} — refusing to mount it. "
                    f"Fix: `sudo chown {_me() if owner is None else euid} {path}`")
            if st.st_mode & 0o022:
                raise PermissionError(
                    f"granted path '{path}' is writable by its group or by others "
                    f"(mode {st.st_mode & 0o7777:o}) — refusing to mount it. "
                    f"Fix: `chmod go-w {path}`")
        except BaseException:
            os.close(fd)
            raise
        return fd

    def source(self, path: Path) -> str:
        """What to mount for *path* by name: *path* itself (runsc)."""
        return str(path)

    def bwrap_bind(self, path: Path, *, rw: bool) -> list[str]:
        """bubblewrap's arguments mounting *path* at *path*: from its pinned
        descriptor (``--bind-fd``, ``--ro-bind-fd``; the descriptor is handed
        to bwrap, :meth:`fds`); never by name. Nothing for a path not pinned."""
        if not self._by_descriptor or path not in self._fds:
            return []
        return ["--bind-fd" if rw else "--ro-bind-fd", str(self._fds[path]), str(path)]

    def fds(self) -> tuple[int, ...]:
        """The descriptors bwrap mounts from, for its ``pass_fds``."""
        return tuple(self._fds.values()) if self._by_descriptor else ()

    def verify(self) -> None:
        """Each pinned path, walked again without following a link, still
        leads to the directory pinned. Raises ``PermissionError``."""
        for path, ident in self._ids.items():
            fd = self._open(path, writable=path in self._writable, owner=self._owner)
            try:
                st = os.fstat(fd)
            finally:
                os.close(fd)
            if (st.st_dev, st.st_ino) != ident:
                raise PermissionError(
                    f"granted path '{path}' changed between naZelo's check and the mount — "
                    "refusing to mount it")

    def close(self) -> None:
        with _LIVE_LOCK:
            _LIVE.pop(id(self), None)
        for fd in self._fds.values():
            with contextlib.suppress(OSError):
                os.close(fd)
        self._fds.clear()

    def __del__(self) -> None:
        self.close()


def _check_fs_access(
    capabilities: frozenset[str],
    request: ExecutionRequest,
    workspace_path: Path,
) -> tuple[bool, bool, set[Path], set[Path]]:
    """Validate and resolve filesystem capability scope.

    Returns ``(can_read_ws, can_write_ws, allowed_read, allowed_write)``
    where *allowed_read* / *allowed_write* are sets of resolved
    :class:`Path` objects that may be mounted.

    Raises ``PermissionError`` when:
    - No read capability is granted at all.
    - The request's ``cwd`` falls outside every allowed read path.
    """
    can_read_ws, can_write_ws, read_paths, write_paths = _parse_fs_capabilities(capabilities)

    if not can_read_ws and not read_paths:
        raise PermissionError(
            "No filesystem read capability granted (need at least fs:read:workspace)"
        )

    ws = workspace_path.resolve()
    allowed_read: set[Path] = set()
    allowed_write: set[Path] = set()

    if can_read_ws:
        allowed_read.add(ws)
    if can_write_ws:
        allowed_write.add(ws)
        allowed_read.add(ws)

    # No link in a granted path: naZelo mounts where a path leads, and a
    # component made a link — before naZelo looked, or between its check and
    # the mount (:class:`_GrantPins`) — would mount wherever it points.
    for p in read_paths:
        allowed_read.add(_granted_path(p))
    for p in write_paths:
        rp = _granted_path(p)
        allowed_write.add(rp)
        allowed_read.add(rp)
    # A path grant that names the workspace IS the workspace grant. Every
    # backend's explicit-path loop skips the workspace, expecting the workspace
    # mount to cover it; left as a path grant, a permit that declares its own
    # workspace by path got no workspace at all.
    if ws in allowed_write:
        can_write_ws = True
    if ws in allowed_read:
        can_read_ws = True

    cwd = Path(request.cwd).resolve() if request.cwd else ws

    def _under(path: Path, roots: set[Path]) -> bool:
        return any(path == r or r in path.parents for r in roots)

    # /tmp is always mounted as tmpfs in every backend — exempt it
    # from the read-scope check so commands may use it as cwd.
    tmp_root = Path("/tmp").resolve()
    cwd_exempt = (cwd == tmp_root or tmp_root in cwd.parents)

    if not cwd_exempt and not _under(cwd, allowed_read):
        raise PermissionError(
            f"Requested cwd '{cwd}' is outside granted filesystem read scope"
        )

    return can_read_ws, can_write_ws, allowed_read, allowed_write


def _validate_extra_bind_paths(
    extra_bind_paths: frozenset[str],
    allowed_read: set[Path],
) -> list[Path]:
    """Resolve caller-supplied extra bind-mounts against the signed read scope.

    Each ``extra_bind_paths`` entry is mounted **read-only** into the sandbox
    rootfs. The field is part of the BLAKE3-signed token payload, so a mutated
    token no longer verifies — but defence in depth still requires every entry
    to be backed by an explicit filesystem read capability: it must equal, or
    be nested under, one of the resolved *allowed_read* roots (which derive
    from ``fs:read:*`` grants). This ties extra mounts to signed filesystem
    capabilities rather than an unbounded bypass list.

    Returns the resolved :class:`Path` objects (sorted, deterministic). Raises
    ``PermissionError`` (fail closed) for any entry outside the read scope.
    Coverage is a capability decision, not a host-state one, so non-existent
    paths are still validated here; the backends skip mounting paths absent
    on the host at mount-construction time.
    """
    validated: list[Path] = []
    for entry in sorted(extra_bind_paths or ()):
        resolved = Path(entry).resolve()
        if not any(resolved == r or r in resolved.parents for r in allowed_read):
            raise PermissionError(
                f"extra_bind_paths entry '{entry}' is not covered by any "
                f"granted filesystem read capability (need a matching "
                f"fs:read:<path> grant) — refusing to mount an unsigned host path."
            )
        validated.append(resolved)
    return validated


# ---------------------------------------------------------------------------
# Network launch gate — keep an untrusted workload paused until the egress
# filter is attached (no pre-filter network window)
# ---------------------------------------------------------------------------


# Poll cadence (seconds) the in-sandbox launch gate uses while waiting for the
# release sentinel. Overridable via env so operators can trade a sliver of
# egress-grant latency against busy-wait pressure; the default keeps the
# pre-exec stall far below a typical attach() cost.
_GATE_POLL_INTERVAL_S = float(os.environ.get("NAZELO_GATE_POLL_INTERVAL_S", "0.02"))


class _NetworkLaunchGate:
    """Hold a sandboxed workload paused until egress enforcement is live.

    Untrusted commands must not get a pre-filter network window: if the
    sandbox process were allowed to ``exec`` the workload before
    :meth:`EbpfEgressController.attach` installs the filter, the command could
    perform network I/O in that gap. This gate closes the window with a
    *controlled launcher* — the workload is wrapped in a tiny ``sh`` prologue
    that spins on a sentinel file (reachable inside the sandbox through the
    bind-mounted workspace) and only ``exec``s the real command once the
    parent creates the sentinel, which the parent does **strictly after**
    ``attach()`` succeeds.  On attach failure the sentinel is never created,
    so the workload never runs (and is killed) — fail closed, no traffic.

    The sentinel lives in a dedicated **private** gate directory (its own
    ``mkdtemp`` outside any user-controlled workspace content) that each
    backend explicitly bind-mounts into the sandbox at the same path.
    Binding the gate dir directly — rather than relying on the workspace
    mount — means the sentinel is reachable even for an egress profile that
    grants ``fs:read:/some/path`` but not ``fs:read:workspace`` (otherwise
    the wrapper would spin forever on a path that was never mounted).

    *spawn_free*: wait without starting a process. The poll above runs
    ``sleep``, a spawn; where the sandbox forbids spawning (``proc:no-spawn``,
    a seccomp program bwrap installs on everything it starts, the gate's shell
    included) that ``sleep`` failed, the shell said "Cannot fork" and exited 2,
    and the workload never ran. The shell then blocks reading a FIFO in the
    gate directory instead, a redirection and a builtin, no process: naZelo
    holds the FIFO open for writing from here on (so the shell's open never
    waits for a writer) and writes ``open`` to release it. If naZelo closes it
    without that (:meth:`cleanup`, or naZelo gone), the shell reads end of file
    and exits 1, never running the workload: fail closed, as the sentinel's.
    A FIFO is a kernel object shared through the bind mount, which bwrap's
    sandboxes have and gVisor's do not: TL1 and TL2 only.
    """

    def __init__(self, inner: list[str], identity=None, *,
                 spawn_free: bool = False) -> None:
        # Dedicated private gate directory, outside user-controlled
        # workspace content.  Each gated backend bind-mounts this dir into
        # the sandbox (same path inside) so the sentinel is always
        # reachable regardless of the granted fs capabilities.
        self._gate_dir = Path(tempfile.mkdtemp(prefix="nazelo-gate-",
                                               dir=handed_base(identity)))
        self._sentinel = self._gate_dir / "release"
        # Written now so the bind has a source at launch; replaced in place by
        # write_hosts() once the filter is attached and the names are known.
        hosts = self._gate_dir / "hosts"
        hosts.write_text(
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n"
        , encoding="utf-8")
        # A root-run workload is another user (workload_identity): a 0700 gate
        # of root's would be a mount bwrap refuses, and a sentinel it cannot
        # see — it would wait forever. Its group may read and search the
        # gate; root keeps it, so the workload cannot release itself.
        open_to_workload(hosts, identity)
        open_to_workload(self._gate_dir, identity)
        self._fifo_fd: Optional[int] = None
        if spawn_free:
            self._sentinel = self._gate_dir / "release.fifo"
            os.mkfifo(self._sentinel, 0o600)
            open_to_workload(self._sentinel, identity)
            # Read and write: the open does not wait for a reader, and the
            # FIFO always has a writer while naZelo holds it. Not inherited.
            self._fifo_fd = os.open(self._sentinel, os.O_RDWR | os.O_CLOEXEC)
            # $1 == the FIFO; `read` and `[` are the shell's own, so nothing
            # here forks. Anything but "open" (end of file) refuses.
            script = ('read r < "$1" || exit 1; [ "$r" = open ] || exit 1; '
                      'shift; exec "$@"')
        else:
            poll = f"{_GATE_POLL_INTERVAL_S:g}"
            # $1 == sentinel path; spin until it exists, then drop the path arg
            # (single shift) and exec the real workload ("$@").
            script = (
                'while [ ! -e "$1" ]; do sleep ' + poll + '; done; '
                'shift; exec "$@"'
            )
        self.command: list[str] = [
            "sh", "-c", script, "sh", str(self._sentinel), *inner,
        ]

    @property
    def mount_path(self) -> Path:
        """Private gate dir to bind-mount into the sandbox (same path inside)."""
        return self._gate_dir

    @property
    def hosts_path(self) -> Path:
        """File bound at ``/etc/hosts``, written after the filter is attached.

        It lives in the gate dir for the same reason the sentinel does: the
        workload is held until both are ready, so it can never read a hosts
        file that disagrees with the policy actually in force.
        """
        return self._gate_dir / "hosts"

    def write_hosts(self, mapping: dict[str, tuple[str, ...]]) -> None:
        """Write the manifest's names, mapped to the addresses the filter allows.

        The workload then resolves those names with no DNS query at all — which
        is what lets the policy keep UDP/53 closed instead of opening a
        tunnelling channel to satisfy `getaddrinfo`. Names the policy does not
        allow are simply absent, so they fail to resolve rather than resolving
        to something the filter will drop.

        localhost is included because a hosts file that replaces the system one
        must not break loopback.
        """
        lines = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost"]
        for host, addresses in sorted(mapping.items()):
            for address in addresses:
                if ":" in address or "/" in address:
                    continue  # IPv6 literal or CIDR — not a hosts entry
                lines.append(f"{address}\t{host}")
        self.hosts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def release(self) -> None:
        """Create the sentinel — the blocked workload proceeds on next poll.
        Spawn-free, write ``open`` to the FIFO; it stays open until
        :meth:`cleanup`, so the word waits there for a shell not yet reading."""
        if self._fifo_fd is not None:
            os.write(self._fifo_fd, b"open\n")
            return
        self._sentinel.write_text("", encoding="utf-8")

    def cleanup(self) -> None:
        """Remove the private gate directory (best-effort). Spawn-free, close
        the FIFO first: a shell still waiting reads end of file and exits."""
        if self._fifo_fd is not None:
            with contextlib.suppress(OSError):
                os.close(self._fifo_fd)
            self._fifo_fd = None
        shutil.rmtree(self._gate_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Shared filesystem-restriction launcher (bubblewrap)
#
# Builds a bwrap invocation that mounts ONLY the granted filesystem scope and
# hides the rest of the host FS. Both the TL2 backend and the nazelo-critical
# backends compose this so that every workload — including protocol-specific
# ones — is confined to the same signed fs:read/fs:write capability contract
# before any protocol devices / namespaces / env vars are layered on.
# ---------------------------------------------------------------------------


# Read-only runtime directories bind-mounted so the workload's interpreter and
# shared libraries resolve. Deliberately minimal — no /etc, /home, /root, /var,
# so host secrets and unrelated state stay invisible.
_FS_RUNTIME_DIRS: tuple[str, ...] = (
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/usr/local",
)

# What a NETWORKED workload cannot do without, bound read-only and ONLY when the
# sandbox has a network. /etc stays out of the sandbox otherwise — that rule is
# what keeps host secrets invisible, and it is not relaxed here.
#
# Without these a sandbox granted egress fails at the first
# request, and it fails in a way indistinguishable from the egress policy
# denying it — which is exactly how it went unnoticed.
#
# The split matters. Trust anchors come from the HOST, whose bundle is complete.
# Resolver configuration comes from the ANCHOR, because the workload runs in the
# anchor's network namespace: this devcontainer's own resolv.conf names
# 127.0.0.11, which inside that namespace is a loopback where nothing listens.
# Binding the host's file there produces a sandbox that resolves nothing and
# looks blocked.
# Trust anchors AND the glibc name-service switch. nsswitch.conf belongs on the
# host side: the workload runs host binaries against host glibc, and without
# that file glibc has no NSS configuration at all — `getent hosts` returns
# nothing even when the resolver is reachable and allowed.
_FS_TRUST_FILES: tuple[str, ...] = ("/etc/ssl/certs", "/etc/nsswitch.conf")
_FS_RESOLVER_FILES: tuple[str, ...] = ("/etc/resolv.conf", "/etc/hosts")

# Where an L7 run that terminates TLS puts its trust bundle: the host's CAs plus
# the run's own. Bound over the system bundle too, for the clients that read
# only that, and named by the variables the common clients read instead.
_RUN_CA_BUNDLE_IN = "/etc/ssl/nazelo-run-ca-bundle.crt"
_SYSTEM_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
_CA_BUNDLE_ENV = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
                  "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO")

# Where an L7 run that terminates an OPC UA channel puts the proxy's own
# application certificate. A client that asks the server for its certificate
# (GetEndpoints) needs none of this — the proxy answers that question with its
# own certificate. These are for a client configured the stricter way, with the
# certificate it expects pinned up front.
#
# There is no OPC UA equivalent of SSL_CERT_FILE: no variable any stack reads.
# What the standard does give is a place — OPC 10000-12 Annex F.1 recommends a
# certificate-store directory layout, and a trusted certificate goes in
# `trusted/certs` as DER with a `.der` extension. So the run writes both: that
# store, for a client pointed at a trust list (asyncua's `TrustStore`,
# open62541, the .NET stack), and the bare file, for one that wants a single
# certificate (asyncua `set_security(..., server_certificate=...)`).
_RUN_OPCUA_CERT_IN = "/etc/ssl/nazelo-run-opcua-server.der"
_RUN_OPCUA_CERT_PEM_IN = "/etc/ssl/nazelo-run-opcua-server.pem"
_RUN_OPCUA_PKI_IN = "/etc/opcua/nazelo-run-trust"
_OPCUA_CERT_ENV = {"NAZELO_OPCUA_SERVER_CERT": _RUN_OPCUA_CERT_IN,
                   "NAZELO_OPCUA_SERVER_CERT_PEM": _RUN_OPCUA_CERT_PEM_IN,
                   "NAZELO_OPCUA_TRUST_STORE": _RUN_OPCUA_PKI_IN}


def l7_terminates_tls(policy_map: Optional[dict]) -> bool:
    """Whether any policy of *policy_map* asks the proxy to terminate TLS."""
    from .l7_proxy import HostPolicy, TlsMode

    for pols in (policy_map or {}).values():
        for pol in ((pols,) if isinstance(pols, HostPolicy) else pols):
            if pol.tls_mode is TlsMode.TERMINATE:
                return True
    return False


def l7_terminates_opcua(policy_map: Optional[dict]) -> bool:
    """Whether any policy of *policy_map* asks the proxy to terminate an OPC UA
    channel."""
    from .l7_proxy import HostPolicy

    for pols in (policy_map or {}).values():
        for pol in ((pols,) if isinstance(pols, HostPolicy) else pols):
            if pol.opcua_terminate:
                return True
    return False


def opcua_terminated_hosts(policy_map: Optional[dict]) -> tuple:
    """The hosts whose OPC UA channel is terminated. They go in the proxy
    certificate's subject alternative names: a client checks the name it dialled
    against them, and under L7 the name it dials is the contract's."""
    from .l7_proxy import HostPolicy

    hosts = []
    for host, pols in (policy_map or {}).items():
        for pol in ((pols,) if isinstance(pols, HostPolicy) else pols):
            if pol.opcua_terminate and host not in hosts:
                hosts.append(host)
    return tuple(hosts)


def write_run_opcua_certificate(der_path: Path, pem_path: Path,
                                identity) -> None:
    """Write the proxy's OPC UA certificate where the sandbox will read it, DER
    and PEM. Only the certificate: the private key stays in the proxy, outside
    the sandbox, so a workload cannot speak as the proxy."""
    der_path.write_bytes(identity.certificate_der)
    pem_path.write_bytes(identity.certificate_pem())
    der_path.chmod(0o644)
    pem_path.chmod(0o644)


def write_run_opcua_trust_store(root: Path, identity) -> Path:
    """Write the proxy's certificate as an OPC UA trust list, in the directory
    layout OPC 10000-12 Annex F.1 recommends: ``trusted/certs`` holds the
    certificates that are trusted, DER with a ``.der`` extension, and
    ``trusted/crl`` and ``issuer/`` exist because a stack that scans the store
    expects them.

    It is a trust list, not a whole PKI store: no ``own`` (the workload's own
    key is its own business) and no ``rejected`` (nothing here is writable).
    Returns the store's root, which is what a client is pointed at."""
    certs = root / "trusted" / "certs"
    for directory in (certs, root / "trusted" / "crl",
                      root / "issuer" / "certs", root / "issuer" / "crl"):
        directory.mkdir(parents=True, exist_ok=True)
    # F.1's recommended file name is `<CommonName>-[<Algorithm>-<Thumbprint>]`;
    # the thumbprint alone tells two runs' certificates apart, which is what
    # the name is for.
    leaf = certs / f"nazelo-l7-proxy-[{identity.thumbprint.hex()}].der"
    leaf.write_bytes(identity.certificate_der)
    leaf.chmod(0o644)
    return root


def write_run_ca_bundle(path: Path, ca_pem: bytes) -> None:
    """Write the sandbox's trust bundle: the host's CAs, then the run's CA.

    The host's CAs stay in it because a host the run does not terminate is
    still reached over TLS, and its real certificate must still verify."""
    import ssl

    paths = ssl.get_default_verify_paths()
    system = b""
    for candidate in (paths.cafile, paths.openssl_cafile, _SYSTEM_CA_BUNDLE):
        if candidate and Path(candidate).is_file():
            system = Path(candidate).read_bytes()
            break
    if system and not system.endswith(b"\n"):
        system += b"\n"
    path.write_bytes(system + ca_pem)
    path.chmod(0o644)


def with_anchor_resolver_files(argv: list[str], anchor_name: str, *,
                               stage_dir: Optional[Path] = None,
                               identity=None) -> list[str]:
    """Bind the anchor's resolver configuration into a bwrap invocation.

    Taken from the paths Docker exposes on the host — ``.ResolvConfPath`` and
    ``.HostsPath`` — and NOT from ``/proc/<pid>/root/...``. The /proc form is
    what a reader reaches for first, and it is wrong here: bwrap unshares the
    PID namespace before it resolves its binds, so ``/proc/<pid>`` inside means
    a different process. The bind then silently lands on THIS host's
    /etc/resolv.conf, which in a devcontainer names 127.0.0.11 — an address
    that exists only one namespace up, so the sandbox resolves nothing and the
    failure looks like the egress policy denying it.

    *stage_dir* (with *identity*, a root-run workload's): the files are copied
    there and bound from there. Docker keeps them under ``/var/lib/docker``,
    which the workload's user cannot traverse, and bwrap opens a mount source
    as that user.
    """
    if anchor_name in _LOCAL_ANCHORS:
        # A local anchor has no container and therefore no resolver file to
        # borrow. None is needed: the manifest's names arrive as /etc/hosts
        # from the launch gate, and a name the policy does not allow must not
        # resolve. A workload that genuinely needs a resolver has to be granted
        # one explicitly — which is the same decision, made out loud.
        return argv

    try:
        out = subprocess.run(
            [
                "docker", "inspect", "--format",
                "{{.ResolvConfPath}}\n{{.HostsPath}}", anchor_name,
            ],
            capture_output=True,
            timeout=_ANCHOR_CMD_TIMEOUT_S,
        )
    except Exception:  # pragma: no cover - anchor died between calls
        return argv
    if out.returncode != 0:
        return argv

    sources = out.stdout.decode(errors="replace").split()
    binds: list[str] = []
    for target, source in zip(_FS_RESOLVER_FILES, sources):
        if source and Path(source).is_file():
            if stage_dir is not None and identity is not None:
                staged = stage_dir / f"resolver-{Path(target).name}"
                shutil.copyfile(source, staged)
                open_to_workload(staged, identity)
                source = str(staged)
            binds += ["--ro-bind", source, target]

    return insert_after_bwrap(argv, binds)


class _Spawned(NamedTuple):
    """What :func:`_spawn_probe` saw. ``rc`` is ``None`` when no exit status
    could be read: SIGCHLD is ignored in this process, so the kernel reaped
    the child itself — it ran, and only its output can say how it went."""

    rc: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool
    #: ``False`` when the child could not be confirmed gone — still running
    #: after its SIGKILL, say. Never reported as killed then.
    stopped: bool = True
    pid: Optional[int] = None


#: What a probe child prints on stdout when it succeeded, for a caller that
#: may be unable to read its exit status.
_SPAWN_OK = "nazelo-probe-ok"

#: What every probe child runs first, before exec'ing what it was asked to:
#: say who it is (its start time, on fd 4), then wait on fd 3 for ``go``. Until
#: the parent holds a handle it has checked names this very process, the child
#: cannot exit of its own accord — so its pid cannot be released and handed on
#: in between. No ``go`` (EOF) and it leaves without running anything.
_HANDSHAKE = (
    "import os, sys\n"
    "stat = open('/proc/self/stat', 'rb').read()\n"
    "os.write(4, stat[stat.rindex(b')') + 2:].split()[19] + b'\\n')\n"
    "os.close(4)\n"
    "go = os.read(3, 2)\n"
    "os.close(3)\n"
    "if go != b'go':\n"
    "    os._exit(0)\n"
    "os.execv(sys.argv[1], sys.argv[1:])\n"
)


def _spawn_and_wait(argv: list, extra_fds: Optional[dict] = None) -> tuple:
    """Run *argv*, return ``(returncode, stderr)`` (see :func:`_spawn_probe`,
    and its *extra_fds*).

    A child whose status cannot be read answers on stdout: :data:`_SPAWN_OK`
    there is a 0, anything else a failure that says why.
    """
    done = _spawn_probe(argv, extra_fds=extra_fds)
    if done.timed_out and not done.stopped:
        return -1, (
            f"{argv[0]} did not answer within {_FS_PROBE_TIMEOUT_S:.0f}s, and "
            f"pid {done.pid} could not be confirmed stopped"
        )
    if done.timed_out:
        return -1, (
            f"{argv[0]} did not answer within {_FS_PROBE_TIMEOUT_S:.0f}s and "
            f"was killed"
        )
    if done.rc is not None:
        return done.rc, done.stderr
    if done.stdout == _SPAWN_OK:
        return 0, done.stderr
    return -1, "; ".join(filter(None, (
        done.stderr, f"{argv[0]}'s exit status is unknown (SIGCHLD is ignored "
                     f"in this process) and it did not report success")))


def _spawn_launch(argv: list) -> tuple:
    """:func:`_spawn_and_wait` for a command line that names descriptors
    naZelo made for it (:func:`launch_fds`): each is handed to the child on a
    number of its own, from 5 (the probe's pipes are 0 to 4), and the command
    line is told that number. Closed afterwards, whatever happens."""
    handed = launch_fds(argv)
    if not handed:
        return _spawn_and_wait(argv)
    import fcntl

    extra: dict = {}
    argv = list(argv)
    try:
        for n, fd in enumerate(handed):
            target = 5 + n
            extra[target] = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 100)
            at = argv.index(str(fd), bwrap_index(argv) or 0)
            argv[at] = str(target)
        return _spawn_and_wait(argv, extra_fds=extra)
    finally:
        for source in extra.values():
            with contextlib.suppress(OSError):
                os.close(source)
        release_launch_fds(handed)


def _spawn_probe(argv: list, env=None, extra_fds: Optional[dict] = None) -> _Spawned:
    """Run *argv*, bounded, reading back what it prints — deliberately not
    subprocess.

    This is a measurement of the HOST, and it has to stay one. Tests routinely
    patch ``nazelo.backends.subprocess.Popen`` to keep an execute() path from
    launching anything; a probe built on ``subprocess.run`` would then answer
    with the mock's shape instead of the machine's, and a capability check that
    can be mocked out from a distance is not a capability check.

    The child and both pipes belong to this call on every way out, and every
    wait is bounded by the same budget — the output, then the exit: a child
    that closes its output and stays alive is no answer either. A spawn that
    fails closes the pipes; a timeout, an exception or an interrupt
    (``KeyboardInterrupt`` in the wait) kills the child and reaps it before
    the call returns or raises — a child left alive holds every pipe it
    inherited, and a cgroup it joined cannot be removed.

    Killing is only ever aimed at this child. A pidfd names one process and
    no later holder of its number, but only if that process is still the
    child when the pidfd is opened: with SIGCHLD ignored a child that exits
    first is reaped by the kernel, and its pid can go to another process in
    between. So the child cannot exit first — it runs :data:`_HANDSHAKE`,
    reports its start time and waits for ``go``; the parent opens the pidfd
    (or, without pidfds, relies on a pid that is reserved: SIGCHLD neither
    ignored nor ``SA_NOCLDWAIT``, the child still unreaped), checks that the
    process it names started at that time, and only then sends ``go``. A hold
    that cannot be taken or checked sends no ``go``: the child leaves by
    itself, no signal is sent, and the call raises :class:`_Unsupervisable`.

    *extra_fds* maps a descriptor number in the child (5 and up) to one of
    this process's (100 and up keeps it clear of the pipes), for a child that
    is told a descriptor on its command line.
    A child that cannot be confirmed gone after its SIGKILL is reported as
    such (``stopped=False``), never as killed. *argv[0]* is an absolute path:
    it is exec'd, not searched.
    """
    mode = _supervision()       # refuses before anything exists
    fds: set = set()

    def pipe() -> tuple:
        r, w = os.pipe()
        fds.update((r, w))
        return r, w

    def close(fd: int) -> None:
        if fd in fds:
            fds.discard(fd)
            os.close(fd)

    pid = None
    hold = _Hold()         # this call's: its finally closes what it holds
    held = released = False
    exited = False         # reaped, or known gone: nothing left to kill
    stopped = True
    rc = None
    try:
        (out_r, out_w), (err_r, err_w) = pipe(), pipe()
        (go_r, go_w), (hello_r, hello_w) = pipe(), pipe()
        chunks: dict = {out_r: [], err_r: []}
        pending = [out_r, err_r]
        try:
            pid = os.posix_spawn(
                sys.executable,
                [sys.executable, "-I", "-S", "-B", "-c", _HANDSHAKE, *argv],
                os.environ if env is None else env,
                file_actions=[
                    (os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0),
                    (os.POSIX_SPAWN_DUP2, out_w, 1),
                    (os.POSIX_SPAWN_DUP2, err_w, 2),
                    (os.POSIX_SPAWN_DUP2, go_r, 3),
                    (os.POSIX_SPAWN_DUP2, hello_w, 4),
                    # Last: their sources must not be one of the targets
                    # above, which callers keep them clear of (fd >= 5).
                    *((os.POSIX_SPAWN_DUP2, source, target)
                      for target, source in (extra_fds or {}).items()),
                ],
            )
        finally:
            for fd in (out_w, err_w, go_r, hello_w):
                close(fd)

        # Bounded, because this probe runs before every sandbox and a
        # blocking read had no way out. A hosted CI runner is enough to
        # show it: bwrap starts, never writes and never exits, and the
        # unbounded read froze the caller with no message and no refusal —
        # neither usable nor fail-closed, which is the one outcome this
        # design does not allow.
        deadline = time.monotonic() + _FS_PROBE_TIMEOUT_S
        start, refused = _read_hello(hello_r, deadline)
        close(hello_r)
        gone = False
        if refused is None:
            # The hold, its check, and the go, kept together: interrupted in
            # between, the child would be running with nothing here knowing
            # it holds it. Once checked it counts as held BEFORE the go is
            # written — whatever stops this call from then on stops the child
            # through that hold. The pidfd itself is in `hold` from the moment
            # it exists, so it is never lost with a return value.
            with _signals_held():
                mode, refused, gone = _take_hold(pid, mode, start, hold)
                if refused is None:
                    held = True
                    os.write(go_w, b"go")
                    close(go_w)
        if refused is not None:
            released = True
            close(go_w)                       # no go: it leaves by itself
            if not gone:
                gone = _wait_exit(pid, None, max(deadline - time.monotonic(), 1.0))[0]
            if not gone:
                logger.warning("Released probe child %d is still running.", pid)
                refused += f"; the released child pid {pid} could not be confirmed stopped"
            raise _Unsupervisable(refused)

        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select(pending, [], [], remaining)
            if not ready:
                break
            for fd in ready:
                chunk = os.read(fd, 4096)
                if chunk:
                    chunks[fd].append(chunk)
                else:
                    pending.remove(fd)
        if not pending:
            exited, rc = _wait_exit(pid, hold.fd, deadline - time.monotonic())
        answered = not pending and exited
    finally:
        for fd in list(fds):
            close(fd)                         # an unsent go is a release too
        if pid is not None and held and not exited:
            stopped = _kill_and_reap(pid, hold.fd)
        elif pid is not None and not held and not released:
            # Interrupted before the go: the child leaves by itself.
            if not _wait_exit(pid, None, 1.0)[0]:
                logger.warning("Released probe child %d is still running.", pid)
        hold.close()

    def text(fd: int) -> str:
        return b"".join(chunks[fd]).decode(errors="replace").strip()

    return _Spawned(rc, text(out_r), text(err_r), timed_out=not answered,
                    stopped=stopped, pid=pid)


def _read_hello(hello_r: int, deadline: float) -> tuple:
    """``(start time, None)`` as the child under :data:`_HANDSHAKE` reports
    it, or ``(None, refusal)``. Holds nothing, so it may be interrupted."""
    hello = b""
    while not hello.endswith(b"\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([hello_r], [], [], remaining)[0]:
            return None, "the probe's child did not identify itself in time"
        chunk = os.read(hello_r, 64)
        if not chunk:
            break
        hello += chunk
    try:
        return int(hello), None
    except ValueError:
        return None, f"the probe's child did not identify itself ({hello!r})"


class _Hold:
    """A probe child's pidfd, owned by the caller that made the hold — not by
    :func:`_take_hold`, which fills it. A handle passed back as a return value
    is lost when an interrupt lands between the return and the assignment;
    one kept here is closed by the owner's ``finally`` whatever happened.

    Should the hold itself become unreachable with a descriptor in it, the
    finalizer closes that descriptor when it is collected. What remains is the
    gap between ``pidfd_open`` returning and :meth:`keep` registering the
    finalizer — the next call in the same statement; an exception raised in
    exactly that gap still loses the descriptor.
    """

    __slots__ = ("fd", "_finalizer", "__weakref__")

    def __init__(self) -> None:
        self.fd: Optional[int] = None
        self._finalizer = None

    def keep(self, fd: int) -> None:
        self._finalizer = weakref.finalize(self, os.close, fd)
        self.fd = fd

    def close(self) -> None:
        finalizer, self._finalizer, self.fd = self._finalizer, None, None
        if finalizer is not None:
            finalizer()                 # os.close, once


def _take_hold(pid: int, mode: str, start: int, hold: _Hold) -> tuple:
    """``(mode, refusal or None, child gone)``: take a hold on the child in
    *hold* — its pidfd, or none in ``"pid"`` mode — and check that it names
    the process that started at *start*, while that process waits for ``go``.
    *child gone* is ``True`` when the check proved the child is no more — its
    pid belongs to a process started at another time. A refused hold is
    emptied; *hold* is the caller's to close in every case.
    """
    if mode == "pidfd":
        try:
            hold.keep(os.pidfd_open(pid))
        except OSError as exc:
            why = _children_not_reserved()
            if why is not None:
                return mode, (f"cannot supervise the probe's child: "
                              f"pidfd_open failed ({exc}) and {why}"), False
            mode = "pid"
    try:
        now = _proc_start_time(pid)
    except _Uninspectable as exc:
        now = exc
    if now != start:
        hold.close()
        return mode, (f"pid {pid} cannot be shown to be the probe's child "
                      f"(start time {now}, the child said {start})"), \
            isinstance(now, int) and _probe_maker() is not None   # this pidns's /proc
    return mode, None, False


@contextlib.contextmanager
def _signals_held():
    """Block SIGINT and SIGTERM in this thread for a few system calls, so that
    a Python interrupt does not, as a rule, land between two of them; one that
    arrives meanwhile is delivered on the way out.

    A rule, not a guarantee: the mask is this thread's, and a signal sent to
    the process is then received by any other thread that does not block it —
    after which CPython still raises ``KeyboardInterrupt`` here, in the main
    thread. So nothing relies on the mask for owning a resource (see
    :class:`_Hold`); it only keeps the state changes together. Python raises a
    signal's exception in the main thread alone, so in any other thread there
    is nothing to hold back."""
    if (threading.current_thread() is not threading.main_thread()
            or not hasattr(signal, "pthread_sigmask")):
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


class _Unsupervisable(OSError):
    """A child could not be watched over safely here, so none is started."""


#: How long a killed child is given to be gone. SIGKILL cannot be caught, but a
#: process in uninterruptible sleep dies only when it leaves it.
_KILL_WAIT_S = 5.0


def _supervision() -> str:
    """``"pidfd"``, or ``"pid"`` when signalling by pid is safe; raises
    :class:`_Unsupervisable` when neither is."""
    if _pidfd_works():
        return "pidfd"
    why = _children_not_reserved()
    if why is not None:
        raise _Unsupervisable(
            f"cannot supervise a child safely here: no pidfd and {why}, so the "
            f"pid it would be signalled by may already be another process's")
    return "pid"


def _pidfd_works() -> bool:
    """Whether this kernel and Python give pidfds (Linux 5.3+)."""
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return False
    try:
        fd = os.pidfd_open(os.getpid())
    except OSError:
        return False
    os.close(fd)
    return True


def _children_not_reserved() -> Optional[str]:
    """Why a child's pid may be released without this process reaping it, or
    ``None`` when it cannot be: SIGCHLD ignored, or ``SA_NOCLDWAIT``, makes
    the kernel reap children itself."""
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8")
        ignored = int(next(line.split()[1] for line in status.splitlines()
                           if line.startswith("SigIgn:")), 16)
    except (OSError, StopIteration, ValueError, IndexError):
        return "the SIGCHLD disposition cannot be read"
    if ignored & (1 << (signal.SIGCHLD - 1)):
        return "SIGCHLD ignored"
    nocldwait = _sigchld_nocldwait()
    if nocldwait is None:
        return "SIGCHLD's SA_NOCLDWAIT flag cannot be read"
    if nocldwait:
        return "SIGCHLD set SA_NOCLDWAIT"
    return None


#: Machines whose C library lays ``struct sigaction`` out as handler, 128-byte
#: mask, int flags, restorer — glibc's and musl's generic layout.
_GENERIC_SIGACTION = frozenset({"x86_64", "aarch64", "i686", "armv7l", "riscv64"})


def _sigchld_nocldwait() -> Optional[bool]:
    """``SA_NOCLDWAIT`` on SIGCHLD, read with ``sigaction(2)``; ``None`` when it
    cannot be read here (another layout, no C library)."""
    import ctypes

    if platform.machine() not in _GENERIC_SIGACTION:
        return None

    class _SigAction(ctypes.Structure):
        _fields_ = [("handler", ctypes.c_void_p), ("mask", ctypes.c_ubyte * 128),
                    ("flags", ctypes.c_int), ("restorer", ctypes.c_void_p)]

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        current = _SigAction()
        if libc.sigaction(int(signal.SIGCHLD), None, ctypes.byref(current)) != 0:
            return None
    except (OSError, AttributeError):
        return None
    return bool(current.flags & 0x2)          # SA_NOCLDWAIT


def _wait_exit(pid: int, pidfd: Optional[int], timeout: float) -> tuple:
    """``(exited, exit code or None)`` within *timeout*, reaping the child
    when it has. Never signals anything."""
    timeout = max(0.0, timeout)
    if pidfd is not None:
        # A pidfd reads as ready once the process has exited.
        ready, _, _ = select.select([pidfd], [], [], timeout)
        if not ready:
            return False, None
        try:
            _, status = os.waitpid(pid, 0)
        except ChildProcessError:
            return True, None      # the kernel reaped it: SIGCHLD ignored
        return True, os.waitstatus_to_exitcode(status)
    deadline = time.monotonic() + timeout
    while True:
        try:
            info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG)
        except ChildProcessError:
            return True, None
        if info is not None:
            return True, (info.si_status if info.si_code == os.CLD_EXITED
                          else -info.si_status)
        if time.monotonic() >= deadline:
            return False, None
        time.sleep(0.01)


def _kill_and_reap(pid: int, pidfd: Optional[int]) -> bool:
    """SIGKILL the child held since its ``go`` and reap it; ``True`` once it
    is confirmed gone, ``False`` (and a warning) when it is not.

    Through its pidfd; or, in ``"pid"`` mode, by pid only after
    ``waitid(WNOWAIT)`` shows it is still this process's unreaped child —
    running or a zombie, its number reserved either way. One that is no longer
    ours is not signalled at all.
    """
    if pidfd is not None:
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                os.kill(pid, signal.SIGKILL)
        except ChildProcessError:
            return True            # reaped elsewhere: not ours to signal
    gone = _wait_exit(pid, pidfd, _KILL_WAIT_S)[0]
    if not gone:
        logger.warning("Probe child %d could not be confirmed stopped within "
                       "%.0fs of SIGKILL.", pid, _KILL_WAIT_S)
    return gone


#: How long the filesystem-launcher probe waits for an answer.
#:
#: The probe starts a whole interpreter inside bwrap, which takes milliseconds
#: on an idle machine and seconds on a loaded one — ten was already tripped on
#: a developer machine running builds, and a false negative here does not slow
#: a sandbox down, it REFUSES it. Thirty is far above any real answer and far
#: below the "hangs forever" this exists to stop.
_FS_PROBE_TIMEOUT_S = 30.0


#: Set once bwrap has been seen to work here, to the identity it worked for
#: (:func:`_caller_identity`; ``False`` before). Only the POSITIVE answer is
#: cached: "it works" holds while the process stays who it is, whereas "it
#: failed" can be transient (a full /tmp, a momentarily unreadable PATH) —
#: freezing that for the life of the process would turn one bad moment into a
#: dead sandbox until restart. A child forked by a root process that then drops
#: to another uid is not who measured it: as a user, bwrap needs the user
#: namespaces root does not.
_FS_LAUNCHER_WORKS = False


def fs_launcher_status() -> tuple:
    """``(usable, reason)`` for bwrap on THIS host — measured, not guessed.

    Installed is not the same as usable. A hardened host can ship bwrap and
    still refuse it: forbidding user namespaces (``user.max_user_namespaces=0``,
    or Ubuntu's AppArmor restriction) makes an unprivileged bwrap fail at
    ``clone()``. ``shutil.which`` cannot see that, so a backend that only
    checked the PATH reported itself available and then died deep inside
    execute(), after booting the sandbox — the exact failure mode
    check_prerequisites() exists to prevent.

    So this runs bwrap once, on the same kind of invocation the sandbox uses,
    and caches the answer. Roughly ten milliseconds, once per process.

    Every TL1/TL2 workload runs in a user namespace of its own, as root too
    (:func:`bwrap_launcher`), so a host that forbids user namespaces refuses
    both levels. What the host's settings say is read first
    (:func:`user_namespace_refusal`), before the cache: a sysctl turned off
    since the last measurement refuses now, not after a restart. A bwrap that
    fails is explained the same way (:func:`explain_userns_failure`).
    """
    global _FS_LAUNCHER_WORKS
    try:
        identity = workload_identity()
    except WorkloadIdentityRefused as exc:
        return False, str(exc)

    bwrap = shutil.which("bwrap")
    if bwrap is None:
        return False, "bwrap (bubblewrap) is not installed or not on PATH"
    refused = user_namespace_refusal(identity, bwrap=bwrap)
    if refused is not None:
        return False, refused
    if _FS_LAUNCHER_WORKS and _FS_LAUNCHER_WORKS == (_caller_identity(), identity):
        return True, ""
    if identity is not None:
        # As root the sandbox runs as another user (workload_identity), and
        # that path is the one measured: setpriv, then bwrap as if set-uid with
        # a user namespace. The inner command is /bin/sh, not this interpreter:
        # the workload's user may have no access to where it is installed
        # (/root/...), which says nothing about whether a sandbox can run.
        setpriv = shutil.which("setpriv")
        if setpriv is None:
            return False, ("setpriv (util-linux) is not installed or not on PATH: as root "
                           "the workload runs as another user, and setpriv makes it one")
        # With the PID namespace and its /proc a run has (_PID_NAMESPACE): a
        # host that cannot mount that /proc is refused here, not mid-run.
        # And with the /dev a run has (dev_mount): with --dev, bwrap maps the
        # namespace's root too, and for a nobody workload that map was refused
        # in every run while this probe, without it, said TL1 was fine.
        argv = bwrap_launcher(identity, setpriv=setpriv, bwrap=bwrap) + [
            "--ro-bind", "/", "/", "--tmpfs", "/tmp", *dev_mount(identity),
            *_PID_NAMESPACE, "--", "/bin/sh", "-c", f"printf %s {_SPAWN_OK}"]
        try:
            rc, stderr = _spawn_launch(argv)
        except OSError as exc:
            return False, f"bwrap could not be run: {exc}"
        if rc == 0:
            _FS_LAUNCHER_WORKS = (_caller_identity(), identity)
            return True, ""
        explained = explain_userns_failure(stderr, identity, bwrap=bwrap)
        if explained is not None:
            return False, explained
        return False, (
            f"bwrap does not start a sandbox as uid {identity.uid} (gid {identity.gid}, "
            f"from {identity.source}) in a user namespace of its own: {stderr}. As root "
            f"the workload runs as that user, never as root; nothing runs otherwise.")

    # The interpreter is the inner command on purpose: it is an absolute path
    # that always exists, so the probe needs exactly one PATH lookup (bwrap's)
    # and cannot be steered by a test that patches `which` for another reason.
    # It says it ran on stdout, for a process that cannot read its status.
    #
    # The tmpfs over /tmp is left out when the interpreter itself lives there:
    # it hid a virtualenv under /tmp from its own probe, which then reported
    # TL1 and TL2 unavailable — "bwrap failed to run" — on a host where bwrap
    # works. The sandbox mounts its workspace the same way (no tmpfs over a
    # /tmp workspace), so the probe still measures what a run needs.
    under_tmp = any((p + "/").startswith("/tmp/")
                    for p in (sys.executable, os.path.realpath(sys.executable)))
    # bwrap_launcher: what a run starts with, the block on nested user
    # namespaces included, so a bwrap too old for it is refused here.
    argv = bwrap_launcher(None, bwrap=bwrap) + ["--ro-bind", "/", "/"]
    if not under_tmp:
        argv += ["--tmpfs", "/tmp"]
    argv += [*_PID_NAMESPACE, "--", sys.executable, "-c",
             f"import os; os.write(1, b'{_SPAWN_OK}')"]
    try:
        rc, stderr = _spawn_and_wait(argv)
    except OSError as exc:
        return False, f"bwrap could not be run: {exc}"

    if rc == 0:
        _FS_LAUNCHER_WORKS = (_caller_identity(), identity)
        return True, ""
    explained = explain_userns_failure(stderr, None, bwrap=bwrap)
    if explained is not None:
        return False, explained
    if "namespace" in stderr.lower() or "ENOSPC" in stderr:
        return False, (
            f"bwrap is installed but this host refuses it: {stderr}. User "
            f"namespaces are restricted here. Run the sandbox as root (it "
            f"already needs CAP_SYS_ADMIN for namespaces, cgroups and eBPF, "
            f"and root does not need a user namespace to mount), or install "
            f"bwrap setuid-root, or raise /proc/sys/user/max_user_namespaces."
        )
    if "did not answer within" in stderr:
        # Its own branch: "failed to run" points an operator at the install,
        # and this one is installed and started. It hung. Seen on a hosted CI
        # runner, where the probe never returned and every backend behind it
        # froze at start-up rather than refusing.
        return False, (
            f"bwrap is installed and starts, but does not answer: {stderr}. "
            f"The sandbox cannot confine a filesystem with it, so it refuses "
            f"rather than run without confinement."
        )
    return False, f"bwrap is installed but failed to run: {stderr}"


def workload_capability_drop() -> list[str]:
    """The bwrap arguments that leave the workload no capability at all.

    The ``dev`` and ``ci`` presets run as root — joining the anchor's network
    namespace needs CAP_SYS_ADMIN — and bwrap run by root, without
    ``--unshare-user``, keeps every capability for the workload by default. So
    a TL1 or TL2 workload ran with CAP_NET_ADMIN inside the very namespace its
    egress filter sits in, able to ``tc filter del`` it, and with CAP_NET_RAW,
    able to forge any packet. ``--cap-drop ALL`` empties its effective,
    permitted, inheritable and ambient sets, and bwrap always sets
    no_new_privs, so an ``execve`` — even of a set-uid binary, even as uid 0 —
    cannot hand one back.

    Emptying the sets was not enough on its own: uid 0 without a capability
    still OWNS every root-owned file the sandbox can see — it read a ``0600``
    file of root's, and wrote root's files into the user's workspace. So as
    root the workload is now also another user, in a user namespace of its
    own (:func:`workload_identity`, :func:`bwrap_launcher`), where bwrap
    empties the bounding set too. ``--cap-drop ALL`` stays, for what it says.
    Not passed as another user: unprivileged bwrap already drops everything,
    and ``--cap-drop`` is refused there.
    """
    geteuid = getattr(os, "geteuid", None)
    return ["--cap-drop", "ALL"] if geteuid is not None and geteuid() == 0 else []


# ---------------------------------------------------------------------------
# Who the workload is when naZelo runs as root
#
# The dev and ci presets run naZelo as root: the sandbox's network namespace,
# its eBPF filter and its cgroup need it. The workload used to inherit that
# uid, with no capability. uid 0 without a capability is still the OWNER of
# everything root owns — any 0600 file of root's the sandbox could see was the
# workload's to read — and every file it wrote in the user's workspace was
# root's. So the workload now runs as another user, the way rootless Podman
# and Kubernetes user namespaces run a container: in a user namespace of its
# own, as an unprivileged uid of the host.
#
# How, with bwrap: naZelo (root) joins the anchor's network namespace with
# nsenter, as before; then `setpriv` changes the REAL uid, and the real and
# effective gid, to the workload's, keeping the effective uid 0; then bwrap
# starts. A real uid that is not the effective uid 0 is how bwrap sees itself
# installed set-uid, a mode it was written for: it opens every mount source as
# the real user (fsuid), creates the user namespace while still privileged (so
# root owns it and the user cannot ptrace it), maps that one uid and gid,
# empties the bounding set, then becomes the user with no capability and
# no_new_privs. The network namespace was joined BEFORE the user namespace
# existed, so it stays owned by the host's user namespace, where the workload
# holds nothing: it can neither remove its egress filter nor reconfigure the
# namespace. The ip_unprivileged_port_start=0 the anchor sets belongs to that
# namespace, so a Ghost PLC still listens on 502 without a capability.
# ---------------------------------------------------------------------------

#: The uid and gid a root-run workload takes when no user invoked naZelo (no
#: ``sudo``, or ``sudo`` from root): ``nobody`` and ``nogroup``, which own
#: nothing on a host. A workspace it must write has to be writable by them.
NOBODY_ID = 65534


class WorkloadIdentityRefused(ValueError):
    """Who a root-run workload should be cannot be told safely. Nothing runs."""


class WorkloadIdentity(NamedTuple):
    """The host uid and gid a root-run TL1/TL2 workload runs as, in its own
    user namespace, and where they came from."""

    uid: int
    gid: int
    #: ``"NAZELO_WORKLOAD_UID"``, ``"sudo"`` or ``"nobody"``.
    source: str


def _parse_id(name: str, *, zero_ok: bool) -> Optional[int]:
    raw = os.environ.get(name)
    if raw is None:
        return None
    raw = raw.strip()
    # 4294967295 is (uid_t)-1, "no change" to the kernel; past it is no id.
    if not raw.isdigit() or int(raw) >= 0xFFFFFFFF or (int(raw) == 0 and not zero_ok):
        raise WorkloadIdentityRefused(
            f"{name}={raw!r} is not a usable id: a decimal number from 1 to "
            "4294967294 is (0 is root, which the workload must not be). Refusing "
            "to guess who the workload should be.")
    return int(raw)


def workload_identity() -> Optional[WorkloadIdentity]:
    """Who a TL1/TL2 workload runs as when naZelo runs as root; ``None`` when
    it does not (bwrap then maps the calling user into the sandbox itself).

    In order:

    1. ``NAZELO_WORKLOAD_UID`` and ``NAZELO_WORKLOAD_GID``, both, when an
       operator names the account (a service account, a subordinate id);
    2. the user who ran ``sudo`` (``SUDO_UID``, ``SUDO_GID``), so the files
       the workload writes in their workspace are theirs;
    3. :data:`NOBODY_ID` when nobody did — root itself, or ``sudo`` from
       root: an account that owns nothing.

    Never 0. An id that is set but unreadable, or one of a pair without the
    other, raises :class:`WorkloadIdentityRefused`: a typo must not fall back
    to someone else.
    """
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        return None
    uid = _parse_id("NAZELO_WORKLOAD_UID", zero_ok=False)
    gid = _parse_id("NAZELO_WORKLOAD_GID", zero_ok=False)
    if uid is not None or gid is not None:
        if uid is None or gid is None:
            raise WorkloadIdentityRefused(
                "NAZELO_WORKLOAD_UID and NAZELO_WORKLOAD_GID name the workload's "
                "account together, and only one is set. Refusing to guess the other.")
        return WorkloadIdentity(uid, gid, "NAZELO_WORKLOAD_UID")
    sudo_uid = _parse_id("SUDO_UID", zero_ok=True)
    sudo_gid = _parse_id("SUDO_GID", zero_ok=True)
    if (sudo_uid is None) != (sudo_gid is None):
        raise WorkloadIdentityRefused(
            "SUDO_UID and SUDO_GID come together from sudo, and only one is set. "
            "Refusing to guess who invoked naZelo.")
    if sudo_uid and sudo_gid:
        return WorkloadIdentity(sudo_uid, sudo_gid, "sudo")
    # No invoking user, or root invoked sudo (SUDO_UID=0): never root's own
    # uid, which is the very thing this avoids.
    return WorkloadIdentity(NOBODY_ID, NOBODY_ID, "nobody")


#: Default of the *identity* parameters below: look it up
#: (:func:`workload_identity`). ``None`` there means "no other identity".
_LOOK_UP = object()


def _resolve_identity(identity) -> Optional[WorkloadIdentity]:
    return workload_identity() if identity is _LOOK_UP else identity


def bwrap_launcher(identity=_LOOK_UP, *, setpriv: str = "setpriv",
                   bwrap: str = "bwrap", nested_userns: bool = False) -> list[str]:
    """The head of every TL1/TL2 command line: who the workload is, then
    ``bwrap`` and its capability options.

    As root (*identity* given, or looked up): ``setpriv`` sets the real uid,
    and the real and effective gid, to the workload's, and empties the
    supplementary groups — root's group 0 would otherwise follow the workload,
    and with it every file root's group may read; the effective uid stays 0.
    bwrap then runs as if installed set-uid, and ``--unshare-user`` gives the
    workload a user namespace mapping that one uid and gid (see the section
    comment above). Not root: ``bwrap``, which maps the caller itself.

    Unless *nested_userns* (:data:`NESTED_USERNS`), the workload cannot make
    a user namespace of its own:

    * without root, ``--disable-userns``: bwrap sets the sandbox's own limit,
      so ``unshare -U`` and ``clone(CLONE_NEWUSER)`` fail with ``ENOSPC``. It
      needs ``--unshare-user`` said, even though bwrap unshares the user
      namespace anyway, and bubblewrap 0.8.0: an older one is refused by the
      probe (:func:`fs_launcher_status`), never run without the block.
    * as root, a seccomp program (``--add-seccomp-fd``,
      seccomp_filter.no_nested_userns_program): ``--disable-userns`` fails
      there — bwrap, as if set-uid, cannot open the sandbox's
      ``user.max_user_namespaces`` ("Permission denied", measured in CI) — so
      ``unshare`` and ``clone`` with ``CLONE_NEWUSER`` fail with ``EPERM``, and
      ``clone3``, whose flags a filter cannot read, with ``ENOSYS`` (the C
      library falls back to ``clone``). The descriptor is made here, one per
      command line: whoever starts it passes it (:func:`launch_fds`).
    """
    ident = _resolve_identity(identity)
    if ident is None:
        block = [] if nested_userns else ["--unshare-user", "--disable-userns"]
        return [bwrap, *block, *workload_capability_drop()]
    block = [] if nested_userns else ["--add-seccomp-fd", str(_nested_userns_block_fd())]
    return [setpriv, f"--ruid={ident.uid}", f"--regid={ident.gid}", "--clear-groups",
            "--", bwrap, "--unshare-user", *block, "--cap-drop", "ALL"]


def _overflow_ids() -> tuple[int, int]:
    """The kernel's overflow uid and gid (``kernel.overflowuid``/``gid``):
    what bwrap maps the namespace's root to. 65534 unless a host changed it."""
    ids = []
    for name in ("overflowuid", "overflowgid"):
        try:
            with open(f"/proc/sys/kernel/{name}", encoding="ascii") as f:
                ids.append(int(f.read().strip()))
        except (OSError, ValueError):
            ids.append(NOBODY_ID)
    return ids[0], ids[1]


#: The device nodes bwrap's ``--dev`` binds from the host, and the links it
#: makes: what :func:`dev_mount` gives without ``--dev``.
_DEV_NODES = ("null", "zero", "full", "random", "urandom", "tty")
_DEV_LINKS = (("/proc/self/fd", "/dev/fd"), ("/proc/self/fd/0", "/dev/stdin"),
              ("/proc/self/fd/1", "/dev/stdout"), ("/proc/self/fd/2", "/dev/stderr"))


def dev_mount(identity: Optional[WorkloadIdentity]) -> list[str]:
    """bwrap's arguments for the sandbox's ``/dev``.

    ``--dev``, except for a root-run workload whose uid or gid is the kernel's
    overflow id (:func:`_overflow_ids`): ``nobody``, the default as root
    without ``sudo`` (:data:`NOBODY_ID`). As if set-uid, bwrap writes the
    workload's user namespace map itself, and with ``--dev`` it maps the
    namespace's root too, for devpts, onto the overflow id: ``0 65534 1`` and
    ``65534 65534 1``, two lines on one host id. The kernel refuses that map
    ("setting up uid map: Invalid argument"), so every such run failed.
    Without ``--dev`` bwrap maps the workload's id alone, and the same
    ``/dev`` is made by hand: a tmpfs, the host's null, zero, full, random,
    urandom and tty, the fd links and ``/dev/shm``. No devpts, so no
    pseudo-terminal: a devpts mount needs the namespace's root mapped.
    """
    if identity is None or not ({identity.uid, identity.gid} & set(_overflow_ids())):
        return ["--dev", "/dev"]
    argv = ["--tmpfs", "/dev"]
    for node in _DEV_NODES:
        if Path(f"/dev/{node}").exists():
            argv += ["--dev-bind", f"/dev/{node}", f"/dev/{node}"]
    for target, link in _DEV_LINKS:
        argv += ["--symlink", target, link]
    return argv + ["--dir", "/dev/shm"]


class LauncherStatus:
    """Whether bwrap got as far as starting the workload.

    A bwrap that dies setting the sandbox up ("setting up uid map: Invalid
    argument", a mount it cannot make) exits 1, like a command that fails:
    the run reported exit 1, no reason, and often no stderr either. bwrap's
    ``--json-status-fd`` says it: ``"exit-code"`` is written there only once
    the sandbox was set up and the command started, and the sandbox closes
    the descriptor before the command runs, so the command cannot write it.

    Make one per launch, put :meth:`options` among bwrap's
    (:func:`insert_before_command`), pass :meth:`fds`, call :meth:`started` once
    the child is spawned, :meth:`failure` once it has exited, and
    :meth:`close` in any case.
    """

    def __init__(self) -> None:
        self._r, self._w = os.pipe()

    def options(self) -> list[str]:
        return ["--json-status-fd", str(self._w)] if self._w is not None else []

    def fds(self) -> tuple[int, ...]:
        return (self._w,) if self._w is not None else ()

    def started(self) -> None:
        """The child holds its own copy: close the parent's, so the pipe
        ends when bwrap does."""
        if self._w is not None:
            os.close(self._w)
            self._w = None

    def _command_started(self) -> bool:
        if self._r is None:
            return True            # cannot tell: never claim a launcher failure
        data = b""
        try:
            os.set_blocking(self._r, False)
            while chunk := os.read(self._r, 4096):
                data += chunk
        except BlockingIOError:
            pass
        except OSError:
            return True
        return b'"exit-code"' in data

    def failure(self, returncode: Optional[int], stderr: str,
                truncated: bool) -> Optional[str]:
        """The sentence for a launch that never started the command, or
        ``None`` when the exit status is the command's own. A bwrap naZelo
        killed (a negative status, output past its cap) is not a failure of
        the launch."""
        if returncode is None or returncode <= 0 or truncated or self._command_started():
            return None
        said = (stderr or "").strip() or f"bwrap exited with status {returncode}"
        return f"The sandbox did not start, so the command never ran: {said}"

    def close(self) -> None:
        for fd in (self._r, self._w):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self._r = self._w = None


def _kill_pipe_holders(proc) -> list[int]:
    """SIGKILL every other process still holding *proc*'s output pipes, and
    return their pids.

    Called once *proc* — the launcher — has exited and its output has not
    ended: what holds the pipes then is what the launcher left behind. A
    bwrap that dies before it has mapped the sandbox's user namespace leaves
    its child waiting forever for that map, as root, holding the pipes: the
    run's stderr never ended (so it was lost) and the process stayed.
    Everything a sandbox starts is in its PID namespace and dies with it, so
    nothing legitimate is left to hold them.
    """
    holders = set()
    for stream in (proc.stdout, proc.stderr):
        if stream is None:
            continue
        with contextlib.suppress(OSError, ValueError, AttributeError):
            holders.add(f"pipe:[{os.fstat(stream.fileno()).st_ino}]")
    if not holders:
        return []
    me, killed = os.getpid(), []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == me:
            continue
        try:
            fds = os.listdir(f"/proc/{entry}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(f"/proc/{entry}/fd/{fd}") in holders:
                    break
            except OSError:
                continue
        else:
            continue
        with contextlib.suppress(OSError):
            os.kill(int(entry), signal.SIGKILL)
            killed.append(int(entry))
    if killed:
        logger.warning("Killed %s, left holding a finished launch's output: %s",
                       "process" if len(killed) == 1 else "processes",
                       ", ".join(map(str, killed)))
    return killed


def bwrap_index(argv: list[str]) -> Optional[int]:
    """Where ``bwrap`` is in *argv*, behind what enters a namespace or sets
    the workload's identity before it (nsenter, setpriv); ``None`` without."""
    for i, arg in enumerate(argv):
        if arg == "bwrap" or arg.endswith("/bwrap"):
            return i
    return None


def insert_after_bwrap(argv: list[str], options: list[str]) -> list[str]:
    """*argv* with *options* right after its ``bwrap``. Appended, a mount
    option would land after the command, where bwrap reads it as an argument
    TO the command. *argv* unchanged when it runs no bwrap."""
    at = bwrap_index(argv)
    if at is None or not options:
        return argv
    return argv[:at + 1] + list(options) + argv[at + 1:]


def insert_before_command(argv: list[str], options: list[str]) -> list[str]:
    """*argv* with *options* among bwrap's last options: before the
    ``--die-with-parent`` and ``--chdir`` that close a sandbox's list, else
    before the ``--`` after which bwrap reads the command, else after the
    ``bwrap`` token (:func:`insert_after_bwrap`). *argv* unchanged when it
    runs no bwrap."""
    at = bwrap_index(argv)
    if at is None or not options:
        return argv
    for closing in ("--die-with-parent", "--"):
        try:
            end = argv.index(closing, at + 1)
        except ValueError:
            continue
        return argv[:end] + list(options) + argv[end:]
    return insert_after_bwrap(argv, options)


def open_to_workload(path: Path, identity: Optional[WorkloadIdentity], *,
                     writable: bool = False) -> None:
    """Let a root-run workload reach *path*, which naZelo made for it: a launch
    gate, the doors, a run's CA bundle.

    bwrap opens its mount sources as the workload's user and the workload
    reads them as that user, so a ``0700`` directory of root's would be a
    refused mount. Read-only: the workload's group may read and search, and
    root stays the owner, so the workload can neither add a file there nor
    change one. *writable* (a file the workload writes): its own. Nothing to
    do without an identity: the sandbox then runs as the user who made it.
    """
    if identity is None:
        return
    import stat as _stat

    st = os.lstat(path)
    if writable:
        os.chown(path, identity.uid, identity.gid, follow_symlinks=False)
        return
    os.chown(path, -1, identity.gid, follow_symlinks=False)
    os.chmod(path, 0o750 if _stat.S_ISDIR(st.st_mode) else 0o640)


def _secret_data_fd(host: Path) -> int:
    """A descriptor holding *host*'s bytes, for bwrap's ``--ro-bind-data``.

    As root, a secret lives where root keeps it (``/root/.config/...``), which
    the workload's user cannot reach: bwrap would refuse to mount it. Read here,
    as root, and handed over as data, the workload gets exactly the declared
    secret — and no path to anything beside it."""
    if not hasattr(os, "memfd_create"):
        raise OSError("memfd_create is unavailable: a file cannot be handed over as data")
    data = host.read_bytes()
    fd = os.memfd_create("nazelo-data", 0)
    try:
        os.write(fd, data)
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise
    return fd


def handed_file(host: Path, dest: str, identity: Optional[WorkloadIdentity],
                fds: list[int], *, perms: str = "0444") -> list[str]:
    """bwrap's arguments putting the file *host* at *dest*, read-only.

    By name without an identity, as it always was. As root, handed over as
    data (:func:`_secret_data_fd`, its descriptor appended to *fds* for the
    caller to pass and close): naZelo's own modules — the spawn supervisor,
    the door relay — sit wherever naZelo was installed, which the workload's
    user need not be able to reach (``/root/...``), and bwrap opens a mount
    source as that user."""
    if identity is None:
        return ["--ro-bind", str(host), dest]
    fds.append(_secret_data_fd(Path(host)))
    return ["--perms", perms, "--ro-bind-data", str(fds[-1]), dest]


# ---------------------------------------------------------------------------
# A host that refuses the user namespace every TL1/TL2 workload runs in
#
# Without root, bwrap always makes one. As root it makes one too, for the
# workload's own identity (workload_identity, bwrap_launcher). There is no
# fallback: without it a root-run workload would be uid 0 again, and an
# unprivileged bwrap cannot run at all. So a host that forbids user namespaces
# refuses TL1 and TL2 before anything of a run exists, and the refusal names
# the setting, its value and how to change it — the same sentence from a run,
# from the probe, and from `nazelo backends` / `nazelo info`.
# ---------------------------------------------------------------------------

_MAX_USERNS = "/proc/sys/user/max_user_namespaces"
_USERNS_CLONE = "/proc/sys/kernel/unprivileged_userns_clone"
_APPARMOR_USERNS = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

#: The kernel's own default for ``user.max_user_namespaces``, as a shell
#: expression: half its thread limit (what fork_init gives init_user_ns).
_MAX_USERNS_DEFAULT = "$(( $(cat /proc/sys/kernel/threads-max) / 2 ))"


def _bwrap_privileged(identity: Optional[WorkloadIdentity], bwrap: Optional[str]) -> bool:
    """Whether bwrap creates the user namespace holding CAP_SYS_ADMIN: as root
    (an identity: setpriv keeps the effective uid 0), or installed set-uid
    root. The rules on UNPRIVILEGED user namespaces — Debian's
    ``unprivileged_userns_clone``, Ubuntu's AppArmor restriction — let it
    through; the count limit does not."""
    if identity is not None:
        return True
    if not bwrap:
        return False
    try:
        st = os.stat(os.path.realpath(bwrap))
    except OSError:
        return False
    return st.st_uid == 0 and bool(st.st_mode & 0o4000)


def _who_needs_userns(identity: Optional[WorkloadIdentity]) -> str:
    if identity is None:
        return "without root, bwrap cannot run anything outside one"
    return (f"as root it runs as uid {identity.uid} (gid {identity.gid}, from "
            f"{identity.source}), never as root, and that takes one")


def _max_userns_refusal(identity: Optional[WorkloadIdentity], limit: Optional[str],
                        said: str = "") -> str:
    bwrap_said = f" (bwrap: {said})" if said else ""
    if limit == "0":
        state, fix = ("is 0", f"`sudo sysctl -w user.max_user_namespaces={_MAX_USERNS_DEFAULT}`"
                      " (the kernel's own default), and remove what sets it to 0 from "
                      "/etc/sysctl.conf or /etc/sysctl.d/ so a reboot keeps it")
    else:
        state, fix = (f"is {limit or 'unreadable'} and none is left",
                      "raise it (`sudo sysctl -w user.max_user_namespaces=<more>`, kept "
                      "in /etc/sysctl.d/) or stop what holds them")
    return (f"User namespaces are disabled on this host: user.max_user_namespaces "
            f"{state} ({_MAX_USERNS}){bwrap_said}. Every TL1 and TL2 workload runs in "
            f"a user namespace of its own — {_who_needs_userns(identity)} — so naZelo "
            f"runs nothing at TL1 or TL2 here; this limit binds root too. Allow them: "
            f"{fix}.")


def _userns_clone_refusal() -> str:
    return ("Unprivileged user namespaces are disabled on this host: "
            f"kernel.unprivileged_userns_clone = 0 ({_USERNS_CLONE}, Debian's switch). "
            "Without root, bwrap cannot run anything outside one, so naZelo runs "
            "nothing at TL1 or TL2 here. Run naZelo as root (`sudo -E nazelo run ...`): "
            "bwrap then creates the namespace with privilege, which the switch allows, "
            "and the workload still runs as you, never as root. Or allow them for every "
            "user: `sudo sysctl -w kernel.unprivileged_userns_clone=1`, kept in "
            "/etc/sysctl.d/.")


def _apparmor_userns_refusal(bwrap: Optional[str], said: str) -> str:
    where = os.path.realpath(bwrap) if bwrap else "bwrap"
    return ("Ubuntu's AppArmor restriction refused bwrap the user namespace a TL1/TL2 "
            "workload runs in (kernel.apparmor_restrict_unprivileged_userns = 1, the "
            f"default from Ubuntu 24.04; bwrap: {said}). Run naZelo as root "
            "(`sudo -E nazelo run --preset dev ...`, as egress needs anyway): bwrap then "
            "creates the namespace with privilege, which the restriction does not cover, "
            "and the workload still runs as you, never as root. Or load an AppArmor "
            f"profile that allows `userns,` for this bwrap, {where}, the way naZelo's "
            "profile does for runsc at TL3 (`nazelo apparmor-profile`; docs/REFERENCE.md, "
            "\"gVisor where AppArmor restricts user namespaces\") — every program that "
            "runs bwrap then gets one. Do not set "
            "kernel.apparmor_restrict_unprivileged_userns=0: that lifts the restriction "
            "for every program on the machine.")


def user_namespace_refusal(identity=_LOOK_UP, *, bwrap: Optional[str] = None,
                           read=None) -> Optional[str]:
    """Why this host refuses the user namespace a TL1/TL2 workload runs in,
    from its settings alone — or ``None`` when they refuse nothing.

    Read, not tried: one file each, so a backend asks before it creates
    anything of a run, and the probe asks before its cache. What only an
    attempt tells — Ubuntu's AppArmor rule, which a profile lifts for one
    binary; a limit used up rather than 0 — is :func:`explain_userns_failure`'s.

    * ``user.max_user_namespaces = 0`` refuses everyone, root included.
    * ``kernel.unprivileged_userns_clone = 0`` (Debian's switch) refuses a
      bwrap without CAP_SYS_ADMIN — not root's, nor a set-uid one.

    *identity*: the workload's (:func:`workload_identity`, looked up by
    default; ``None`` without root). *read*: a path's first line, or ``None``
    (for tests).
    """
    read = read or _read_first_line
    ident = _resolve_identity(identity)
    limit = read(_MAX_USERNS)
    if limit == "0":
        return _max_userns_refusal(ident, limit)
    if read(_USERNS_CLONE) == "0" and not _bwrap_privileged(ident, bwrap):
        return _userns_clone_refusal()
    return None


def explain_userns_failure(said: str, identity: Optional[WorkloadIdentity], *,
                           bwrap: Optional[str] = None, read=None) -> Optional[str]:
    """What a bwrap that failed with *said* on its stderr was refused, when
    that is the user namespace — the sentence :func:`user_namespace_refusal`
    gives, and the two only an attempt can tell — else ``None``.

    AppArmor is named only when it is the cause: the restriction on, a bwrap
    without privilege, and the kernel answering "permission denied" or
    "operation not permitted".
    """
    read = read or _read_first_line
    lowered = said.lower()
    if "unknown option" in lowered and "--disable-userns" in lowered:
        where = os.path.realpath(bwrap) if bwrap else "bwrap"
        return (f"This bwrap ({where}) does not know --disable-userns (bwrap: {said}), "
                "which bubblewrap has from 0.8.0. TL1 and TL2 block the workload from "
                "making user namespaces of its own with it, and run nothing without "
                "that block. Install bubblewrap 0.8.0 or later (Ubuntu 24.04 ships "
                "0.9.0, Debian 12 0.8.0).")
    if "no space left on device" in lowered and "namespace" in lowered:
        return _max_userns_refusal(identity, read(_MAX_USERNS), said)
    if _bwrap_privileged(identity, bwrap):
        return None
    if read(_USERNS_CLONE) == "0":
        return _userns_clone_refusal()
    if read(_APPARMOR_USERNS) == "1" and ("permission denied" in lowered
                                          or "operation not permitted" in lowered):
        return _apparmor_userns_refusal(bwrap, said)
    return None


def fs_launcher_available() -> bool:
    """``True`` when the filesystem-restriction launcher (bwrap) actually runs."""
    return fs_launcher_status()[0]


#: A PID namespace of its own for the workload, and a ``/proc`` that shows
#: only it. ``--proc`` alone mounts a fresh procfs but creates no namespace:
#: it would show the host's processes. ``--unshare-pid`` makes the namespace,
#: whose init is bwrap's child: when that dies — on a timeout naZelo kills
#: bwrap, and ``--die-with-parent`` takes the child with it — the kernel kills
#: every process left in the namespace, what the workload started in the
#: background included.
_PID_NAMESPACE = ("--unshare-pid", "--proc", "/proc")


def build_fs_restricted_argv(
    inner: list[str],
    *,
    workspace_path: Path,
    can_read_ws: bool,
    can_write_ws: bool,
    allowed_read: Optional[set[Path]] = None,
    allowed_write: Optional[set[Path]] = None,
    extra_ro_binds: tuple[Path, ...] = (),
    dev_binds: tuple[str, ...] = (),
    chdir: Optional[str] = None,
    isolate_network: bool = False,
    isolate_pid: bool = False,
    pins: Optional[_GrantPins] = None,
    system_binds: bool = True,
    identity=_LOOK_UP,
    nested_userns: bool = False,
    scratch: Optional[int] = None,
) -> list[str]:
    """Wrap *inner* in a bubblewrap invocation confined to the granted FS scope.

    *scratch*: mount a world-writable (sticky) tmpfs of at most that many bytes
    at :data:`SCRATCH_MOUNT` (:data:`SCRATCH_CAP_PREFIX`).

    *nested_userns* (:data:`NESTED_USERNS`): let the workload make user
    namespaces of its own; blocked by default (:func:`bwrap_launcher`).

    *identity*: who the workload is when this process is root
    (:func:`workload_identity`, looked up by default; :func:`bwrap_launcher`).
    The command line then starts with ``setpriv``, not ``bwrap``: find bwrap
    with :func:`bwrap_index`. A path the workload is handed must be reachable
    by that user (:func:`open_to_workload`).

    *pins*: each explicit path grant's descriptor (:class:`_GrantPins`),
    mounted from it rather than by its name.

    *system_binds* ``False`` (the permit's :data:`NO_DEFAULT_BINDS`): no
    runtime dir is mounted, only :func:`_root_links` made; what the workload
    runs and loads must then be granted.

    Mounts, in order: the read-only runtime dirs; a controlled tmpfs ``/tmp``;
    a minimal ``/dev`` (plus any *dev_binds* real device nodes a backend needs,
    e.g. a PTY slave); the workspace (read-write when *can_write_ws*, else
    read-only when *can_read_ws*, else not mounted); each explicit
    *allowed_write* path (rw) and *allowed_read* path (ro) beyond the workspace
    that exists on the host; and each *extra_ro_binds* path (e.g. a scratch dir
    or the egress launch-gate dir). Everything else on the host filesystem is
    invisible — reads and writes outside this scope fail.

    ``/tmp`` and ``/dev`` are mounted *before* the workspace/explicit binds so a
    granted path nested under them is never hidden by the overmount.

    *isolate_network* adds ``--unshare-net`` (no network); leave it ``False``
    when the caller has already joined a network namespace (e.g. running this
    under ``nsenter --net=<plc-ns>``). *isolate_pid* adds a PID namespace (and a
    fresh ``/proc``).

    The caller must ensure bwrap is available (:func:`fs_launcher_available`).
    """
    ident = _resolve_identity(identity)
    argv: list[str] = bwrap_launcher(ident, nested_userns=nested_userns)
    if system_binds:
        for d in _FS_RUNTIME_DIRS:
            if Path(d).exists():
                argv += ["--ro-bind", d, d]
    else:
        for path, target in _root_links():
            argv += ["--symlink", target, path]

    if not isolate_network:
        # Networked sandbox: the CA bundle, and nothing else from /etc. The
        # resolver files are added later by with_anchor_resolver_files(), from
        # the anchor rather than from this host.
        for f in _FS_TRUST_FILES:
            if Path(f).exists():
                argv += ["--ro-bind", f, f]

    # A fresh tmpfs over /tmp hides anything the host has there — including the
    # workspace itself when it lives under /tmp, which is where pytest puts
    # every `tmp_path`. The bind below then fails with
    # `bwrap: Can't find /tmp/pytest-of-…: No such file or directory`, and the
    # sandbox looks broken when it is only mounted in the wrong order.
    # Keep the isolation everywhere else; skip it when the
    # workspace is inside.
    _ws_under_tmp = str(workspace_path.resolve()).startswith("/tmp/")
    if not _ws_under_tmp:
        argv += ["--tmpfs", "/tmp"]
    if scratch is not None:
        argv += ["--perms", "1777", "--size", str(scratch), "--tmpfs", SCRATCH_MOUNT]
    argv += dev_mount(ident)
    if isolate_pid:
        # ``--proc`` alone mounts a fresh procfs but does NOT create a PID
        # namespace, so it would expose the host's PIDs — a rootless
        # (uid 1000) sandbox could then signal any same-uid host process,
        # including the orchestrator. ``--unshare-pid`` is what actually
        # isolates the PID namespace; ``--proc`` then populates it.
        argv += list(_PID_NAMESPACE)

    ws = workspace_path.resolve()
    if can_write_ws:
        argv += ["--bind", str(ws), str(ws)]
    elif can_read_ws:
        argv += ["--ro-bind", str(ws), str(ws)]
    # else: workspace not mounted — no fs access granted

    # Explicit path grants beyond the workspace (rw first, then ro), skipping
    # the workspace itself and any path absent when pinned: each from its
    # pin, never by name.
    write_set = allowed_write or set()
    explicit = {p for p in (allowed_read or set()) | write_set if p != ws}
    if explicit and pins is None:
        raise PermissionError(
            "explicit path grants are mounted from their pins (_GrantPins), never by name — "
            "none given")
    for p in sorted(write_set):
        if p != ws and pins is not None and pins.pinned(p):
            argv += pins.bwrap_bind(p, rw=True)
    for p in sorted(allowed_read or set()):
        if p != ws and p not in write_set and pins is not None and pins.pinned(p):
            argv += pins.bwrap_bind(p, rw=False)

    for extra in extra_ro_binds:
        if extra.exists():
            argv += ["--ro-bind", str(extra), str(extra)]
    for dev in dev_binds:
        if Path(dev).exists():
            argv += ["--dev-bind", dev, dev]

    if isolate_network:
        argv += ["--unshare-net"]
    argv += ["--die-with-parent"]
    if chdir is not None:
        argv += ["--chdir", chdir]
    argv += ["--", *inner]
    return argv


# ---------------------------------------------------------------------------
# TrustLevel1Backend — bwrap (bubblewrap)
# ---------------------------------------------------------------------------


class TrustLevel1Backend:
    """Execution backend with filesystem-first isolation via bubblewrap.

    Fails closed when ``bwrap`` is not available — never executes
    unconfined while advertising ``sandbox_tl1``.
    """

    backend_name: str = "sandbox_tl1"
    #: What an orchestrator may rely on: isolated, and able to
    #: expose granted host services at 127.0.0.1:<port>.
    capabilities: frozenset = frozenset({"isolated", "exposes_services"})

    def __init__(
        self,
        workspace_path: Optional[Path] = None,
        *,
        token=None,
        profile: Optional[SandboxProfile] = None,
        egress_controller: Optional[EbpfEgressController] = None,
        evidence_recorder: Optional[EvidenceRecorder] = None,
        run_id: Optional[str] = None,
        state_dir: str = DEFAULT_STATE_DIR,
        cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
        l7_policy: Optional[dict] = None,
        jaq_tick=None,
    ) -> None:
        self._workspace_path = (workspace_path or Path.cwd()).resolve()
        if platform.system() in {"Darwin", "Windows"}:
            self.backend_name = ("sandbox_macos_seatbelt" if platform.system() == "Darwin"
                                 else "sandbox_windows_appcontainer")
            self.capabilities = frozenset({"isolated"})
        # Persist the externally-supplied token so execute() validates the
        # caller's authority instead of minting a fresh one, and pin the signed
        # trust_level to the tier this backend enforces.
        self._token, self._profile_template = _bind_and_check_profile(
            token, profile, TrustLevel.LOCAL, self.backend_name)
        # Correlation id for the whole run, stamped into every evidence event via
        # the wrapper (ADR-0005). Caller-supplied when part of a larger run
        # (a CLI --run-id, an orchestrator, an IDE plugin); generated otherwise.
        self._run_id = run_id or uuid.uuid4().hex
        self._verifier: EvidenceRecorder = _RunStampedRecorder(
            evidence_recorder or NullEvidenceRecorder(), self._run_id
        )
        self._state_dir = _resolve_state_dir(self._workspace_path, state_dir)
        self._cgroup_prefix = cgroup_prefix
        self._egress_controller = egress_controller
        # permit L7 in-sandbox: a per-host {host: HostPolicy} map. When present,
        # the workload's egress is interposed by the stream proxy under a bypass
        # lock (see _l7_start): the eBPF allow-list becomes the proxy address
        # alone, and the sandbox's hosts file points every governed host at the
        # proxy, so the proxy is the one path out and enforces the L7 contract.
        self._l7_policy = l7_policy
        self._l7_mgr = None
        self._l7_loop = None
        self._l7_rules: Optional[tuple] = None
        self._l7_host_ip: Optional[str] = None
        # The run's CA when a policy terminates TLS: made before the sandbox is
        # built, because the sandbox has to trust it from its first instruction.
        self._l7_ca = None
        # The same, for a policy that terminates an OPC UA channel: the proxy's
        # application certificate, which the workload's client must hold where
        # it would hold the server's.
        self._l7_opcua = None
        # JAQ live driver: called as jaq_tick(sandbox_id, netns_pid,
        # egress_controller) on a timer WHILE the workload runs, so adaptive
        # containment can tighten the live filter mid-run. None = no live JAQ.
        self._jaq_tick = jaq_tick

    # -- protocol -----------------------------------------------------------

    def is_available(self) -> bool:
        """``True`` on Linux when ``bwrap`` actually runs here."""
        return self.probe().ok

    def probe(self) -> Probe:
        """``Probe(ok, reason)``: whether bwrap runs here, and if not, the
        measured reason — not "is it on PATH", which is what the command line
        said for a bwrap the host refuses."""
        host = platform.system()
        if host == "Windows":
            from nazelo.native_execution import probe_native
            return Probe(*probe_native(self))
        if host == "Darwin":
            from nazelo.native_execution import probe_native
            return Probe(*probe_native(self))
        if host != "Linux":
            return Probe(
                False, f"TL1 is unsupported on {host}; bubblewrap requires Linux"
            )
        ok, why = fs_launcher_status()
        return Probe(ok, why)

    # -- L7 in-sandbox interposition ---------------------------------------

    def _l7_start(self, anchor_name: str) -> None:
        """Start the stream proxy on the anchor's host-end IP and arm the bypass
        lock. The workload reaches the proxy (the host end of its veth, its
        default gateway) and — because the eBPF allow-list is reduced to that
        address alone — nothing else, so the proxy is the sole egress path."""
        import asyncio
        import ipaddress
        import threading

        from .l7_integration import L7ProxyManager, proxy_egress_rules

        subnet = _LOCAL_ANCHORS[anchor_name].subnet
        host_ip = str(list(ipaddress.ip_network(subnet).hosts())[0])
        mgr = L7ProxyManager(policy_map=self._l7_policy, recorder=self._verifier,
                             ca=self._l7_ca, opcua_identity=self._l7_opcua)
        loop = asyncio.new_event_loop()
        ready = threading.Event()

        started: dict = {}

        def _run():
            asyncio.set_event_loop(loop)
            try:
                # One listener per signed port: the hosts file sends each
                # governed name here, so the workload dials the contract's own
                # port — 80, 502, 443 — and the proxy reads it as the
                # destination port. A single listener on 443 left every other
                # contract unreachable.
                started["ports"] = loop.run_until_complete(mgr.start_listeners(host_ip))
            except Exception as exc:  # noqa: BLE001 — reported below, fail closed
                started["error"] = exc
            ready.set()
            if "ports" in started:
                loop.run_forever()

        threading.Thread(target=_run, daemon=True).start()
        if not ready.wait(10) or "ports" not in started:
            raise RuntimeError(
                "L7 proxy failed to start on the anchor address: "
                f"{started.get('error', 'timed out')}")
        self._l7_mgr, self._l7_loop, self._l7_host_ip = mgr, loop, host_ip
        self._l7_rules = tuple(proxy_egress_rules(host_ip, started["ports"]))

    def _l7_hosts(self) -> dict:
        """The hosts file for an L7 run: every governed host resolves to the
        proxy, so the workload's connection to it lands on the proxy."""
        return {h: (self._l7_host_ip,) for h in (self._l7_policy or {})}

    def _l7_stop(self) -> None:
        """Stop the proxy and seal its decisions (idempotent)."""
        import asyncio

        if self._l7_mgr is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(
                self._l7_mgr.stop(), self._l7_loop).result(5)
        finally:
            try:
                self._l7_loop.call_soon_threadsafe(self._l7_loop.stop)
            except Exception:  # noqa: BLE001 — best-effort loop shutdown
                pass
            self._l7_mgr = None

    @_seal_checked
    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        """Execute *request* inside a bwrap sandbox.

        Raises ``RuntimeError`` if ``bwrap`` is not available — never
        falls back to unsandboxed execution.
        """
        # Verify the externally-supplied token (signature + expiry)
        # instead of minting a fresh self-issued token.
        if not verify_token(self._token):
            raise ValueError(
                "Capability token is invalid or expired — refusing to execute"
            )

        # Token lifecycle: the grant must outlast the command it authorises.
        # Compute the effective timeout up front and refuse *before* writing
        # state, starting processes, creating VMs, or attaching eBPF filters
        # when the token would expire first — a command must not outlive its
        # capability (mirrors the nazelo-critical backends).
        effective_timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        if not token_covers_duration(self._token, effective_timeout):
            raise ValueError(
                "Capability token will expire before the command's timeout "
                "elapses — refusing to execute (re-issue with a longer TTL)"
            )

        if platform.system() in {"Darwin", "Windows"}:
            from nazelo.native_execution import execute_native
            return execute_native(self, request, effective_timeout)

        # Derive a per-execution sandbox_id (transient process metadata)
        exec_profile = new_execution_profile(self._profile_template)
        sandbox_id = exec_profile.sandbox_id

        # Determine network isolation from capabilities
        network_isolated = "egress" not in exec_profile.capabilities

        # Fail-closed preflight: if egress is requested but no controller
        # is available, refuse to run — host networking without enforcement
        # is a security regression.
        if not network_isolated and self._egress_controller is None:
            raise RuntimeError(
                f"Sandbox {sandbox_id} requests 'egress' capability but no "
                f"EbpfEgressController is configured. Refusing to execute "
                f"with unfiltered host networking — fail closed."
            )

        # Service doors: the host services the request asks for and the
        # profile grants. Refused here, before any state exists.
        door_ports = doors_for(
            request, exec_profile.capabilities,
            no_spawn=no_spawn(exec_profile.capabilities),
        )

        # Enforce filesystem capability scope (returns resolved path sets)
        can_read_ws, can_write_ws, allowed_read, allowed_write = _check_fs_access(
            exec_profile.capabilities, request, self._workspace_path
        )

        # Validate caller-supplied extra bind-mounts against the signed read
        # scope — fail closed if an entry lacks a covering fs:read grant.
        extra_binds = _validate_extra_bind_paths(
            exec_profile.extra_bind_paths, allowed_read
        )

        # Who the workload is when this process is root: another user, in a
        # user namespace of its own (workload_identity) — uid 0 without a
        # capability still owned every root-owned file it could see. Asked
        # before anything exists: an id that cannot be read refuses the run.
        identity = workload_identity()

        # So is a host where bwrap cannot build that user namespace — as root
        # too, and with no fallback to uid 0. The same probe as TL2 and as
        # `nazelo backends` (fs_launcher_status): it reads the host's settings
        # (user_namespace_refusal) and then MEASURES bwrap, because Ubuntu's
        # AppArmor restriction is in no setting that says so. Reading the
        # settings alone let a library caller under that restriction through
        # to a raw "setting up uid map: Permission denied" from bwrap, after
        # sandbox.create was sealed and the state file written for a run that
        # never started. Refused here instead, before the run's evidence, its
        # state, its anchor or its gate exist, with the setting and the way out.
        usable, why = fs_launcher_status()
        if not usable:
            raise RuntimeError(f"TrustLevel1Backend refuses this run: {why}")

        # Evidence: sandbox.create
        _emit_evidence(
            self._verifier,
            "sandbox.create",
            {
                "sandbox_id": sandbox_id,
                "trust_level": 1,
                "owner": exec_profile.owner,
                "capabilities": sorted(exec_profile.capabilities),
                "network_isolated": network_isolated,
                # Said apart from the capabilities: a run that let its
                # workload make user namespaces says so where it is read.
                "nested_userns": nested_userns(exec_profile.capabilities),
            },
        )

        # State file
        _write_state(
            self._state_dir,
            sandbox_id,
            {
                "sandbox_id": sandbox_id,
                "trust_level": 1,
                "pid": None,
                "status": "running",
                "owner": exec_profile.owner,
            },
        )

        # Tokenize command inside guarded section so malformed input
        # triggers proper cleanup (evidence + state removal).
        try:
            tokenized = _tokenize_command(request)
        except ValueError as exc:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": f"Command tokenization failed: {exc}",
                },
            )
            _remove_state(self._state_dir, sandbox_id)
            return ExecutionResult(
                command=str(request.command),
                exit_code=-1,
                stdout="",
                stderr=f"Command tokenization failed: {exc}",
                backend_name=self.backend_name,
                # Nothing ran, so this is neither a pass nor a verification
                # failure — the setup errored. Distinct from FAILED so a caller
                # does not read "the command failed verification".
                verification_status=VerificationStatus.ERROR,
                verification_error=f"Command tokenization failed: {exc}",
                reason=RunRefusal.COMMAND_NOT_TOKENIZABLE,
            )

        cwd = str(request.cwd) if request.cwd else str(self._workspace_path)
        env = build_sandbox_env(
            request, env_allow=parse_env_allow(exec_profile.capabilities)
        )

        # No capability for the workload (workload_capability_drop), as root
        # not root's uid either, and no user namespace of its own unless the
        # permit grants one (bwrap_launcher, NESTED_USERNS).
        cmd = bwrap_launcher(identity, nested_userns=nested_userns(exec_profile.capabilities))
        if default_binds(exec_profile.capabilities):
            cmd += ["--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib"]
            if Path("/lib64").exists():
                cmd += ["--ro-bind", "/lib64", "/lib64"]
        else:
            for path, target in _root_links():
                cmd += ["--symlink", target, path]

        # permit process governance: when spawning is forbidden, install a seccomp
        # filter that makes fork/clone/vfork/clone3 fail with EPERM, so the
        # workload cannot create a child process to egress or persist outside the
        # enforced path. The program is handed to bwrap via an inherited fd; the
        # fd is closed once the child has been launched. Fail-closed: if we
        # cannot arm the filter we refuse to run rather than run un-governed.
        seccomp_fd: Optional[int] = None
        seccomp_pass_fds: tuple[int, ...] = ()
        if no_spawn(exec_profile.capabilities):
            try:
                seccomp_fd = _make_seccomp_no_spawn_fd()
            except OSError as exc:
                _emit_evidence(
                    self._verifier,
                    "sandbox.destroy",
                    {"sandbox_id": sandbox_id, "exit_code": -1,
                     "error": f"seccomp no-spawn arm failed: {exc}"},
                )
                _remove_state(self._state_dir, sandbox_id)
                raise RuntimeError(
                    "TrustLevel1Backend could not arm the process.allow_spawn=false "
                    f"seccomp filter ({exc}); refusing to run un-governed."
                ) from exc
            # --add-seccomp-fd, not --seccomp: bwrap refuses to mix the two,
            # and as root the block on nested user namespaces is one too.
            cmd += ["--add-seccomp-fd", str(seccomp_fd)]
            seccomp_pass_fds = (seccomp_fd,)

        # permit process governance, ENFORCER-OBSERVED variant (proc:observe-spawn):
        # instead of a blind RET_ERRNO filter, run the workload under the
        # USER_NOTIF supervisor so every blocked spawn is recorded as an enforcer
        # observation, not just refused. The self-contained launcher module and a
        # denials file are bind-mounted in; the command is wrapped further down.
        observe_spawn = "proc:observe-spawn" in exec_profile.capabilities
        spawn_denials_host: Optional[Path] = None
        _SPAWN_MODULE_IN = "/nazelo_seccomp_notify.py"
        _SPAWN_DENIALS_IN = "/nazelo_spawn_denials.jsonl"
        # What the workload is handed, in a directory it can reach
        # (_workload_share), made when first needed, removed with the run;
        # and the files handed over as data (handed_file), closed with it.
        share: Optional[Path] = None
        data_fds: list[int] = []
        if observe_spawn:
            from . import seccomp_notify as _sn

            share = share or _workload_share(identity)
            spawn_denials_host = share / f"{sandbox_id}.spawn.jsonl"
            spawn_denials_host.write_text("", encoding="utf-8")
            # Written from inside, by the supervisor, as the workload's user.
            open_to_workload(spawn_denials_host, identity, writable=True)
            cmd += handed_file(Path(_sn.__file__).resolve(), _SPAWN_MODULE_IN, identity,
                               data_fds)
            cmd += ["--bind", str(spawn_denials_host), _SPAWN_DENIALS_IN]

        # The CA bundle, like build_fs_restricted_argv does for TL2. A
        # networked sandbox that cannot verify a certificate has network access
        # in name only. Resolver files come from the anchor, further down.
        if not network_isolated:
            for trust_file in _FS_TRUST_FILES:
                if Path(trust_file).exists():
                    cmd += ["--ro-bind", trust_file, trust_file]

        # L7 with TLS terminated at the proxy: the sandbox trusts the run's CA,
        # and only for this run — the bundle is written per run and removed
        # with it. Without it every terminated host would fail its handshake.
        ca_bundle_host: Optional[Path] = None
        if not network_isolated and l7_terminates_tls(self._l7_policy):
            from .l7_tls import RunCA

            self._l7_ca = RunCA()
            share = share or _workload_share(identity)
            ca_bundle_host = share / f"{sandbox_id}.ca-bundle.crt"
            write_run_ca_bundle(ca_bundle_host, self._l7_ca.ca_cert_pem())
            open_to_workload(ca_bundle_host, identity)
            cmd += ["--ro-bind", str(ca_bundle_host), _RUN_CA_BUNDLE_IN]
            if Path(_SYSTEM_CA_BUNDLE).is_file():
                cmd += ["--ro-bind", str(ca_bundle_host), _SYSTEM_CA_BUNDLE]
            env.update({name: _RUN_CA_BUNDLE_IN for name in _CA_BUNDLE_ENV})

        # L7 with an OPC UA channel terminated at the proxy: the workload's
        # client has to hold the proxy's certificate where it would hold the
        # server's, or it seals its open request to a key the proxy does not
        # have and the channel is refused. Made here, like the run CA, because
        # the sandbox needs the file from its first instruction.
        opcua_cert_files: tuple = ()
        opcua_store: Optional[Path] = None
        if not network_isolated and l7_terminates_opcua(self._l7_policy):
            from .opcua_terminator import OpcUaIdentity

            hosts = opcua_terminated_hosts(self._l7_policy)
            self._l7_opcua = OpcUaIdentity(hostnames=hosts or "nazelo-l7-proxy")
            share = share or _workload_share(identity)
            der = share / f"{sandbox_id}.opcua.der"
            pem = share / f"{sandbox_id}.opcua.pem"
            write_run_opcua_certificate(der, pem, self._l7_opcua)
            opcua_cert_files = (der, pem)
            opcua_store = write_run_opcua_trust_store(
                share / f"{sandbox_id}.opcua-trust", self._l7_opcua)
            for handed in (der, pem, opcua_store, *opcua_store.rglob("*")):
                open_to_workload(handed, identity)
            cmd += ["--ro-bind", str(der), _RUN_OPCUA_CERT_IN,
                    "--ro-bind", str(pem), _RUN_OPCUA_CERT_PEM_IN,
                    "--ro-bind", str(opcua_store), _RUN_OPCUA_PKI_IN]
            env.update(_OPCUA_CERT_ENV)

        # Mount workspace read-write or read-only based on fs capabilities
        if can_write_ws:
            cmd += ["--bind", str(self._workspace_path), str(self._workspace_path)]
        elif can_read_ws:
            cmd += ["--ro-bind", str(self._workspace_path), str(self._workspace_path)]
        # else: workspace not mounted at all — no fs access granted

        # Explicit path grants beyond the workspace (rw first, then ro). These
        # were resolved by _check_fs_access above and MUST be mounted, or an
        # authorized `fs:read:/path` / `fs:write:/path` is validated and then
        # silently inaccessible in the sandbox. Same semantics as the shared
        # build_fs_restricted_argv (TL2/critical): skip the workspace and any
        # host-absent path.
        ws = self._workspace_path
        # Mounted from the descriptor opened without following a link, never
        # by name: a component swapped for a link meanwhile changes nothing.
        pins = _GrantPins((allowed_read or set()) | (allowed_write or set()), ws,
                          rw_mounts=_rw_mounts(ws, can_write_ws, allowed_write),
                          owner=identity.uid if identity is not None else None)
        for p in sorted(allowed_write or set()):
            if p != ws and pins.pinned(p):
                cmd += pins.bwrap_bind(p, rw=True)
        for p in sorted(allowed_read or set()):
            if p != ws and p not in (allowed_write or set()) and pins.pinned(p):
                cmd += pins.bwrap_bind(p, rw=False)

        # Secrets broker: mount ONLY the credentials the permit declared, read-only,
        # at /run/secrets/<name>. An undeclared secret is never mounted, so it is
        # simply absent from the sandbox — the same shape as the filesystem scope.
        # As root, handed over as data (_secret_data_fd): root's secrets are where
        # the workload's user cannot reach them, and need not be.
        try:
            for _sec_host, _sec_dst in _secret_mounts(exec_profile.capabilities):
                cmd += handed_file(_sec_host, _sec_dst, identity, data_fds, perms="0400")
        except BaseException:
            for fd in data_fds:
                os.close(fd)
            pins.close()
            raise

        # Same reason as the sibling backend: a fresh tmpfs over /tmp hides the
        # workspace when it lives there, which is where pytest puts every
        # `tmp_path`, and bwrap then fails with `Can't chdir to /tmp/…`. The
        # sandbox looks broken when it is only mounted in the wrong order.
        if not str(ws.resolve()).startswith("/tmp/"):
            cmd += ["--tmpfs", "/tmp"]
        # Minimal /dev so common tools (pytest's stdout capture, shells
        # redirecting to /dev/null, anything that opens /dev/urandom for
        # entropy) work inside the sandbox. ``--dev`` creates a fresh
        # tmpfs at /dev populated with /dev/null, /dev/zero,
        # /dev/full, /dev/random, /dev/urandom, /dev/tty plus the
        # symlinks for stdin/stdout/stderr — strictly the unprivileged
        # device set, no host hardware exposed. Made by hand for a nobody
        # workload, which --dev cannot map (dev_mount).
        cmd += dev_mount(identity)
        # A PID namespace of its own, as TL2 and naZelo Critical's backends
        # already had (_PID_NAMESPACE). Sharing the host's, the workload saw
        # every process of its user on the host and could signal them —
        # naZelo itself when run as that user — and a timeout killed bwrap and
        # its child but not what the workload had started in the background.
        # Nothing relied on sharing it: the spawn supervisor runs inside, next
        # to the workload (the pid it records is now the namespace's); the
        # filter, the anchor and recover reach the sandbox by the anchor's pid;
        # the state file and the metrics poller keep bwrap's host pid. The
        # exit status still comes back through bwrap, 128+N for a signal.
        cmd += list(_PID_NAMESPACE)
        # Caller-supplied extra read-only bind-mounts. Typical use:
        # a Python interpreter prefix outside the default
        # /usr / /lib / /usr/local list — e.g. devcontainer Python
        # at /usr/local/python/<ver> or workspace .venv. Non-
        # existent paths are skipped silently to keep the profile
        # robust across hosts.
        for extra in extra_binds:
            if extra.exists():
                cmd += ["--ro-bind", str(extra), str(extra)]
        # Capability-gated network isolation: include --unshare-net only
        # when "egress" is NOT in capabilities (default deny). When egress IS
        # granted the workload joins the anchor's namespace instead (below):
        # --unshare-net there would hand it a fresh empty namespace and undo
        # the join.
        if network_isolated:
            cmd += ["--unshare-net"]

        # Wrap the workload in the USER_NOTIF supervisor when observing spawns:
        # python3 <module> <denials> -- <workload>. The supervisor installs the
        # filter on the workload and records each blocked spawn to the bound file.
        # Inside the launch gate, not around it: the gate's shell polls with
        # `sleep`, a spawn of naZelo's own. Under the supervisor it was refused
        # (the shell said "Cannot fork" and exited 2, so the workload never ran)
        # and recorded among the workload's spawns. The gate execs the
        # supervisor once it opens, so every spawn of the workload is still
        # under it, and nothing of the gate's is.
        inner = tokenized
        if observe_spawn:
            inner = ["python3", _SPAWN_MODULE_IN, _SPAWN_DENIALS_IN, "--"] + inner

        # Controlled launcher: when egress is granted, keep the workload
        # paused behind a launch gate until the eBPF filter is attached so
        # it cannot perform any network I/O in the pre-filter window.  The
        # gate's private dir is bind-mounted read-only so the sentinel is
        # reachable even without a workspace read capability.
        gate: Optional[_NetworkLaunchGate] = None
        if not network_isolated and self._egress_controller is not None:
            # Spawn-free where spawning is forbidden: bwrap's no-spawn program
            # holds the gate's shell too, which could not start its `sleep`.
            gate = _NetworkLaunchGate(inner, identity,
                                      spawn_free=no_spawn(exec_profile.capabilities))
            cmd += ["--ro-bind", str(gate.mount_path), str(gate.mount_path)]
            # /etc/hosts comes from the gate, not from the anchor: it carries
            # the manifest's names mapped to the addresses the filter allows,
            # so the workload resolves them without a DNS query.
            cmd += ["--ro-bind", str(gate.hosts_path), "/etc/hosts"]
            inner = gate.command

        # Outermost, so the doors listen before anything of the workload runs.
        doors: Optional[ServiceDoors] = None
        if door_ports:
            # As root, not in the state directory (root's, 0700): the workload
            # is another user, who must reach the doors to knock on them.
            doors = ServiceDoors(door_ports, base_dir=self._state_dir if identity is None
                                 else handed_base(identity))
            open_to_workload(doors.mount_path, identity)
            cmd += handed_file(relay_module_path(), RELAY_IN_SANDBOX, identity, data_fds)
            cmd += ["--ro-bind", str(doors.mount_path), DOORS_IN_SANDBOX]
            inner = door_wrapped(inner, door_ports)

        cmd += [
            "--die-with-parent",
            "--chdir", cwd,
            "--",
        ] + inner

        timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        raw = request.command
        command_str = raw if isinstance(raw, str) else " ".join(raw)

        proc = None
        ebpf_attached = False
        exit_code = None  # set once the command returns; guards the finally seal
        reason: Optional[RunRefusal] = None  # set only when the run is refused
        anchor_name: Optional[str] = None
        anchor_pid: Optional[int] = None
        attach_error: Optional[str] = None
        teardown_failures: list[dict] = []
        # Whether bwrap starts the command at all: a launch that dies setting
        # the sandbox up is refused with bwrap's reason, not an exit 1.
        launcher = LauncherStatus()
        try:
            if doors is not None:
                doors.open()
            # An egress-granted workload runs in an anchor's network namespace,
            # never the host's: that is what gives the filter a subject. The
            # anchor is created BEFORE the workload so the namespace exists to
            # join, and torn down after it, so detach still has one to work in.
            if not network_isolated and self._egress_controller is not None:
                anchor_name, anchor_pid = start_network_anchor(
                    sandbox_id, connected=True,
                )
                cmd = with_anchor_resolver_files(
                    cmd, anchor_name, identity=identity,
                    stage_dir=gate.mount_path if gate is not None else None)
                cmd = anchor_confined_argv(anchor_pid, cmd)
                # L7 in-sandbox: interpose the stream proxy on the anchor's host
                # IP BEFORE the workload starts, so the bypass-lock rules and the
                # hosts mapping used at attach point at the proxy, not the target.
                if self._l7_policy:
                    self._l7_start(anchor_name)

            cmd = insert_before_command(cmd, launcher.options())
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                # The workload's output is untrusted bytes, and it need not be
                # UTF-8: a compiler echoing a byte-order mark from a source file
                # is enough. Strict decoding raised inside the drainer thread,
                # which then stopped reading its pipe, so a workload with more to
                # say blocked until the timeout and its own result was lost.
                errors="replace",
                env=env,
                # The granted paths' descriptors, which bwrap mounts from, the
                # secrets it copies in as data, and, as root, the program that
                # blocks nested user namespaces (launch_fds).
                pass_fds=seccomp_pass_fds + pins.fds() + tuple(data_fds)
                + launch_fds(cmd) + launcher.fds(),
            )
            launcher.started()
            release_launch_fds(launch_fds(cmd))
            # bwrap has read the program by now; the parent's copy is no longer
            # needed (the child kept its own inherited fd).
            if seccomp_fd is not None:
                os.close(seccomp_fd)
                seccomp_fd = None

            # Attach eBPF egress filter while the launch gate still holds the
            # workload paused, then release the gate — the command starts only
            # after the filter is live. The filter is attached to the ANCHOR's
            # namespace (not the child's pid): the child is reaped long before
            # teardown, whereas the anchor lives until we remove it.
            if not network_isolated and self._egress_controller is not None:
                try:
                    self._egress_controller.attach(
                        sandbox_id, exec_profile.capabilities, netns_pid=anchor_pid,
                        # Bypass lock: under L7 the ONLY allowed destination is the
                        # proxy; the governed hosts are reachable only through it.
                        network_rules=(self._l7_rules if self._l7_policy
                                       else exec_profile.network_rules),
                    )
                    ebpf_attached = True
                    if gate is not None:
                        # Hand the workload the mapping the filter was built
                        # from, BEFORE releasing it — one resolution, shared,
                        # so DNS can stay closed and the two can never disagree.
                        # getattr, not a direct call: a controller that cannot
                        # report a mapping leaves the sandbox with a hosts file
                        # naming only localhost, so the manifest's names fail to
                        # resolve. That is the fail-closed direction — the
                        # workload gets less, never more, than the policy.
                        # Under L7 the hosts point at the proxy, not the targets.
                        if self._l7_policy:
                            gate.write_hosts(self._l7_hosts())
                        else:
                            report = getattr(
                                self._egress_controller, "resolved_hosts", None
                            )
                            gate.write_hosts(report(sandbox_id) if report else {})
                        gate.release()
                except RuntimeError as attach_exc:
                    # Fail closed: gate never released → workload never ran.
                    if gate is not None:
                        gate.cleanup()
                    logger.error(
                        "eBPF attach failed for sandbox %s, terminating child: %s",
                        sandbox_id,
                        attach_exc,
                    )
                    proc.kill()
                    proc.wait()
                    # sandbox.destroy is sealed by the teardown below, once it
                    # has checked nothing of the sandbox is left.
                    attach_error = f"eBPF attach failed: {attach_exc}"
                    raise RuntimeError(
                        f"eBPF egress attach failed for sandbox {sandbox_id}: "
                        f"{attach_exc}. Child terminated — fail closed."
                    ) from attach_exc

            # Update state with PID
            _write_state(
                self._state_dir,
                sandbox_id,
                {
                    "sandbox_id": sandbox_id,
                    "trust_level": 1,
                    "pid": proc.pid,
                    "status": "running",
                    "owner": exec_profile.owner,
                },
            )

            # Charge setup against the grant: cap the command timeout to the
            # token's remaining life so it cannot run past expiry, even if setup
            # (anchor start, DNS, clang, attach) already burned most of it (G25).
            timeout = max(0.0, min(timeout, token_remaining_seconds(self._token)))
            # JAQ live tick: while the workload runs, drive adaptive containment
            # (sample the enforcer's telemetry, tighten the filter on drift). Only
            # when a driver is set AND egress is governed (there is a filter to
            # reconfigure and an anchor to reconfigure it in).
            _tick = None
            if self._jaq_tick is not None and not network_isolated \
                    and self._egress_controller is not None and anchor_pid is not None:
                _tick = lambda: self._jaq_tick(  # noqa: E731
                    sandbox_id, anchor_pid, self._egress_controller)
            # reap_leftovers: what a bwrap that died early left holding the
            # output (its child, waiting forever as root) is killed, and the
            # reason it printed is read rather than lost.
            stdout, stderr, truncated = communicate_bounded(
                proc, timeout, request.max_output_bytes or _MAX_OUTPUT_BYTES,
                on_tick=_tick, reap_leftovers=True)
            exit_code = proc.returncode
            not_started = launcher.failure(exit_code, stderr, truncated)
            if not_started is not None:
                exit_code, stdout, stderr, truncated, reason = refused_run(
                    RunRefusal.SPAWN_FAILED, not_started)
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.kill()
                proc.wait()
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.TIMEOUT, f"Command timed out after {timeout}s")
        except (subprocess.SubprocessError, OSError) as exc:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait()
                except Exception:
                    pass
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.SPAWN_FAILED, str(exc))
        finally:
            pins.close()  # the run is over: its grants stop counting (_LIVE)
            launcher.close()
            for fd in data_fds:
                with contextlib.suppress(OSError):
                    os.close(fd)
            release_launch_fds(launch_fds(cmd))  # still open if it never started
            # Seal the ENFORCER-observed spawn denials the USER_NOTIF supervisor
            # recorded, as sandbox.process.blocked, so the run lifts them into
            # process.enforced as a real observation (not the workload's claim).
            if observe_spawn and spawn_denials_host is not None:
                try:
                    _denials = _read_spawn_denials(spawn_denials_host)
                    if _denials:
                        _emit_evidence(self._verifier, "sandbox.process.blocked",
                                       {"denials": _denials, "run_id": self._run_id})
                    spawn_denials_host.unlink(missing_ok=True)
                except Exception as exc:  # noqa: BLE001 — sealing must not mask the result
                    # The enforcer's own observation of blocked spawns is lost:
                    # recorded on the result, which is then not PASSED.
                    _seal_lost(self._verifier, "sandbox.process.blocked", exc)
            # Stop the L7 proxy and seal its decisions into the chain before the
            # run closes the head. Best-effort: never mask the command's result.
            if self._l7_policy:
                try:
                    self._l7_stop()
                except Exception as exc:  # noqa: BLE001 — teardown must not raise here
                    # Stopping the proxy is where its L7 decisions are sealed:
                    # a failure there loses them, and the result says so.
                    _seal_lost(self._verifier, "sandbox.l7.decisions", exc)
            if ca_bundle_host is not None:
                ca_bundle_host.unlink(missing_ok=True)
            for opcua_cert in opcua_cert_files:
                opcua_cert.unlink(missing_ok=True)
            if opcua_store is not None:
                shutil.rmtree(opcua_store, ignore_errors=True)
            if share is not None:
                shutil.rmtree(share, ignore_errors=True)
            # Close the seccomp fd if an exception fired before the post-launch
            # close (e.g. the anchor failed). Harmless if already closed.
            if seccomp_fd is not None:
                try:
                    os.close(seccomp_fd)
                except OSError:
                    pass
                seccomp_fd = None
            # Seal sandbox.exec BEFORE the network teardown, so the signed
            # chain's order matches causality (create → grant → exec → blocked →
            # revoke → destroy) instead of reading as if the command ran after
            # the filter was revoked. Best-effort: a seal failure must never mask
            # the run nor skip the teardown below. Guarded by exit_code — if the
            # command never returned a result, there is no exec to seal.
            try:
                if exit_code is not None:
                    _emit_evidence(
                        self._verifier,
                        "sandbox.exec",
                        {
                            "command": command_str,
                            "exit_code": exit_code,
                            "sandbox_id": sandbox_id,
                            "pid": proc.pid if proc is not None else None,
                            "backend_name": self.backend_name,
                        },
                    )
            except Exception as exc:  # noqa: BLE001 — teardown must still run
                # Not only logged: the run's result says sandbox.exec is not
                # in the chain, and is not PASSED.
                _seal_lost(self._verifier, "sandbox.exec", exc)

            # Detach through the ANCHOR's pid, not the child's: by now
            # communicate()/kill() has reaped the child, so /proc/<child>/ns/net
            # is gone and every nsenter'd teardown command would fail — silently,
            # leaving the filter installed. The anchor is still alive here.
            # Removing the anchor destroys its namespace, and the kernel takes
            # every qdisc and filter in it along. Each removal is checked: what
            # would not go is recorded for `nazelo recover`, and the run does
            # not claim a destroyed sandbox.
            detach = None
            if ebpf_attached and self._egress_controller is not None:
                def detach(sid=sandbox_id, pid=anchor_pid):
                    self._egress_controller.detach(sid, netns_pid=pid)
            teardown_failures = _verified_teardown(
                self._verifier, self._state_dir, sandbox_id, trust_level=1,
                run_id=self._run_id, anchors=[(anchor_name, anchor_pid)],
                filter_attached=ebpf_attached, detach=detach)
            if attach_error is not None and not teardown_failures:
                _emit_evidence(
                    self._verifier,
                    "sandbox.destroy",
                    {"sandbox_id": sandbox_id, "exit_code": -1, "error": attach_error},
                )
                _remove_state(self._state_dir, sandbox_id)
            if gate is not None:
                gate.cleanup()
            if doors is not None:
                doors.close()

        # 6. Evidence: sandbox.destroy (Comment 1)
        if teardown_failures:
            return _degraded_result(
                command_str, stdout, stderr, self.backend_name, truncated,
                "teardown incomplete: " + ", ".join(
                    f"{f['resource']} ({f['reason']})" for f in teardown_failures)
                + "; recorded for `nazelo recover`")

        _emit_evidence(
            self._verifier,
            "sandbox.destroy",
            {"sandbox_id": sandbox_id, "exit_code": exit_code},
        )

        # 7. Clean up state
        _remove_state(self._state_dir, sandbox_id)

        # 8. Result
        return ExecutionResult(
            command=command_str,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            backend_name=self.backend_name,
            verification_status=_final_verification_status(request, exit_code),
            truncated=truncated,
            reason=reason,
        )


# ---------------------------------------------------------------------------
# TrustLevel2Backend — unshare (Linux namespaces + optional cgroups)
# ---------------------------------------------------------------------------


class TrustLevel2Backend:
    """Execution backend with namespace isolation via ``unshare``.

    Provides PID, network, and mount namespace isolation, under a cgroup v2
    subtree with CPU and memory limits. A host that cannot install the limits
    refuses the run, and :meth:`is_available` says so beforehand.
    """

    backend_name: str = "sandbox_tl2"
    capabilities: frozenset = frozenset({"isolated", "exposes_services"})

    def __init__(
        self,
        workspace_path: Optional[Path] = None,
        *,
        token=None,
        profile: Optional[SandboxProfile] = None,
        egress_controller: Optional[EbpfEgressController] = None,
        evidence_recorder: Optional[EvidenceRecorder] = None,
        run_id: Optional[str] = None,
        state_dir: str = DEFAULT_STATE_DIR,
        cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
    ) -> None:
        self._workspace_path = (workspace_path or Path.cwd()).resolve()
        # Pin the signed trust_level to the tier this backend enforces.
        self._token, self._profile_template = _bind_and_check_profile(
            token, profile, TrustLevel.CONTAINED, self.backend_name)
        # Correlation id for the whole run, stamped into every evidence event via
        # the wrapper (ADR-0005). Caller-supplied when part of a larger run
        # (a CLI --run-id, an orchestrator, an IDE plugin); generated otherwise.
        self._run_id = run_id or uuid.uuid4().hex
        self._verifier: EvidenceRecorder = _RunStampedRecorder(
            evidence_recorder or NullEvidenceRecorder(), self._run_id
        )
        self._state_dir = _resolve_state_dir(self._workspace_path, state_dir)
        self._cgroup_prefix = cgroup_prefix
        self._egress_controller = egress_controller
        # Sandboxes whose teardown could not finish: what each still holds,
        # by sandbox_id, for recover_degraded(). Mirrored in the state file.
        self._degraded: dict[str, dict] = {}

    # -- protocol -----------------------------------------------------------

    def is_available(self) -> bool:
        """``True`` when :meth:`probe` passes: execute() can run here.

        TL2 builds an explicitly restricted mount namespace with bubblewrap
        (mount only the granted workspace/paths, controlled /tmp, host FS
        hidden) and adds a PID namespace and cgroup limits on top. The limits
        are not optional — execute() refuses without them — so neither are
        they here: bwrap alone said "available" on every host that then
        refused the run.
        """
        return self.probe().ok

    def probe(self) -> Probe:
        """:func:`probe_tl2` for this backend's cgroup prefix and its profile's
        limits: ``Probe(ok, reason)``."""
        return probe_tl2(
            cgroup_prefix=self._cgroup_prefix,
            memory_max_bytes=self._profile_template.memory_max_bytes,
            cpu_millicores=self._profile_template.cpu_millicores,
        )

    @_seal_checked
    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        """Execute *request* inside a namespace sandbox."""
        # Verify the externally-supplied token (signature + expiry)
        if not verify_token(self._token):
            raise ValueError(
                "Capability token is invalid or expired — refusing to execute"
            )

        # Token lifecycle: the grant must outlast the command it authorises.
        # Compute the effective timeout up front and refuse *before* writing
        # state, starting processes, creating VMs, or attaching eBPF filters
        # when the token would expire first — a command must not outlive its
        # capability (mirrors the nazelo-critical backends).
        effective_timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        if not token_covers_duration(self._token, effective_timeout):
            raise ValueError(
                "Capability token will expire before the command's timeout "
                "elapses — refusing to execute (re-issue with a longer TTL)"
            )

        # Derive a per-execution sandbox_id (transient process metadata)
        exec_profile = new_execution_profile(self._profile_template)
        sandbox_id = exec_profile.sandbox_id

        # Determine network isolation from capabilities
        network_isolated = "egress" not in exec_profile.capabilities

        # Fail-closed preflight for egress
        if not network_isolated and self._egress_controller is None:
            raise RuntimeError(
                f"Sandbox {sandbox_id} requests 'egress' capability but no "
                f"EbpfEgressController is configured. Refusing to execute "
                f"with unfiltered host networking — fail closed."
            )

        # Service doors, as in TL1: refused before any state exists.
        door_ports = doors_for(
            request, exec_profile.capabilities,
            no_spawn=no_spawn(exec_profile.capabilities),
        )

        # Enforce filesystem capability scope (returns resolved path sets).
        # The bubblewrap mount namespace built below mounts ONLY these paths,
        # so explicit fs:read:/path and fs:write:/path grants are now
        # honored (no longer rejected) and everything else stays hidden.
        can_read_ws, can_write_ws, allowed_read, allowed_write = _check_fs_access(
            exec_profile.capabilities, request, self._workspace_path
        )

        # Validate caller-supplied extra bind-mounts against the signed read
        # scope — fail closed if an entry lacks a covering fs:read grant.
        extra_binds = _validate_extra_bind_paths(
            exec_profile.extra_bind_paths, allowed_read
        )

        # Who the workload is when this process is root, as in TL1: another
        # user, in a user namespace of its own (workload_identity).
        identity = workload_identity()

        # Fail closed when bwrap is unavailable — never run unconfined while
        # advertising sandbox_tl2 isolation.
        # The probe also reads first whether the host forbids the user
        # namespace the workload runs in (user_namespace_refusal): refused
        # here, before the run's evidence, state, cgroup or anchor exist.
        usable, why = fs_launcher_status()
        if not usable:
            raise RuntimeError(
                f"TrustLevel2Backend requires 'bwrap' (bubblewrap) to build a "
                f"restricted mount namespace. {why.rstrip('.')}. Refusing to execute "
                f"without filesystem confinement."
            )

        # Evidence: sandbox.create
        _emit_evidence(
            self._verifier,
            "sandbox.create",
            {
                "sandbox_id": sandbox_id,
                "trust_level": 2,
                "owner": exec_profile.owner,
                "capabilities": sorted(exec_profile.capabilities),
                "network_isolated": network_isolated,
                "nested_userns": nested_userns(exec_profile.capabilities),
            },
        )

        # State file
        _write_state(
            self._state_dir,
            sandbox_id,
            {
                "sandbox_id": sandbox_id,
                "trust_level": 2,
                "pid": None,
                "status": "running",
                "owner": exec_profile.owner,
            },
        )

        # TL2's promise is resource limits: refuse rather than run without
        # them. A created directory proves nothing; the limits are read back.
        cgroup_path, unlimited = setup_limited_cgroup(
            self._cgroup_prefix, sandbox_id,
            memory_max_bytes=exec_profile.memory_max_bytes,
            cpu_millicores=exec_profile.cpu_millicores,
        )
        if unlimited is not None:
            why = (f"TL2 runs under CPU and memory limits, and none could be "
                   f"installed here: {unlimited}. Nothing ran.")
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {"sandbox_id": sandbox_id, "exit_code": -1, "error": why},
            )
            self._cleanup_cgroup(cgroup_path)
            _remove_state(self._state_dir, sandbox_id)
            return ExecutionResult(
                command=str(request.command),
                exit_code=-1,
                stdout="",
                stderr=why,
                backend_name=self.backend_name,
                verification_status=VerificationStatus.ERROR,
                verification_error=why,
                reason=RunRefusal.RESOURCE_LIMITS_UNAVAILABLE,
            )
        applied_limits = cgroup_limits(cgroup_path)  # read back, reported on the result

        # Tokenize command inside guarded section
        try:
            tokenized = _tokenize_command(request)
        except ValueError as exc:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": f"Command tokenization failed: {exc}",
                },
            )
            self._cleanup_cgroup(cgroup_path)
            _remove_state(self._state_dir, sandbox_id)
            return ExecutionResult(
                command=str(request.command),
                exit_code=-1,
                stdout="",
                stderr=f"Command tokenization failed: {exc}",
                backend_name=self.backend_name,
                # Nothing ran, so this is neither a pass nor a verification
                # failure — the setup errored. Distinct from FAILED so a caller
                # does not read "the command failed verification".
                verification_status=VerificationStatus.ERROR,
                verification_error=f"Command tokenization failed: {exc}",
                reason=RunRefusal.COMMAND_NOT_TOKENIZABLE,
            )

        cwd = str(request.cwd) if request.cwd else str(self._workspace_path)
        env = build_sandbox_env(
            request, env_allow=parse_env_allow(exec_profile.capabilities))

        # Controlled launcher: when egress is granted, keep the workload
        # paused behind a launch gate until the eBPF filter is attached so
        # it cannot perform any network I/O in the pre-filter window. The
        # gate's private dir must be bind-mounted into the restricted mount
        # namespace so the sentinel is reachable.
        gate: Optional[_NetworkLaunchGate] = None
        inner = tokenized
        gate_binds: tuple[Path, ...] = ()
        if not network_isolated and self._egress_controller is not None:
            gate = _NetworkLaunchGate(tokenized, identity)
            inner = gate.command
            gate_binds = (gate.mount_path,)

        doors: Optional[ServiceDoors] = None
        if door_ports:
            # As in TL1: as root, out of the state directory, open to the
            # workload's user.
            doors = ServiceDoors(door_ports, base_dir=self._state_dir if identity is None
                                 else handed_base(identity))
            open_to_workload(doors.mount_path, identity)
            inner = door_wrapped(inner, door_ports)

        # Build the bwrap-confined command: the restricted mount namespace
        # exposes ONLY the granted workspace/paths (+ /tmp, /dev, runtime
        # dirs, the gate dir); a PID namespace isolates processes. Network is
        # unshared unless egress is granted (then the eBPF filter enforces it
        # in the shared namespace).
        # Mounted from the descriptor opened without following a link.
        pins = _GrantPins(allowed_read | allowed_write, self._workspace_path,
                          rw_mounts=_rw_mounts(self._workspace_path, can_write_ws, allowed_write),
                          owner=identity.uid if identity is not None else None)
        cmd = build_fs_restricted_argv(
            inner,
            workspace_path=self._workspace_path,
            can_read_ws=can_read_ws,
            can_write_ws=can_write_ws,
            allowed_read=allowed_read,
            allowed_write=allowed_write,
            extra_ro_binds=tuple(extra_binds) + gate_binds,
            chdir=cwd,
            isolate_network=network_isolated,
            isolate_pid=True,
            pins=pins,
            system_binds=default_binds(exec_profile.capabilities),
            identity=identity,
            nested_userns=nested_userns(exec_profile.capabilities),
            scratch=scratch_bytes(exec_profile.capabilities),
        )
        if gate is not None:
            # /etc/hosts comes from the gate, not from the anchor: it carries
            # the manifest's names mapped to the addresses the filter allows,
            # so the workload resolves them without a DNS query. Inserted after
            # the bwrap token (insert_after_bwrap), which as root follows the
            # setpriv that sets the workload's identity.
            cmd = insert_after_bwrap(cmd, ["--ro-bind", str(gate.hosts_path), "/etc/hosts"])
        data_fds: list[int] = []
        if doors is not None:
            # After the bwrap token, for the same reason as /etc/hosts above;
            # the relay handed over as data as root (handed_file).
            cmd = insert_after_bwrap(
                cmd, handed_file(relay_module_path(), RELAY_IN_SANDBOX, identity, data_fds)
                + ["--ro-bind", str(doors.mount_path), DOORS_IN_SANDBOX])

        timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        raw = request.command
        command_str = raw if isinstance(raw, str) else " ".join(raw)

        proc = None
        ebpf_attached = False
        exit_code = None  # set once the command returns; guards the finally seal
        reason: Optional[RunRefusal] = None  # set only when the run is refused
        anchor_name: Optional[str] = None
        anchor_pid: Optional[int] = None
        attach_error: Optional[str] = None
        emptied = False
        teardown_failures: list[dict] = []
        # As in TL1: a launch that never started the command says why.
        launcher = LauncherStatus()
        try:
            if doors is not None:
                doors.open()
            # Same contract as TL1: egress means a namespace of our own, never
            # the host's, so the filter governs this sandbox and not the
            # machine. The anchor is created first (there must be a namespace
            # to join) and removed last (detach needs it alive).
            if not network_isolated and self._egress_controller is not None:
                anchor_name, anchor_pid = start_network_anchor(
                    sandbox_id, connected=True,
                )
                cmd = with_anchor_resolver_files(
                    cmd, anchor_name, identity=identity,
                    stage_dir=gate.mount_path if gate is not None else None)
                cmd = anchor_confined_argv(anchor_pid, cmd)

            cmd = insert_before_command(cmd, launcher.options())
            # Launched INSIDE the cgroup: the child joins it before exec, so the
            # workload and anything it forks at once never run unlimited. A
            # failed join raises here, before any of its code runs.
            proc = launch_in_cgroup(
                cmd,
                cgroup_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                # The workload's output is untrusted bytes, and it need not be
                # UTF-8: a compiler echoing a byte-order mark from a source file
                # is enough. Strict decoding raised inside the drainer thread,
                # which then stopped reading its pipe, so a workload with more to
                # say blocked until the timeout and its own result was lost.
                errors="replace",
                env=env,
                # The granted paths', which bwrap mounts from, and the files it
                # copies in as data.
                pass_fds=pins.fds() + tuple(data_fds) + launcher.fds(),
            )
            launcher.started()
            for fd in data_fds:  # bwrap reads them at start; the child kept its own
                os.close(fd)
            data_fds.clear()

            # Attach eBPF egress filter while the launch gate holds the
            # workload paused, then release it — the command starts only
            # after the filter is live.
            if not network_isolated and self._egress_controller is not None:
                try:
                    self._egress_controller.attach(
                        sandbox_id, exec_profile.capabilities, netns_pid=anchor_pid,
                        network_rules=exec_profile.network_rules,
                    )
                    ebpf_attached = True
                    if gate is not None:
                        # Hand the workload the mapping the filter was built
                        # from, BEFORE releasing it — one resolution, shared,
                        # so DNS can stay closed and the two can never disagree.
                        # getattr, not a direct call: a controller that cannot
                        # report a mapping leaves the sandbox with a hosts file
                        # naming only localhost, so the manifest's names fail to
                        # resolve. That is the fail-closed direction — the
                        # workload gets less, never more, than the policy.
                        report = getattr(
                            self._egress_controller, "resolved_hosts", None
                        )
                        gate.write_hosts(report(sandbox_id) if report else {})
                        gate.release()
                except RuntimeError as attach_exc:
                    # Fail closed: gate never released → workload never ran.
                    if gate is not None:
                        gate.cleanup()
                    logger.error(
                        "eBPF attach failed for sandbox %s, terminating child: %s",
                        sandbox_id,
                        attach_exc,
                    )
                    proc.kill()
                    proc.wait()
                    # sandbox.destroy is sealed by the teardown below, once it
                    # has SEEN the cgroup empty — not before, and not at all
                    # when processes survive.
                    attach_error = f"eBPF attach failed: {attach_exc}"
                    raise RuntimeError(
                        f"eBPF egress attach failed for sandbox {sandbox_id}: "
                        f"{attach_exc}. Child terminated — fail closed."
                    ) from attach_exc

            # Update state with PID
            _write_state(
                self._state_dir,
                sandbox_id,
                {
                    "sandbox_id": sandbox_id,
                    "trust_level": 2,
                    "pid": proc.pid,
                    "status": "running",
                    "owner": exec_profile.owner,
                },
            )

            # Charge setup against the grant: cap the command timeout to the
            # token's remaining life so it cannot run past expiry, even if setup
            # (anchor start, DNS, clang, attach) already burned most of it (G25).
            timeout = max(0.0, min(timeout, token_remaining_seconds(self._token)))
            stdout, stderr, truncated = communicate_bounded(
                proc, timeout, request.max_output_bytes or _MAX_OUTPUT_BYTES,
                reap_leftovers=True)
            exit_code = proc.returncode
            not_started = launcher.failure(exit_code, stderr, truncated)
            if not_started is not None:
                exit_code, stdout, stderr, truncated, reason = refused_run(
                    RunRefusal.SPAWN_FAILED, not_started)
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.kill()
                proc.wait()
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.TIMEOUT, f"Command timed out after {timeout}s")
        except (subprocess.SubprocessError, OSError) as exc:
            # The child must die before the finally block detaches its egress
            # filter, or it outlives this call with its enforcement removed.
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait()
                except Exception:
                    pass
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.SPAWN_FAILED, str(exc))
        finally:
            pins.close()  # the run is over: its grants stop counting (_LIVE)
            launcher.close()
            for fd in data_fds:  # still open only when the launch failed
                with contextlib.suppress(OSError):
                    os.close(fd)
            release_launch_fds(launch_fds(cmd))  # still open if it never started
            # Seal sandbox.exec BEFORE the network teardown so the chain's order
            # matches causality (create → grant → exec → blocked → revoke →
            # destroy). Best-effort: never mask the run nor skip the teardown.
            try:
                if exit_code is not None:
                    _emit_evidence(
                        self._verifier,
                        "sandbox.exec",
                        {
                            "command": command_str,
                            "exit_code": exit_code,
                            "sandbox_id": sandbox_id,
                            "pid": proc.pid if proc is not None else None,
                            "backend_name": self.backend_name,
                        },
                    )
            except Exception as exc:  # noqa: BLE001 — teardown must still run
                # Not only logged: the run's result says sandbox.exec is not
                # in the chain, and is not PASSED.
                _seal_lost(self._verifier, "sandbox.exec", exc)

            # Nothing of the workload may outlive its filter. The child is
            # reaped, but what it forked is in the cgroup, not under its pid:
            # all of it is killed, and the filter and the namespace go only
            # once the cgroup is SEEN empty. Otherwise both stay — a survivor
            # keeps its filtered network rather than an unfiltered one — and
            # the degraded teardown is sealed, logged and kept in the state
            # file: the sandbox is not destroyed, and nothing says it is.
            # The ceilings' counters first: read once the cgroup is gone, an
            # OOM-killed subprocess (a compiler's `as`) would look like a
            # plain failure of the command that ran it.
            limit_events = cgroup_events(cgroup_path)
            emptied = kill_cgroup(cgroup_path, timeout=5.0)
            held = {
                "cgroup_path": cgroup_path, "anchor_name": anchor_name,
                "anchor_pid": anchor_pid, "filter_attached": ebpf_attached,
                "pid": proc.pid if proc is not None else None,
                "owner": exec_profile.owner,
            }
            if emptied:
                # Nothing runs any more: the filter, the namespace and the
                # cgroup go, each checked gone. What would not go is recorded
                # for `nazelo recover`, and the run claims no destroyed sandbox.
                detach = None
                if ebpf_attached and self._egress_controller is not None:
                    def detach(sid=sandbox_id, pid=anchor_pid):
                        self._egress_controller.detach(sid, netns_pid=pid)
                teardown_failures = _verified_teardown(
                    self._verifier, self._state_dir, sandbox_id, trust_level=2,
                    run_id=self._run_id, cgroup_path=cgroup_path,
                    anchors=[(anchor_name, anchor_pid)],
                    filter_attached=ebpf_attached, detach=detach)
                if attach_error is not None and not teardown_failures:
                    _emit_evidence(
                        self._verifier,
                        "sandbox.destroy",
                        {"sandbox_id": sandbox_id, "exit_code": -1,
                         "error": attach_error},
                    )
                    _remove_state(self._state_dir, sandbox_id)
            else:
                self._retain_degraded(sandbox_id, held)
            if gate is not None:
                gate.cleanup()
            if doors is not None:
                doors.close()

        if not emptied:
            # Whatever the command returned, the run did not end: part of it
            # may still be running. No sandbox.destroy, no success.
            return _degraded_result(
                command_str, stdout, stderr, self.backend_name, truncated,
                f"teardown degraded: processes may survive in {cgroup_path}; "
                f"the sandbox is kept (state 'teardown_degraded') until "
                f"recover_degraded() empties it")
        if teardown_failures:
            return _degraded_result(
                command_str, stdout, stderr, self.backend_name, truncated,
                "teardown incomplete: " + ", ".join(
                    f"{f['resource']} ({f['reason']})" for f in teardown_failures)
                + "; recorded for `nazelo recover`")

        # 7. Evidence: sandbox.destroy (Comment 1)
        _emit_evidence(
            self._verifier,
            "sandbox.destroy",
            {"sandbox_id": sandbox_id, "exit_code": exit_code},
        )

        # 9. Remove state
        _remove_state(self._state_dir, sandbox_id)

        # 10. Result
        return ExecutionResult(
            command=command_str,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            backend_name=self.backend_name,
            verification_status=_final_verification_status(request, exit_code),
            truncated=truncated,
            reason=reason,
            runtime_config=({"limits": applied_limits,
                             **({"limit_events": limit_events} if limit_events else {})}
                            if applied_limits else None),
        )

    # -- degraded teardown ----------------------------------------------------

    def _retain_degraded(self, sandbox_id: str, held: dict) -> None:
        """Keep a sandbox whose cgroup could not be emptied, filter and all."""
        logger.error(
            "sandbox %s: processes may survive in %s; its egress filter and "
            "network namespace are left in place", sandbox_id, held["cgroup_path"])
        self._degraded[sandbox_id] = held
        # Enough for a fresh process to finish the teardown, and to check each
        # resource is still the one recorded before it acts on it.
        _write_state(self._state_dir, sandbox_id, {
            "sandbox_id": sandbox_id, "trust_level": 2, "run_id": self._run_id,
            "status": TEARDOWN_DEGRADED, **held,
            "cgroup": cgroup_record(held["cgroup_path"]),
            "anchors": [r for r in (anchor_record(held["anchor_name"],
                                                  held["anchor_pid"]),) if r],
            "containers": [],
        })
        _emit_evidence(self._verifier, "sandbox.teardown.degraded", {
            "sandbox_id": sandbox_id,
            "reason": "workload_survivors",
            "detail": ("the cgroup could not be emptied: the egress filter "
                       "and the network namespace were left in place"),
            "filter_left": bool(held["filter_attached"]),
            "anchor_left": held["anchor_name"],
            "cgroup_left": str(held["cgroup_path"]),
        })

    def degraded(self) -> list[str]:
        """The sandboxes this backend left with a teardown still to finish."""
        return sorted(self._degraded)

    def recover_degraded(self, timeout: float = 5.0) -> dict[str, bool]:
        """Retry the teardown of every sandbox left degraded, *timeout* each.

        Those this instance ran, and those another instance left in the same
        state directory — a process since stopped included. All go through
        :func:`recover_from_state`, which removes each resource only while it
        is the one recorded and checks it is gone; for its own, this instance
        first detaches the filter, so the drops it counted are sealed. A
        sandbox with nothing left has its ``sandbox.destroy`` sealed under its
        own run (``exit_code`` -1, ``recovered``); one with a process still in
        its cgroup, or a resource that would not go, stays degraded, the
        reason in its state file. Returns ``{sandbox_id: recovered}``.
        """
        outcome: dict[str, bool] = {}
        for state in degraded_teardowns(self._state_dir):
            sandbox_id = state.get("sandbox_id")
            if not isinstance(sandbox_id, str):
                continue
            held = self._degraded.get(sandbox_id)
            detach = None
            if held is not None and held["filter_attached"] \
                    and self._egress_controller is not None:
                def detach(sid=sandbox_id, pid=held["anchor_pid"]):
                    self._egress_controller.detach(sid, netns_pid=pid)
            done = recover_from_state(self._state_dir, sandbox_id, timeout=timeout,
                                      before_release=detach)
            outcome[sandbox_id] = done["recovered"]
            if done["recovered"]:
                self._degraded.pop(sandbox_id, None)
                _emit_evidence(self._verifier, "sandbox.destroy", {
                    "sandbox_id": sandbox_id, "exit_code": -1, "recovered": True,
                    **({"run_id": done["run_id"]} if done["run_id"] else {}),
                })
        return outcome

    # -- cgroup helpers -----------------------------------------------------

    def _setup_cgroup(self, sandbox_id: str) -> Optional[Path]:
        """Create a cgroup v2 subtree for *sandbox_id* (best-effort).

        Delegates to the module-level :func:`setup_cgroup`, passing the
        backend's configured ``_cgroup_prefix``. Returns the cgroup path
        if created, ``None`` otherwise.
        """
        return setup_cgroup(self._cgroup_prefix, sandbox_id)

    @staticmethod
    def _attach_to_cgroup(cgroup_path: Path, pid: int) -> None:
        """Write *pid* into ``cgroup.procs`` to apply resource limits.

        Delegates to the module-level :func:`attach_to_cgroup`.
        """
        attach_to_cgroup(cgroup_path, pid)

    @staticmethod
    def _cleanup_cgroup(cgroup_path: Optional[Path]) -> None:
        """Remove the cgroup subtree if it was created.

        Delegates to the module-level :func:`cleanup_cgroup`.
        """
        cleanup_cgroup(cgroup_path)


# ---------------------------------------------------------------------------
# Shared cgroup device helpers
# ---------------------------------------------------------------------------


def _deny_real_serial_devices(cgroup_path: Optional[Path]) -> None:
    """Deny access to physical serial devices via cgroup v2 device controller.

    This is a **defence-in-depth** layer: the agent is already confined to a
    virtual PTY symlink, but the cgroup ``devices.deny`` rule makes it
    kernel-enforced — even if the agent resolves the symlink, the kernel
    blocks ``open()`` on the real character device.

    Denied device majors:
    - ``c 4:*``   — ttyS* (on-board RS-232 / 16550 UARTs)
    - ``c 188:*`` — ttyUSB* (USB-to-serial adapters, e.g. FTDI / CP210x)

    If *cgroup_path* is ``None`` (no cgroup available), logs a debug message
    and returns — the virtual PTY pair still provides isolation, just without
    the kernel-level deny.
    """
    if cgroup_path is None:
        logger.debug(
            "No cgroup path available — skipping serial device deny "
            "(PTY pair still provides virtual-only access)."
        )
        return

    deny_file = cgroup_path / "devices.deny"
    for entry in ("c 4:* rwm", "c 188:* rwm"):
        try:
            deny_file.write_text(entry, encoding="utf-8")
        except OSError as exc:
            logger.warning(
                "Failed to write '%s' to %s: %s — "
                "serial device deny not enforced for this entry.",
                entry,
                deny_file,
                exc,
            )


# ---------------------------------------------------------------------------
# TL3 availability, measured — runsc on this host
# ---------------------------------------------------------------------------

#: What every TL3 sandbox reads of the host, read-only: its programs and
#: libraries. A rootfs stub is made for each, then each is bound over it.
#: ``/usr/libexec`` and the include directories are a compiler's: without
#: them gcc finds no ``cc1`` (nor gfortran its ``f951``) and no header, so
#: compiling a source at TL3 failed where TL2, which binds all of ``/usr``,
#: did not.
_RUNSC_HOST_DIRS = (
    "/bin", "/usr/bin", "/usr/lib", "/lib", "/lib64",
    "/usr/lib64", "/usr/libexec", "/usr/include",
    "/usr/local/bin", "/usr/local/lib", "/usr/local/include",
    "/etc/alternatives",
)

#: The namespaces of every TL3 sandbox. No network namespace is listed: runsc
#: then gives the sandbox none (``--network=none``) or the one it starts in.
_RUNSC_NAMESPACES = ({"type": "pid"}, {"type": "mount"}, {"type": "ipc"}, {"type": "uts"})


def _runsc_rootfs(rootfs_dir: str, *, system_binds: bool = True) -> list:
    """Make *rootfs_dir*'s stubs, and return the mounts every TL3 sandbox
    starts from: its own ``/proc``, a private ``/tmp`` and ``/dev``, and the
    host's :data:`_RUNSC_HOST_DIRS` read-only — or, *system_binds* ``False``
    (:data:`NO_DEFAULT_BINDS`), none of them, and :func:`_root_links` made in
    the rootfs instead."""
    os.makedirs(os.path.join(rootfs_dir, "dev"), exist_ok=True)
    mounts = [
        {"destination": "/proc", "type": "proc", "source": "proc"},
        {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs"},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"},
    ]
    if not system_binds:
        for path, target in _root_links():
            os.symlink(target, os.path.join(rootfs_dir, path.lstrip("/")))
        return mounts
    for host_dir in _RUNSC_HOST_DIRS:
        if os.path.isdir(host_dir):
            os.makedirs(os.path.join(rootfs_dir, host_dir.lstrip("/")), exist_ok=True)
    return mounts


#: What the in-sandbox supervisor of a scratch job keeps at TL3, and only
#: inside gVisor's own user namespace (they are the sentry's to grant, not the
#: host's): to start the job as nobody, to kill what it left, and to read and
#: copy out what it wrote. The job itself holds none.
SCRATCH_SUPERVISOR_CAPS = ("CAP_SETUID", "CAP_SETGID", "CAP_KILL", "CAP_DAC_OVERRIDE")


def _with_runsc_scratch(mounts: list, rootfs_dir: str, size: int) -> list:
    """*mounts* with the size-bounded scratch tmpfs (:data:`SCRATCH_MOUNT`),
    and ``/tmp`` and ``/dev`` closed to writers other than root: a scratch job
    runs as nobody and writes the scratch only, as Landlock makes it at TL2."""
    os.makedirs(os.path.join(rootfs_dir, SCRATCH_MOUNT.lstrip("/")), exist_ok=True)
    out = []
    for m in mounts:
        if m.get("type") == "tmpfs" and m["destination"] in ("/tmp", "/dev"):
            m = {**m, "options": ["mode=0755"]}
        out.append(m)
    out.append({"destination": SCRATCH_MOUNT, "type": "tmpfs", "source": "tmpfs",
                "options": [f"size={size}", "mode=1777"]})
    return out


def _runsc_host_env() -> dict[str, str]:
    """The environment runsc itself runs in on the host: what it needs to find
    its binaries and its temporary and runtime directories, and nothing else
    of this process's (no signing key, no credential)."""
    return {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "XDG_RUNTIME_DIR", "LANG")
            if k in os.environ}


def _runsc_host_mounts(*, system_binds: bool = True) -> list:
    if not system_binds:
        return []
    return [{"destination": d, "type": "bind", "source": d, "options": ["rbind", "ro"]}
            for d in _RUNSC_HOST_DIRS if os.path.isdir(d)]


def _runsc_argv(runsc: str, runsc_root: str, bundle_dir: str, container_id: str, *,
                network_isolated: bool, host_uds: bool, log_fd: int,
                ignore_cgroups: bool = False) -> list:
    """The one command line every TL3 run — and the probe — starts runsc with.

    *log_fd* is runsc's own log: a file with no path (:func:`_runsc_log`),
    passed to runsc by descriptor. What runsc says there, the workload cannot
    have written — its output goes to runsc's stdout and stderr, and no path,
    not even a workspace mounted writable, leads to the log.

    *ignore_cgroups*: naZelo has made the sandbox's cgroup itself and starts
    runsc inside it (see ``execute``), so runsc must not try to make one of
    its own. runsc release-20261221 began doing so for a spec that names
    resources, and refused every limited rootless run ("cannot set up cgroup
    for root: … cgroup.subtree_control: permission denied")."""
    return [
        runsc,
        "--root", runsc_root,
        f"--log-fd={log_fd}",
        "--rootless",
        *(["--ignore-cgroups"] if ignore_cgroups else []),
        # Network mode must be explicit when --rootless is set: runsc rejects
        # the default sandbox-network because it would require a network
        # namespace it can't create without root. ``--network=none`` matches
        # the OCI-config intent (no network namespace listed) for sandboxes
        # whose profile doesn't grant ``egress``. ``host`` is reserved for the
        # privileged path with an attached EbpfEgressController (requires
        # CAP_BPF + CAP_PERFMON on the container). "host" is the namespace
        # runsc is started in, which for egress is the sandbox's own anchor,
        # never the machine's.
        "--network=none" if network_isolated else "--network=host",
        *(["--host-uds=open"] if host_uds else []),
        "run",
        "--bundle", bundle_dir,
        container_id,
    ]


#: What runsc says when the user namespace ``--rootless`` runs in cannot be
#: made: it re-executes itself into one, and that step is what fails. Measured
#: on Ubuntu 24.04: "Error executing inside namespace: re-executing self:
#: fork/exec /proc/self/exe: permission denied".
_RUNSC_USERNS_FAILURE = ("re-executing self", "executing inside namespace")

#: The AppArmor profile naZelo ships for runsc, and the path it names.
_APPARMOR_PROFILE = "apparmor/runsc"
_APPARMOR_PROFILE_PATH = "/usr/local/lib/gvisor/runsc"


def _read_first_line(path: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return f.readline().strip()
    except OSError:
        return None


def _apparmor_label() -> Optional[str]:
    """The AppArmor label this process runs under (``unconfined``,
    ``docker-default (enforce)``…), or ``None`` without AppArmor."""
    for path in ("/proc/self/attr/apparmor/current", "/proc/self/attr/current"):
        label = _read_first_line(path)
        if label:
            return label
    return None


def _runsc_log():
    """A file for runsc's own log that no path names (``O_TMPFILE``, or
    unlinked at once): nothing in a sandbox can reach it, whatever is mounted."""
    return tempfile.TemporaryFile()


def _read_runsc_log(log) -> str:
    """What runsc wrote to *log* (:func:`_runsc_log`), or ``""``."""
    try:
        log.seek(0)
        return log.read().decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def _runsc_said(line: str) -> str:
    """The message of one runsc log line — JSON (``{"msg": …}``) or text."""
    try:
        record = json.loads(line)
    except ValueError:
        return line.strip()
    return str(record.get("msg", line)).strip() if isinstance(record, dict) else line.strip()


def _runsc_cannot_start(said_by_runsc: str) -> Optional[str]:
    """Why runsc could not make the user namespace its sandbox runs in, and
    what would let it — or ``None`` when *said_by_runsc* holds no such failure.

    *said_by_runsc* must be what runsc itself said — its log
    (:func:`_runsc_argv`), not the stderr it shares with the workload: a
    command that prints runsc's words and fails would otherwise have its own
    result replaced by a refusal.

    Only a failure at that step is classified, and AppArmor is named only
    when it is the cause: the restriction on (``kernel.apparmor_restrict_
    unprivileged_userns = 1``) and the kernel's answer ``permission denied``.
    A user-namespace limit, a disabled clone, a seccomp filter answer
    otherwise, and get their own fix.
    """
    said = next((_runsc_said(line) for line in reversed(said_by_runsc.splitlines())
                 if any(m in line.lower() for m in _RUNSC_USERNS_FAILURE)), None)
    if said is None:
        return None
    lowered = said.lower()
    runsc = shutil.which("runsc")
    where = os.path.realpath(runsc) if runsc else _APPARMOR_PROFILE_PATH
    label = _apparmor_label()
    confined = label is not None and not label.startswith("unconfined")
    restricted = _read_first_line(
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1"

    if "permission denied" in lowered and restricted and not confined:
        return (
            f"gVisor (TL3) cannot start here: AppArmor restricts unprivileged "
            f"user namespaces (kernel.apparmor_restrict_unprivileged_userns = 1, "
            f"the default from Ubuntu 24.04), and runsc --rootless runs in one "
            f"(runsc: {said}). Load the AppArmor profile naZelo ships for "
            f"runsc, which exempts that one binary, {where}, and nothing else: "
            f"`nazelo apparmor-profile | sudo tee /etc/apparmor.d/runsc >/dev/null"
            f" && sudo apparmor_parser -r /etc/apparmor.d/runsc`. Do not set "
            f"kernel.apparmor_restrict_unprivileged_userns=0 instead: that lifts "
            f"the restriction for every program on the machine.")
    if "permission denied" in lowered and confined:
        return (
            f"gVisor (TL3) cannot start here: this process runs under the "
            f"AppArmor profile {label!r}, which refuses the user namespace "
            f"runsc --rootless runs in (runsc: {said}). That profile must allow "
            f"`userns,`, and `mount,` and `pivot_root,` for runsc's own "
            f"namespace. In a container, run it under a copy of Docker's default "
            f"profile with those rules added, loaded on the host under a name of "
            f"its own and named with `--security-opt apparmor=<that name>`.")
    if "no space left on device" in lowered:
        return (
            f"gVisor (TL3) cannot start here: no user namespace is left to "
            f"make (runsc: {said}). Raise user.max_user_namespaces "
            f"(/proc/sys/user/max_user_namespaces), which is 0 or used up.")
    if "operation not permitted" in lowered:
        if _read_first_line("/proc/sys/kernel/unprivileged_userns_clone") == "0":
            fix = ("kernel.unprivileged_userns_clone is 0: unprivileged user "
                   "namespaces are disabled on this host")
        else:
            fix = ("a seccomp filter or the container refuses the system calls "
                   "(clone with CLONE_NEWUSER, mount, pivot_root); Docker's "
                   "default seccomp profile reserves them for CAP_SYS_ADMIN: give "
                   "the container a seccomp profile that allows them "
                   "(`--security-opt seccomp=<profile.json>`)")
        return (f"gVisor (TL3) cannot start here: runsc --rootless could not "
                f"make its user namespace (runsc: {said}): {fix}.")
    return (f"gVisor (TL3) cannot start here: runsc --rootless could not make "
            f"the user namespace it runs in (runsc: {said}).")


#: The only characters a path may hold to be written into a profile as itself.
#: In a profile's attachment a path is a pattern (AARE): ``*``, ``?``, ``[]``,
#: ``{}``, ``^``, ``\`` — even quoted — make it match other files, and ``,``,
#: ``#``, a space or a line break end or break the rule. Such a path is refused,
#: never escaped: a partial escape is worse than a refusal.
_LITERAL_PROFILE_PATH = re.compile(r"/[A-Za-z0-9._+\-/]+")


class ProfilePathRefused(ValueError):
    """A runsc path that cannot be written into an AppArmor profile as itself."""


def _literal_profile_path(given: str) -> str:
    """*given*, links resolved, when it is an executable regular file whose
    path a profile can name literally; :class:`ProfilePathRefused` otherwise."""
    if not os.path.isabs(given):
        raise ProfilePathRefused(f"the runsc path must be absolute, not {given!r}")
    path = os.path.realpath(given)          # AppArmor attaches after links
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise ProfilePathRefused(f"{path!r} is not an executable file")
    if _LITERAL_PROFILE_PATH.fullmatch(path) is None:
        raise ProfilePathRefused(
            f"{path!r} cannot be named in an AppArmor profile as itself: in a "
            f"profile a path is a pattern, and only letters, digits and . _ + - / "
            f"are matched literally. Install runsc at such a path (gVisor's "
            f"release unpacks to {_APPARMOR_PROFILE_PATH}).")
    return path


def apparmor_profile(runsc_path: Optional[str] = None) -> str:
    """The AppArmor profile that lets runsc, and only runsc, make the user
    namespace ``--rootless`` needs where AppArmor restricts them (Ubuntu
    24.04 and later).

    It names *runsc_path*, or the ``runsc`` on PATH — links resolved in both
    cases, as AppArmor attaches a profile to the file executed. The path must
    be an executable file whose name a profile can hold literally; any other
    raises :class:`ProfilePathRefused` (see :data:`_LITERAL_PROFILE_PATH`).
    """
    from importlib.resources import files

    if runsc_path is None:
        runsc_path = shutil.which("runsc")
        if runsc_path is None:
            raise ProfilePathRefused(
                "runsc is not on PATH: install gVisor, or name its runsc with --runsc")
    path = _literal_profile_path(runsc_path)
    text = files("nazelo").joinpath(_APPARMOR_PROFILE).read_text(encoding="utf-8")
    return text.replace(f"profile runsc {_APPARMOR_PROFILE_PATH} ",
                        f"profile runsc {path} ")


#: The runsc trials that passed, by (caller identity, runsc's resolved path,
#: cgroup prefix). As for bwrap, only a pass is kept.
_RUNSC_WORKS: set = set()


def probe_tl3(
    *, cgroup_prefix: str = DEFAULT_CGROUP_PREFIX, memory_max_bytes: int = 0,
    cpu_millicores: int = 0, refresh: bool = False,
) -> Probe:
    """Can :class:`GVisorExecutionBackend` run here? ``Probe(ok, reason)``.

    Answered by starting a sandbox: ``runsc --rootless run`` on a bundle of
    the same shape a TL3 run builds — the same flags, the same read-only host
    directories — whose workload only prints a marker. ``which runsc`` cannot
    see what refuses it: AppArmor's restriction on user namespaces (Ubuntu
    24.04 by default), a container's AppArmor or seccomp policy, a used-up
    namespace limit. When one does, the reason says which, and what fixes it
    (:func:`_runsc_cannot_start`). A profile that names resource limits also
    needs :func:`probe_cgroup_limits`.

    Passes are cached for the same process and identity, failures are not;
    ``refresh=True`` measures again. It says what holds now.
    """
    if platform.system() != "Linux":
        return Probe(False, "TL3 needs Linux")
    runsc = shutil.which("runsc")
    if runsc is None:
        return Probe(False, "runsc (gVisor) is not installed or not on PATH")
    key = (_caller_identity(), os.path.realpath(runsc), cgroup_prefix)
    if refresh or key not in _RUNSC_WORKS:
        tried = _runsc_trial(runsc, cgroup_prefix)
        if not tried.ok:
            _RUNSC_WORKS.discard(key)
            return tried
        _RUNSC_WORKS.add(key)
    if memory_max_bytes > 0 or cpu_millicores > 0:
        return probe_cgroup_limits(
            cgroup_prefix=cgroup_prefix, memory_max_bytes=memory_max_bytes,
            cpu_millicores=cpu_millicores, refresh=refresh,
        )
    return Probe(True)


def _runsc_trial(runsc: str, cgroup_prefix: str) -> Probe:
    """One trial sandbox, started and removed; uncached."""
    import fcntl  # POSIX only, as runsc is

    work = tempfile.mkdtemp(prefix=f"{cgroup_prefix}-gvisor-probe-")
    runsc_root = os.path.join(work, "root")
    bundle_dir = os.path.join(work, "bundle")
    container_id = f"{cgroup_prefix}-probe-{uuid.uuid4().hex[:16]}"
    stack = contextlib.ExitStack()
    try:
        os.makedirs(runsc_root)
        rootfs_dir = os.path.join(bundle_dir, "rootfs")
        mounts = _runsc_rootfs(rootfs_dir) + _runsc_host_mounts()
        config = {
            "ociVersion": "1.0.2",
            "process": {
                "terminal": False,
                "user": {"uid": 0, "gid": 0},
                "args": ["/bin/sh", "-c", f"echo {_SPAWN_OK}"],
                "env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
                "cwd": "/",
                "noNewPrivileges": True,
            },
            "root": {"path": "rootfs", "readonly": True},
            "mounts": mounts,
            "linux": {"namespaces": [dict(n) for n in _RUNSC_NAMESPACES]},
        }
        with open(os.path.join(bundle_dir, "config.json"), "w", encoding="utf-8") as f:
            json.dump(config, f)
        log = stack.enter_context(_runsc_log())
        # Out of the way of the descriptors the probe child gets (0-4), and
        # handed to it as fd 5.
        high = fcntl.fcntl(log.fileno(), fcntl.F_DUPFD_CLOEXEC, 100)
        stack.callback(os.close, high)
        argv = _runsc_argv(runsc, runsc_root, bundle_dir, container_id,
                           network_isolated=True, host_uds=False, log_fd=5)
        try:
            done = _spawn_probe(argv, env=build_sandbox_env(ExecutionRequest(command=["true"])),
                                extra_fds={5: high})
        except OSError as exc:
            return Probe(False, f"runsc could not be started: {exc}")
        if not done.stopped:
            return Probe(False, f"runsc pid {done.pid} could not be confirmed stopped "
                                f"after a trial sandbox")
        if done.timed_out:
            _spawn_and_wait([runsc, "--root", runsc_root, "delete", "--force", container_id])
            return Probe(False, f"runsc did not finish a trial sandbox within "
                                f"{_FS_PROBE_TIMEOUT_S:.0f}s")
        if _SPAWN_OK in done.stdout.split() and done.rc in (0, None):
            return Probe(True)
        # The trial's workload is fixed and says nothing of runsc's: its
        # stderr may stand in for a log runsc did not get to write.
        why = (_runsc_cannot_start(_read_runsc_log(log))
               or _runsc_cannot_start(done.stderr))
        if why is not None:
            return Probe(False, why)
        last = done.stderr.splitlines()[-1] if done.stderr else f"exit {done.rc}"
        return Probe(False, f"runsc could not run a trial sandbox here: {last}")
    finally:
        stack.close()
        _release_runsc_root(runsc_root)
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# GVisorExecutionBackend — runsc (Trust Level 3)
# ---------------------------------------------------------------------------


class GVisorExecutionBackend:
    """Execution backend with gVisor user-space kernel isolation via ``runsc``.

    Fails closed when ``runsc`` is not available — never executes
    unconfined while advertising ``sandbox_tl3``.
    """

    backend_name: str = "sandbox_tl3"
    capabilities: frozenset = frozenset({"isolated", "exposes_services"})

    def __init__(
        self,
        workspace_path: Optional[Path] = None,
        *,
        token=None,
        profile: Optional[SandboxProfile] = None,
        egress_controller: Optional[EbpfEgressController] = None,
        evidence_recorder: Optional[EvidenceRecorder] = None,
        run_id: Optional[str] = None,
        state_dir: str = DEFAULT_STATE_DIR,
        cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
    ) -> None:
        self._workspace_path = (workspace_path or Path.cwd()).resolve()
        # Pin the signed trust_level to the tier this backend enforces.
        self._token, self._profile_template = _bind_and_check_profile(
            token, profile, TrustLevel.ISOLATED, self.backend_name)
        # Correlation id for the whole run, stamped into every evidence event via
        # the wrapper (ADR-0005). Caller-supplied when part of a larger run
        # (a CLI --run-id, an orchestrator, an IDE plugin); generated otherwise.
        self._run_id = run_id or uuid.uuid4().hex
        self._verifier: EvidenceRecorder = _RunStampedRecorder(
            evidence_recorder or NullEvidenceRecorder(), self._run_id
        )
        self._state_dir = _resolve_state_dir(self._workspace_path, state_dir)
        self._cgroup_prefix = cgroup_prefix
        self._egress_controller = egress_controller

    # -- protocol -----------------------------------------------------------

    def is_available(self) -> bool:
        """``True`` when :meth:`probe` passes: runsc starts a sandbox here and,
        for a profile that names resource limits, the cgroup that holds them
        can be made. ``which runsc`` alone said "available" on every Ubuntu
        24.04 host, where AppArmor then refused each run."""
        return self.probe().ok

    def probe(self) -> Probe:
        """:func:`probe_tl3` for this backend's cgroup prefix and its profile's
        limits: ``Probe(ok, reason)``."""
        return probe_tl3(
            cgroup_prefix=self._cgroup_prefix,
            memory_max_bytes=self._profile_template.memory_max_bytes,
            cpu_millicores=self._profile_template.cpu_millicores,
        )

    @_seal_checked
    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        """Execute *request* inside a gVisor sandbox.

        Raises ``RuntimeError`` if ``runsc`` is not available — never
        falls back to unsandboxed execution.
        """
        # Verify the externally-supplied token (signature + expiry)
        if not verify_token(self._token):
            raise ValueError(
                "Capability token is invalid or expired — refusing to execute"
            )

        # Token lifecycle: the grant must outlast the command it authorises.
        # Compute the effective timeout up front and refuse *before* writing
        # state, starting processes, creating VMs, or attaching eBPF filters
        # when the token would expire first — a command must not outlive its
        # capability (mirrors the nazelo-critical backends).
        effective_timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        if not token_covers_duration(self._token, effective_timeout):
            raise ValueError(
                "Capability token will expire before the command's timeout "
                "elapses — refusing to execute (re-issue with a longer TTL)"
            )

        # Derive a per-execution sandbox_id (transient process metadata)
        exec_profile = new_execution_profile(self._profile_template)
        sandbox_id = exec_profile.sandbox_id

        # Determine network isolation from capabilities
        network_isolated = "egress" not in exec_profile.capabilities

        # Fail-closed preflight for egress
        if not network_isolated and self._egress_controller is None:
            raise RuntimeError(
                f"Sandbox {sandbox_id} requests 'egress' capability but no "
                f"EbpfEgressController is configured. Refusing to execute "
                f"with unfiltered host networking — fail closed."
            )

        # Service doors, as in TL1: refused before any state exists.
        door_ports = doors_for(
            request, exec_profile.capabilities,
            no_spawn=no_spawn(exec_profile.capabilities),
        )

        # Enforce filesystem capability scope (returns resolved path sets)
        can_read_ws, can_write_ws, allowed_read, allowed_write = _check_fs_access(
            exec_profile.capabilities, request, self._workspace_path
        )

        # Validate caller-supplied extra bind-mounts against the signed read
        # scope — fail closed if an entry lacks a covering fs:read grant.
        extra_binds = _validate_extra_bind_paths(
            exec_profile.extra_bind_paths, allowed_read
        )

        # Evidence: sandbox.create
        _emit_evidence(
            self._verifier,
            "sandbox.create",
            {
                "sandbox_id": sandbox_id,
                "trust_level": 3,
                "owner": exec_profile.owner,
                "capabilities": sorted(exec_profile.capabilities),
                "network_isolated": network_isolated,
            },
        )

        # State file
        _write_state(
            self._state_dir,
            sandbox_id,
            {
                "sandbox_id": sandbox_id,
                "trust_level": 3,
                "pid": None,
                "status": "running",
                "owner": exec_profile.owner,
            },
        )

        # Fail closed when runsc is unavailable
        if shutil.which("runsc") is None:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": "runsc not available",
                },
            )
            _remove_state(self._state_dir, sandbox_id)
            raise RuntimeError(
                "GVisorExecutionBackend requires 'runsc' (gVisor) but it is "
                "not installed or not on PATH. Refusing to execute unconfined "
                "while advertising sandbox_tl3 isolation."
            )

        # Tokenize command inside guarded section
        try:
            tokenized = _tokenize_command(request)
        except ValueError as exc:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": f"Command tokenization failed: {exc}",
                },
            )
            _remove_state(self._state_dir, sandbox_id)
            return ExecutionResult(
                command=str(request.command),
                exit_code=-1,
                stdout="",
                stderr=f"Command tokenization failed: {exc}",
                backend_name=self.backend_name,
                # Nothing ran, so this is neither a pass nor a verification
                # failure — the setup errored. Distinct from FAILED so a caller
                # does not read "the command failed verification".
                verification_status=VerificationStatus.ERROR,
                verification_error=f"Command tokenization failed: {exc}",
                reason=RunRefusal.COMMAND_NOT_TOKENIZABLE,
            )

        cwd = str(request.cwd) if request.cwd else str(self._workspace_path)
        env = build_sandbox_env(
            request, env_allow=parse_env_allow(exec_profile.capabilities))
        timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        cmd = request.command
        command_str = cmd if isinstance(cmd, str) else " ".join(cmd)

        # Validate that the command executable can be resolved before
        # building the OCI bundle.  We check the host PATH since the
        # rootfs will bind-mount host runtime directories read-only.
        cmd_binary = tokenized[0] if tokenized else ""
        if cmd_binary and not os.path.isabs(cmd_binary):
            resolved = shutil.which(cmd_binary)
            if resolved is None:
                _emit_evidence(
                    self._verifier,
                    "sandbox.destroy",
                    {
                        "sandbox_id": sandbox_id,
                        "exit_code": -1,
                        "error": f"Command '{cmd_binary}' not found on host",
                    },
                )
                _remove_state(self._state_dir, sandbox_id)
                raise RuntimeError(
                    f"GVisorExecutionBackend: command '{cmd_binary}' cannot "
                    f"be resolved on the host and will not be available "
                    f"inside the sandbox. Refusing to launch."
                )

        # Controlled launcher: when egress is granted, keep the workload
        # paused behind a launch gate until the eBPF filter is attached so
        # it cannot perform any network I/O in the pre-filter window.  The
        # gate's private dir is bind-mounted into the sandbox below so the
        # sentinel is reachable even without a workspace read capability.
        gate: Optional[_NetworkLaunchGate] = None
        inner = tokenized
        if not network_isolated and self._egress_controller is not None:
            gate = _NetworkLaunchGate(tokenized)
            inner = gate.command

        doors: Optional[ServiceDoors] = None
        if door_ports:
            doors = ServiceDoors(door_ports, base_dir=self._state_dir)
            inner = door_wrapped(inner, door_ports)

        # Build minimal OCI bundle with a runnable rootfs.
        # Bind-mount essential host runtime directories read-only so
        # that command binaries and shared libraries are available.
        bundle_dir = tempfile.mkdtemp(prefix=f"{self._cgroup_prefix}-gvisor-{sandbox_id}-")
        rootfs_dir = os.path.join(bundle_dir, "rootfs")
        os.makedirs(rootfs_dir, exist_ok=True)

        # The rootfs stubs and the base mounts every TL3 sandbox — and the
        # probe — starts from; the host runtime dirs are bound last, below.
        system_binds = default_binds(exec_profile.capabilities)
        oci_mounts = _runsc_rootfs(rootfs_dir, system_binds=system_binds)
        scratch = scratch_bytes(exec_profile.capabilities)
        if scratch is not None:
            oci_mounts = _with_runsc_scratch(oci_mounts, rootfs_dir, scratch)
        # Mount workspace read-write or read-only based on fs capabilities
        if can_write_ws:
            oci_mounts.append({
                "destination": str(self._workspace_path),
                "type": "bind",
                "source": str(self._workspace_path),
                "options": ["rbind", "rw"],
            })
        elif can_read_ws:
            oci_mounts.append({
                "destination": str(self._workspace_path),
                "type": "bind",
                "source": str(self._workspace_path),
                "options": ["rbind", "ro"],
            })

        # Explicit path grants beyond the workspace (rw first, then ro). Like
        # TL1, these were resolved by _check_fs_access and MUST be mounted, or
        # an authorized fs:read/fs:write path is validated and then silently
        # inaccessible. Each needs a rootfs stub (dir or file) + an OCI bind.
        ws = self._workspace_path
        # runsc mounts by name (it opens no descriptor of another process's):
        # each grant is pinned, its path checked unswappable by another user,
        # and verified to lead still to what was pinned just before runsc
        # starts (_GrantPins.verify, below).
        pins = _GrantPins((allowed_read or set()) | (allowed_write or set()), ws,
                          by_descriptor=False,
                          rw_mounts=_rw_mounts(ws, can_write_ws, allowed_write))

        def _stub_and_mount(path: Path, mode: str) -> None:
            if path == ws or not pins.pinned(path):
                return
            stub = os.path.join(rootfs_dir, str(path).lstrip("/"))
            if pins.is_dir(path):
                os.makedirs(stub, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(stub), exist_ok=True)
                if not os.path.exists(stub):
                    open(stub, "a", encoding="utf-8").close()
            oci_mounts.append({
                "destination": str(path),
                "type": "bind",
                "source": pins.source(path),
                "options": ["rbind", mode],
            })

        for p in sorted(allowed_write or set()):
            _stub_and_mount(p, "rw")
        for p in sorted(allowed_read or set()):
            if p not in (allowed_write or set()):
                _stub_and_mount(p, "ro")

        # Caller-supplied extra read-only bind-mounts — same
        # semantics as the TL1 backend's `extra_bind_paths`
        # injection above. Both the rootfs stub and the OCI mount
        # entry need to be created.
        for extra in extra_binds:
            if not extra.is_dir():
                continue
            stub = os.path.join(rootfs_dir, str(extra).lstrip("/"))
            os.makedirs(stub, exist_ok=True)
            oci_mounts.append({
                "destination": str(extra),
                "type": "bind",
                "source": str(extra),
                "options": ["rbind", "ro"],
            })

        # Launch-gate private dir — rootfs stub + read-only OCI bind so the
        # gated workload can poll the release sentinel regardless of which
        # fs capabilities (if any) mount the workspace.
        if gate is not None:
            gate_stub = os.path.join(rootfs_dir, str(gate.mount_path).lstrip("/"))
            os.makedirs(gate_stub, exist_ok=True)
            oci_mounts.append({
                "destination": str(gate.mount_path),
                "type": "bind",
                "source": str(gate.mount_path),
                "options": ["rbind", "ro"],
            })
            # The manifest's names, mapped to the addresses the filter allows:
            # the same /etc/hosts TL1 and TL2 hand their workload, so DNS can
            # stay closed. Written before the gate is released.
            hosts_stub = os.path.join(rootfs_dir, "etc", "hosts")
            os.makedirs(os.path.dirname(hosts_stub), exist_ok=True)
            Path(hosts_stub).touch()
            oci_mounts.append({
                "destination": "/etc/hosts",
                "type": "bind",
                "source": str(gate.hosts_path),
                "options": ["bind", "ro"],
            })

        # Service doors: the relay file and the doors directory, each with its
        # rootfs stub. runsc reaches the host's sockets only with --host-uds.
        if doors is not None:
            relay_stub = os.path.join(rootfs_dir, RELAY_IN_SANDBOX.lstrip("/"))
            os.makedirs(os.path.dirname(relay_stub), exist_ok=True)
            Path(relay_stub).touch()
            os.makedirs(os.path.join(rootfs_dir, DOORS_IN_SANDBOX.lstrip("/")), exist_ok=True)
            oci_mounts.append({
                "destination": RELAY_IN_SANDBOX, "type": "bind",
                "source": str(relay_module_path()), "options": ["bind", "ro"],
            })
            oci_mounts.append({
                "destination": DOORS_IN_SANDBOX, "type": "bind",
                "source": str(doors.mount_path), "options": ["rbind", "ro"],
            })

        oci_mounts.extend(_runsc_host_mounts(system_binds=system_binds))

        oci_config = {
            "ociVersion": "1.0.2",
            "process": {
                "terminal": False,
                "user": {"uid": 0, "gid": 0},
                "args": inner,
                "env": [f"{k}={v}" for k, v in env.items()],
                "cwd": cwd,
                "noNewPrivileges": True,
            },
            "root": {
                "path": "rootfs",
                "readonly": True,
            },
            "mounts": oci_mounts,
            "linux": {
                "namespaces": [dict(n) for n in _RUNSC_NAMESPACES],
            },
        }
        if scratch is not None:
            # The supervisor that runs a scratch job separates privileges
            # inside the sandbox (gVisor has no Landlock): it keeps these and
            # starts the job as nobody, without any.
            oci_config["process"]["capabilities"] = {
                k: list(SCRATCH_SUPERVISOR_CAPS)
                for k in ("bounding", "effective", "permitted")}

        # Resource ceilings, when the profile names any. runsc reads
        # ``linux.resources`` from this spec — ``--ignore-cgroups`` exists as
        # the opt-out, which is what says it reads them — and applies the
        # memory figure to the sandbox as a whole.
        #
        # Omitted entirely when the profile names none, because an empty
        # ``resources`` block is not the same as no block to every runtime, and
        # TL3 ran without one for every caller that exists today.
        #
        # The period is the cgroup v2 default and the quota follows from the
        # millicores, so a caller never writes a quota/period pair.
        resources: dict = {}
        if exec_profile.memory_max_bytes > 0:
            resources["memory"] = {"limit": exec_profile.memory_max_bytes}
        if exec_profile.cpu_millicores > 0:
            period = 100_000
            resources["cpu"] = {
                "period": period,
                "quota": max(1_000, exec_profile.cpu_millicores * period // 1000),
            }
        if resources:
            oci_config["linux"]["resources"] = resources

        # Omit network namespace so runsc defaults to no-network
        # (network namespace is NOT listed above)

        config_path = os.path.join(bundle_dir, "config.json")
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(oci_config, f)

        container_id = f"{self._cgroup_prefix}-{sandbox_id}"
        # In --rootless mode runsc cannot write state under
        # /var/run/runsc (the default), so we redirect ``--root`` to
        # a user-writable directory under the same state_dir naZelo
        # already owns. The directory is created if missing.
        # One runsc state root PER SANDBOX, not one shared by the workspace.
        #
        # For `--network=none` gVisor keeps a `null-netns` sentinel in this
        # directory and binds a fresh network namespace onto it. Run with
        # privilege it leaves that file behind, owned by root, mode 444, and
        # STILL MOUNTED — and every later unprivileged run that shares the
        # directory is then refused. The error names a file descriptor and
        # neither the sentinel nor the identity that left it, so nobody finds
        # it: "cannot create gofer process: error setting namespace of type
        # network and path /proc/self/fd/39: operation not permitted".
        #
        # That became the ordinary outcome when a resource ceiling started
        # needing the privilege to create a cgroup: the normal way to use a
        # ceiling is a privileged run, and one of those used to poison the
        # workspace for everyone else, permanently and in silence.
        #
        # Per sandbox, nothing is shared, and what gVisor leaves goes with the
        # run that made it.
        runsc_root = os.path.join(self._state_dir, "runsc", sandbox_id)
        os.makedirs(runsc_root, exist_ok=True)
        # What a killed run left, before this one adds to it.
        _sweep_abandoned_runsc_roots(self._state_dir, sandbox_id)
        # runsc's own log, which no path names: whether runsc could not start
        # is read there, never in the stderr the workload shares.
        runsc_log = _runsc_log()
        # Resolved here, on the host's PATH: Popen would otherwise look runsc
        # up on the PATH of `env`, which is the workload's (a job's fixed
        # PATH=/usr/bin:/bin hides a /usr/local/bin/runsc).
        cmd = _runsc_argv(shutil.which("runsc") or "runsc", runsc_root, bundle_dir, container_id,
                          network_isolated=network_isolated, host_uds=doors is not None,
                          log_fd=runsc_log.fileno(),
                          # naZelo makes the cgroup below whenever limits are asked.
                          ignore_cgroups=(exec_profile.memory_max_bytes > 0
                                          or exec_profile.cpu_millicores > 0))

        # Resource ceilings, when the profile names any.
        #
        # **The OCI spec is not enough.** `linux.resources` is written above and
        # runsc reads it, but it enforces a memory figure through a cgroup, and
        # under `--rootless` it cannot create one — so the limit is accepted and
        # applies to nothing. Measured: a workload touched 300 MiB under a
        # 128 MiB spec limit and exited 0. This runsc has no `--total-memory`
        # either, so there is no cgroup-free ceiling to ask for.
        #
        # So naZelo creates the cgroup itself, the same way TL2 does — written
        # and then READ BACK — and starts runsc inside it. The ceiling then
        # covers the sentry and everything the workload forks. A ceiling that
        # cannot be installed is a refusal, never a run that quietly had none:
        # "it ran" and "it ran inside the limit you asked for" must not be the
        # same outcome.
        cgroup_path: Optional[Path] = None
        applied_limits: Optional[dict[str, int]] = None
        if exec_profile.memory_max_bytes > 0 or exec_profile.cpu_millicores > 0:
            cgroup_path, unlimited = setup_limited_cgroup(
                self._cgroup_prefix, sandbox_id,
                memory_max_bytes=exec_profile.memory_max_bytes,
                cpu_millicores=exec_profile.cpu_millicores,
            )
            if unlimited is not None or cgroup_path is None:
                why = (f"This profile asks for resource limits and none could "
                       f"be installed here: {unlimited}. Nothing ran.")
                _emit_evidence(
                    self._verifier, "sandbox.destroy",
                    {"sandbox_id": sandbox_id, "exit_code": -1, "error": why},
                )
                cleanup_cgroup(cgroup_path)
                if gate is not None:
                    gate.cleanup()
                if doors is not None:
                    doors.close()
                runsc_log.close()
                shutil.rmtree(bundle_dir, ignore_errors=True)
                _release_runsc_root(runsc_root)
                _remove_state(self._state_dir, sandbox_id)
                return ExecutionResult(
                    command=str(request.command),
                    exit_code=-1,
                    stdout="",
                    stderr=why,
                    backend_name=self.backend_name,
                    verification_status=VerificationStatus.ERROR,
                    verification_error=why,
                    reason=RunRefusal.RESOURCE_LIMITS_UNAVAILABLE,
                )
            applied_limits = cgroup_limits(cgroup_path)  # read back, reported on the result

        proc = None
        ebpf_attached = False
        exit_code = None  # set once the command returns; guards the finally seal
        reason: Optional[RunRefusal] = None  # set only when the run is refused
        anchor_name: Optional[str] = None
        anchor_pid: Optional[int] = None
        attach_error: Optional[str] = None
        teardown_failures: list[dict] = []
        try:
            if doors is not None:
                doors.open()
            # Same contract as TL1 and TL2: egress means a network namespace
            # of the sandbox's own. runsc ran with --network=host in the
            # machine's namespace, so the filter was asked to attach there —
            # which the controller refuses, rightly: it would police the
            # machine, not the sandbox. A granted network was therefore either
            # unreachable or refused at start. The anchor is created first
            # (runsc joins it) and removed last (detach needs it alive).
            if not network_isolated and self._egress_controller is not None:
                anchor_name, anchor_pid = start_network_anchor(
                    sandbox_id, connected=True,
                )
                cmd = anchor_confined_argv(anchor_pid, cmd)
            # The granted paths lead still to what was pinned: runsc mounts
            # them by name, from here.
            pins.verify()
            # Inside the cgroup from before exec, so no user code runs outside
            # the ceiling; `cgroup_path is None` means none was asked for.
            proc = launch_in_cgroup(
                cmd,
                cgroup_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                # The workload's output is untrusted bytes, and it need not be
                # UTF-8: a compiler echoing a byte-order mark from a source file
                # is enough. Strict decoding raised inside the drainer thread,
                # which then stopped reading its pipe, so a workload with more to
                # say blocked until the timeout and its own result was lost.
                errors="replace",
                # runsc's own environment, the host's: the workload's reaches
                # it through the spec ("process.env"). Handing runsc the
                # workload's broke it as soon as that named a TMPDIR or HOME
                # that exists only inside the sandbox.
                env=_runsc_host_env(),
                pass_fds=(runsc_log.fileno(),),      # runsc's own log
            )

            # Attach eBPF egress filter while the launch gate holds the
            # workload paused, then release it — the command starts only
            # after the filter is live.
            if not network_isolated and self._egress_controller is not None:
                try:
                    self._egress_controller.attach(
                        sandbox_id, exec_profile.capabilities, netns_pid=anchor_pid,
                        network_rules=exec_profile.network_rules,
                    )
                    ebpf_attached = True
                    if gate is not None:
                        # Hand the workload the mapping the filter was built
                        # from, BEFORE releasing it — one resolution, shared,
                        # so DNS can stay closed and the two can never disagree.
                        # getattr, not a direct call: a controller that cannot
                        # report a mapping leaves the sandbox with a hosts file
                        # naming only localhost, so the manifest's names fail to
                        # resolve. That is the fail-closed direction — the
                        # workload gets less, never more, than the policy.
                        report = getattr(
                            self._egress_controller, "resolved_hosts", None
                        )
                        gate.write_hosts(report(sandbox_id) if report else {})
                        gate.release()
                except RuntimeError as attach_exc:
                    # Fail closed: gate never released → workload never ran.
                    if gate is not None:
                        gate.cleanup()
                    logger.error(
                        "eBPF attach failed for sandbox %s, terminating child: %s",
                        sandbox_id,
                        attach_exc,
                    )
                    proc.kill()
                    proc.wait()
                    # sandbox.destroy is sealed by the teardown below, once it
                    # has checked nothing of the sandbox is left.
                    attach_error = f"eBPF attach failed: {attach_exc}"
                    raise RuntimeError(
                        f"eBPF egress attach failed for sandbox {sandbox_id}: "
                        f"{attach_exc}. Child terminated — fail closed."
                    ) from attach_exc

            # Update state with PID
            _write_state(
                self._state_dir,
                sandbox_id,
                {
                    "sandbox_id": sandbox_id,
                    "trust_level": 3,
                    "pid": proc.pid,
                    "status": "running",
                    "owner": exec_profile.owner,
                },
            )

            # Charge setup against the grant: cap the command timeout to the
            # token's remaining life so it cannot run past expiry, even if setup
            # (anchor start, DNS, clang, attach) already burned most of it (G25).
            timeout = max(0.0, min(timeout, token_remaining_seconds(self._token)))
            stdout, stderr, truncated = communicate_bounded(
                proc, timeout, request.max_output_bytes or _MAX_OUTPUT_BYTES)
            exit_code = proc.returncode
            # runsc that could not make its user namespace ran nothing: say
            # so, and why, rather than hand back runsc's exit status as if it
            # were the command's. Read in runsc's own log: a command that
            # prints runsc's words and fails keeps its own result.
            cannot_start = (_runsc_cannot_start(_read_runsc_log(runsc_log))
                            if exit_code != 0 else None)
            if cannot_start is not None:
                exit_code, stdout, stderr, truncated, reason = refused_run(
                    RunRefusal.ISOLATION_UNAVAILABLE,
                    f"{stderr.rstrip()}\n{cannot_start}")
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.kill()
                proc.wait()
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.TIMEOUT, f"Command timed out after {timeout}s")
        except (subprocess.SubprocessError, OSError) as exc:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait()
                except Exception:
                    pass
            exit_code, stdout, stderr, truncated, reason = refused_run(
                RunRefusal.SPAWN_FAILED, str(exc))
        finally:
            pins.close()  # the run is over: its grants stop counting (_LIVE)
            # Seal sandbox.exec BEFORE the network teardown so the chain's order
            # matches causality (create → grant → exec → blocked → revoke →
            # destroy). Best-effort: never mask the run nor skip the teardown.
            try:
                if exit_code is not None:
                    _emit_evidence(
                        self._verifier,
                        "sandbox.exec",
                        {
                            "command": command_str,
                            "exit_code": exit_code,
                            "sandbox_id": sandbox_id,
                            "pid": proc.pid if proc is not None else None,
                            "backend_name": self.backend_name,
                        },
                    )
            except Exception as exc:  # noqa: BLE001 — teardown must still run
                # Not only logged: the run's result says sandbox.exec is not
                # in the chain, and is not PASSED.
                _seal_lost(self._verifier, "sandbox.exec", exc)

            # Before _verified_teardown removes the cgroup (see TL2).
            limit_events = cgroup_events(cgroup_path)

            # Detach eBPF filter — the workload is reaped by now, and the
            # anchor holds the namespace until it is removed just below.
            # Removing the anchor destroys its namespace, and the kernel takes
            # every qdisc and filter in it along. Each removal is checked: what
            # would not go is recorded for `nazelo recover`, and the run does
            # not claim a destroyed sandbox.
            detach = None
            if ebpf_attached and self._egress_controller is not None:
                def detach(sid=sandbox_id, pid=anchor_pid):
                    self._egress_controller.detach(sid, netns_pid=pid)
            teardown_failures = _verified_teardown(
                self._verifier, self._state_dir, sandbox_id, trust_level=3,
                run_id=self._run_id, cgroup_path=cgroup_path,
                anchors=[(anchor_name, anchor_pid)],
                filter_attached=ebpf_attached, detach=detach)
            if attach_error is not None and not teardown_failures:
                _emit_evidence(
                    self._verifier,
                    "sandbox.destroy",
                    {"sandbox_id": sandbox_id, "exit_code": -1, "error": attach_error},
                )
                _remove_state(self._state_dir, sandbox_id)
            if gate is not None:
                gate.cleanup()
            if doors is not None:
                doors.close()
            # Clean up OCI bundle
            runsc_log.close()
            shutil.rmtree(bundle_dir, ignore_errors=True)
            _release_runsc_root(runsc_root)

        # Evidence: sandbox.destroy
        if teardown_failures:
            return _degraded_result(
                command_str, stdout, stderr, self.backend_name, truncated,
                "teardown incomplete: " + ", ".join(
                    f"{f['resource']} ({f['reason']})" for f in teardown_failures)
                + "; recorded for `nazelo recover`")

        _emit_evidence(
            self._verifier,
            "sandbox.destroy",
            {"sandbox_id": sandbox_id, "exit_code": exit_code},
        )

        # Clean up state
        _remove_state(self._state_dir, sandbox_id)

        return ExecutionResult(
            command=command_str,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            backend_name=self.backend_name,
            verification_status=_final_verification_status(
                request, exit_code,
                command_started=reason is not RunRefusal.ISOLATION_UNAVAILABLE),
            truncated=truncated,
            reason=reason,
            runtime_config=({"limits": applied_limits,
                             **({"limit_events": limit_events} if limit_events else {})}
                            if applied_limits else None),
        )


# ---------------------------------------------------------------------------
# MicroVMExecutionBackend — Firecracker (Trust Level 4)
# ---------------------------------------------------------------------------


class MicroVMExecutionBackend:
    """Execution backend with hardware-level isolation via Firecracker microVMs.

    Fails closed when ``firecracker`` is not available or required
    environment variables are missing — never executes unconfined while
    advertising ``sandbox_tl4``.
    """

    backend_name: str = "sandbox_tl4"
    #: Service doors travel over vsock: the guest agent listens on
    #: 127.0.0.1:<port> and dials the host, which serves <vsock uds>_<port>.
    capabilities: frozenset = frozenset({"isolated", "exposes_services"})

    def __init__(
        self,
        workspace_path: Optional[Path] = None,
        *,
        token=None,
        profile: Optional[SandboxProfile] = None,
        egress_controller: Optional[EbpfEgressController] = None,
        evidence_recorder: Optional[EvidenceRecorder] = None,
        run_id: Optional[str] = None,
        state_dir: str = DEFAULT_STATE_DIR,
        cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
    ) -> None:
        self._workspace_path = (workspace_path or Path.cwd()).resolve()
        # Pin the signed trust_level to the tier this backend enforces.
        self._token, self._profile_template = _bind_and_check_profile(
            token, profile, TrustLevel.HARDENED, self.backend_name)
        # Correlation id for the whole run, stamped into every evidence event via
        # the wrapper (ADR-0005). Caller-supplied when part of a larger run
        # (a CLI --run-id, an orchestrator, an IDE plugin); generated otherwise.
        self._run_id = run_id or uuid.uuid4().hex
        self._verifier: EvidenceRecorder = _RunStampedRecorder(
            evidence_recorder or NullEvidenceRecorder(), self._run_id
        )
        self._state_dir = _resolve_state_dir(self._workspace_path, state_dir)
        self._cgroup_prefix = cgroup_prefix
        self._egress_controller = egress_controller

    # -- protocol -----------------------------------------------------------

    def is_available(self) -> bool:
        """``True`` only when EVERY prerequisite execute() needs is present
        (see :meth:`missing_prerequisites`)."""
        return not self.missing_prerequisites()

    def probe(self) -> Probe:
        """``Probe(ok, reason)``: :meth:`missing_prerequisites`, said. Without
        it `nazelo backends` printed a bare ``--`` for TL4 and no reason."""
        missing = self.missing_prerequisites()
        if not missing:
            return Probe(True, "")
        return Probe(False, "TL4 (Firecracker) cannot run here; missing: "
                     + "; ".join(missing))

    def missing_prerequisites(self) -> list:
        """Structured list of prerequisites this backend's execute() path needs
        but that are absent (empty = ready).

        ``is_available()`` used to check only ``firecracker`` on PATH while the
        real path also needs KVM, the host vsock device, readable kernel/rootfs
        images, and — when the profile grants egress — the eBPF tooling. A
        partial probe reported "usable" and the workload then died deep inside
        execute() after resources were already created."""
        if platform.system() != "Linux":
            return ["linux"]
        missing: list = []
        if shutil.which("firecracker") is None:
            missing.append("firecracker")
        if not Path("/dev/kvm").exists():
            missing.append("/dev/kvm")
        if not Path("/dev/vhost-vsock").exists():
            missing.append("/dev/vhost-vsock (host vsock)")
        # Kernel + rootfs images: must be configured AND readable.
        for env_name in ("NAZELO_FIRECRACKER_KERNEL", "NAZELO_FIRECRACKER_ROOTFS"):
            path = os.environ.get(env_name, "").strip()
            if not path:
                missing.append(f"{env_name} (unset)")
            elif not os.access(path, os.R_OK):
                missing.append(f"{env_name}={path} (missing or unreadable)")
        # eBPF tooling only when the profile actually enforces network egress.
        if "egress" in self._profile_template.capabilities:
            from nazelo.ebpf_egress import EbpfEgressController
            reason = EbpfEgressController.unavailable_reason()
            if reason is not None:
                missing.append(f"egress enforcement [{reason[0]}]: {reason[1]}")
        return missing

    @_seal_checked
    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        """Execute *request* inside a Firecracker microVM.

        Raises ``RuntimeError`` if ``firecracker`` is not available or
        required environment variables (``NAZELO_FIRECRACKER_KERNEL``,
        ``NAZELO_FIRECRACKER_ROOTFS``) are missing.
        """
        # Verify the externally-supplied token (signature + expiry)
        if not verify_token(self._token):
            raise ValueError(
                "Capability token is invalid or expired — refusing to execute"
            )

        # Token lifecycle: the grant must outlast the command it authorises.
        # Compute the effective timeout up front and refuse *before* writing
        # state, starting processes, creating VMs, or attaching eBPF filters
        # when the token would expire first — a command must not outlive its
        # capability (mirrors the nazelo-critical backends).
        effective_timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        if not token_covers_duration(self._token, effective_timeout):
            raise ValueError(
                "Capability token will expire before the command's timeout "
                "elapses — refusing to execute (re-issue with a longer TTL)"
            )

        # Derive a per-execution sandbox_id (transient process metadata)
        exec_profile = new_execution_profile(self._profile_template)
        sandbox_id = exec_profile.sandbox_id

        # Service doors, as in TL1: refused before any state exists. The relay
        # is the guest agent itself, so no spawn rule applies.
        door_ports = doors_for(request, exec_profile.capabilities)

        # Determine network isolation from capabilities
        network_isolated = "egress" not in exec_profile.capabilities

        # Fail-closed preflight for egress. This tier gives the guest NO network
        # interface — the microVM is reached over vsock and nothing else — so
        # 'egress' is a capability it cannot honour. Saying so HERE is the
        # point: the attach further down refuses too, but it blames the network
        # namespace, sending an operator after a namespace problem that does
        # not exist. And a tier that reported egress enforcement for a guest
        # with no way to send anything would be attesting work it never did.
        if not network_isolated:
            raise RuntimeError(
                f"Sandbox {sandbox_id} requests the 'egress' capability, which "
                f"{self.backend_name} cannot grant: its guest has no network "
                f"interface, only a vsock channel. Nothing can leave, so "
                f"nothing can be filtered. Use a tier that gives the sandbox a "
                f"network, or drop the capability — fail closed."
            )

        # Enforce filesystem capability scope (returns resolved path sets)
        can_read_ws, can_write_ws, allowed_read, allowed_write = _check_fs_access(
            exec_profile.capabilities, request, self._workspace_path
        )

        # TL4 fail-closed: guest-side filesystem policy enforcement is not
        # yet implemented — reject explicit path grants and write grants
        # that cannot be contractually enforced inside the microVM.
        ws_resolved = self._workspace_path.resolve()
        if allowed_read - {ws_resolved} or allowed_write:
            raise RuntimeError(
                "TL4 filesystem capability enforcement is limited; "
                "explicit path grants and write grants are refused until "
                "guest-side policy enforcement is implemented."
            )

        # Evidence: sandbox.create
        _emit_evidence(
            self._verifier,
            "sandbox.create",
            {
                "sandbox_id": sandbox_id,
                "trust_level": 4,
                "owner": exec_profile.owner,
                "capabilities": sorted(exec_profile.capabilities),
                "network_isolated": network_isolated,
            },
        )

        # State file
        _write_state(
            self._state_dir,
            sandbox_id,
            {
                "sandbox_id": sandbox_id,
                "trust_level": 4,
                "pid": None,
                "status": "running",
                "owner": exec_profile.owner,
            },
        )

        # Fail closed when firecracker is unavailable
        if shutil.which("firecracker") is None:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": "firecracker not available",
                },
            )
            _remove_state(self._state_dir, sandbox_id)
            raise RuntimeError(
                "MicroVMExecutionBackend requires 'firecracker' but it is "
                "not installed or not on PATH. Refusing to execute unconfined "
                "while advertising sandbox_tl4 isolation."
            )

        # Validate required environment variables
        kernel_path = os.environ.get("NAZELO_FIRECRACKER_KERNEL", "").strip()
        rootfs_path = os.environ.get("NAZELO_FIRECRACKER_ROOTFS", "").strip()
        if not kernel_path or not rootfs_path:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": "NAZELO_FIRECRACKER_KERNEL or NAZELO_FIRECRACKER_ROOTFS not set",
                },
            )
            _remove_state(self._state_dir, sandbox_id)
            raise RuntimeError(
                "MicroVMExecutionBackend requires NAZELO_FIRECRACKER_KERNEL and "
                "NAZELO_FIRECRACKER_ROOTFS environment variables to be set. "
                "Refusing to execute without valid VM configuration."
            )

        # Tokenize command inside guarded section
        try:
            tokenized = _tokenize_command(request)
        except ValueError as exc:
            _emit_evidence(
                self._verifier,
                "sandbox.destroy",
                {
                    "sandbox_id": sandbox_id,
                    "exit_code": -1,
                    "error": f"Command tokenization failed: {exc}",
                },
            )
            _remove_state(self._state_dir, sandbox_id)
            return ExecutionResult(
                command=str(request.command),
                exit_code=-1,
                stdout="",
                stderr=f"Command tokenization failed: {exc}",
                backend_name=self.backend_name,
                # Nothing ran, so this is neither a pass nor a verification
                # failure — the setup errored. Distinct from FAILED so a caller
                # does not read "the command failed verification".
                verification_status=VerificationStatus.ERROR,
                verification_error=f"Command tokenization failed: {exc}",
                reason=RunRefusal.COMMAND_NOT_TOKENIZABLE,
            )

        cmd = request.command
        command_str = cmd if isinstance(cmd, str) else " ".join(cmd)
        timeout = request.timeout or _DEFAULT_EXEC_TIMEOUT_S
        # Single end-to-end execution deadline: API/socket setup (VM boot, vsock
        # plumbing) AND the command must complete before the lesser of the
        # command budget and the token's remaining lifetime — a slow setup cannot
        # push work past the grant's expiry.
        exec_deadline = time.monotonic() + min(
            timeout, max(0.0, token_remaining_seconds(self._token))
        )

        # Build Firecracker VM config — inject the guest command via
        # boot_args init= contract so the rootfs init executes it.
        tmpdir = tempfile.mkdtemp(prefix=f"{self._cgroup_prefix}-microvm-{sandbox_id}-")

        # Write the command into a shell script inside tmpdir so it can be
        # referenced by the guest init process.
        guest_cmd_script = os.path.join(tmpdir, "guest_cmd.sh")
        with open(guest_cmd_script, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n")
            f.write(shlex.join(tokenized) + "\n")
        os.chmod(guest_cmd_script, 0o755)

        # The guest command rides the kernel cmdline; microvm_channel quotes
        # it and provisions the capability token the agent demands (its
        # rationale lives there, beside the code that writes it).
        # How a microVM is configured and booted lives in nazelo.microvm_channel:
        # the vsock device inside the config file rather than added afterwards,
        # root= on the cmdline, the capability token the guest agent demands, and
        # a console that goes to a file instead of a pipe that fills and freezes
        # the guest. Every one of those was a defect here, found by driving the
        # OT backend on a machine with KVM — this copy still had all of them.
        #
        # This backend gives the VM no network of its own, so it declares no
        # interfaces and adds no kernel arguments.
        vm_spec = mvm.MicroVMSpec(
            kernel_path=kernel_path,
            rootfs_path=rootfs_path,
            tmpdir=tmpdir,
            guest_command=tokenized,
        )

        proc = None
        ebpf_attached = False
        exit_code = None  # set once the command returns; guards the finally seal
        reason: Optional[RunRefusal] = None  # set only when the run is refused
        guest_truncated = False
        doors: Optional[ServiceDoors] = None
        try:
            vm = mvm.launch(vm_spec)
            proc = vm.process
            if door_ports:
                # Listening before the command is sent, at the path Firecracker
                # bridges a guest's vsock dial on port P to.
                doors = ServiceDoors(
                    door_ports,
                    socket_paths={p: Path(f"{vm.vsock_uds}_{p}") for p in door_ports},
                ).open()

            # Attach eBPF egress filter when network access is granted
            if not network_isolated and self._egress_controller is not None:
                try:
                    self._egress_controller.attach(
                        sandbox_id, exec_profile.capabilities, netns_pid=proc.pid,
                        network_rules=exec_profile.network_rules,
                    )
                    ebpf_attached = True
                except RuntimeError as attach_exc:
                    logger.error(
                        "eBPF attach failed for sandbox %s, terminating child: %s",
                        sandbox_id,
                        attach_exc,
                    )
                    proc.kill()
                    proc.wait()
                    _emit_evidence(
                        self._verifier,
                        "sandbox.destroy",
                        {
                            "sandbox_id": sandbox_id,
                            "exit_code": -1,
                            "error": f"eBPF attach failed: {attach_exc}",
                        },
                    )
                    _remove_state(self._state_dir, sandbox_id)
                    raise RuntimeError(
                        f"eBPF egress attach failed for sandbox {sandbox_id}: "
                        f"{attach_exc}. Child terminated — fail closed."
                    ) from attach_exc

            # Update state with PID
            _write_state(
                self._state_dir,
                sandbox_id,
                {
                    "sandbox_id": sandbox_id,
                    "trust_level": 4,
                    "pid": proc.pid,
                    "status": "running",
                    "owner": exec_profile.owner,
                },
            )
            # The command channel — waiting for the API socket, waiting for the
            # GUEST rather than for a socket to exist, the CONNECT bridge in the
            # host→guest direction, the token, the frame cap — is
            # nazelo.microvm_channel's, decided once for both microVM backends.
            output_cap = request.max_output_bytes or _MAX_OUTPUT_BYTES
            read_deadline = authorized_read_deadline(self._token, timeout)
            guest_result, channel_error = mvm.run_command(
                vm,
                command=tokenized,
                env=request.env or {},
                cwd=str(request.cwd) if request.cwd else "/",
                max_output_bytes=output_cap,
                read_deadline=read_deadline,
                boot_deadline=exec_deadline,
                services=door_ports,
            )

            if guest_result is not None:
                mvm.terminate(vm)
                exit_code = guest_result.get("exit_code", -1)
                stdout = guest_result.get("stdout", "")
                stderr = guest_result.get("stderr", "")
                # The guest killed the command and truncated the capture when a
                # stream crossed max_output_bytes — surface it so a consumer never
                # reads a prefix as the complete output.
                guest_truncated = bool(guest_result.get("truncated", False))
                if door_ports and not guest_result.get("doors"):
                    # An agent built before service doors ignores `services`:
                    # the command ran, and every connection to them was refused.
                    stderr = (stderr or "") + (
                        "\nnazelo: the guest agent opened no service door "
                        f"(asked for {', '.join(map(str, door_ports))}). It predates "
                        "service doors: rebuild the rootfs with "
                        "firecracker/build_alpine_rootfs.sh."
                    )
            else:
                # Fail closed, and say WHY: a bare "channel unavailable" sends an
                # operator hunting a transport problem when the cause was a VM
                # that exited, an API that refused, or a guest that never came up.
                diagnostics = mvm.diagnostic_tail(vm)
                mvm.terminate(vm)
                reason = channel_error or "the guest agent did not answer"
                _emit_evidence(
                    self._verifier,
                    "sandbox.destroy",
                    {
                        "sandbox_id": sandbox_id,
                        "exit_code": -1,
                        "error": f"Guest command channel (vsock) unavailable: {reason}",
                    },
                )
                _remove_state(self._state_dir, sandbox_id)
                raise RuntimeError(
                    f"MicroVMExecutionBackend sandbox {sandbox_id}: guest "
                    f"command channel (vsock) is unavailable — cannot execute "
                    f"'{command_str}' inside the microVM: {reason}. Fail closed."
                    f"{diagnostics}"
                )
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.kill()
                proc.wait()
            exit_code, stdout, stderr, _, reason = refused_run(
                RunRefusal.TIMEOUT, f"Command timed out after {timeout}s")
        except (subprocess.SubprocessError, OSError) as exc:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait()
                except Exception:
                    pass
            exit_code, stdout, stderr, _, reason = refused_run(
                RunRefusal.SPAWN_FAILED, str(exc))
        finally:
            if doors is not None:
                doors.close()
            # Seal sandbox.exec BEFORE the network teardown so the chain's order
            # matches causality (create → grant → exec → blocked → revoke →
            # destroy). Best-effort: never mask the run nor skip the teardown.
            try:
                if exit_code is not None:
                    _emit_evidence(
                        self._verifier,
                        "sandbox.exec",
                        {
                            "command": command_str,
                            "exit_code": exit_code,
                            "sandbox_id": sandbox_id,
                            "pid": proc.pid if proc is not None else None,
                            "backend_name": self.backend_name,
                        },
                    )
            except Exception as exc:  # noqa: BLE001 — teardown must still run
                # Not only logged: the run's result says sandbox.exec is not
                # in the chain, and is not PASSED.
                _seal_lost(self._verifier, "sandbox.exec", exc)

            # Detach eBPF filter
            if ebpf_attached and self._egress_controller is not None and proc is not None:
                self._egress_controller.detach(sandbox_id, netns_pid=proc.pid)
            # Clean up tmpdir
            shutil.rmtree(tmpdir, ignore_errors=True)

        # Evidence: sandbox.destroy
        _emit_evidence(
            self._verifier,
            "sandbox.destroy",
            {"sandbox_id": sandbox_id, "exit_code": exit_code},
        )

        # Clean up state
        _remove_state(self._state_dir, sandbox_id)

        # The ACTUAL config this VM ran — extracted, not declared. Digested
        # downstream so the attestation binds to what executed: the VMM version,
        # the image digests, the NIC, the vsock host channel and the read-only
        # rootfs. What the guest could NOT reach (no host mount, no MMDS) is
        # named too, so the config sealed matches the boundary proven.
        runtime_config = {
            "backend": self.backend_name,
            "vmm": "firecracker",
            "vmm_version": _firecracker_version(),
            "kernel_image_digest": _image_blake3(kernel_path),
            "rootfs_image_digest": _image_blake3(rootfs_path),
            "rootfs_read_only": True,
            "vcpu_count": _FIRECRACKER_VCPU_COUNT,
            "mem_size_mib": _FIRECRACKER_MEM_MIB,
            "vsock_guest_cid": 3,
            "vsock_host_port": 1024,
            # The vsock command channel authenticates the host caller with a
            # per-run capability token (provisioned on the kernel cmdline); the
            # agent fails closed without it.
            "vsock_authenticated": True,
            "network_isolated": network_isolated,
            "nic": "none" if network_isolated else "tap",
            "host_mounts": False,
            "mmds_enabled": False,
        }

        return ExecutionResult(
            command=command_str,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            truncated=guest_truncated,
            backend_name=self.backend_name,
            verification_status=_final_verification_status(request, exit_code),
            runtime_config=runtime_config,
            reason=reason,
        )
