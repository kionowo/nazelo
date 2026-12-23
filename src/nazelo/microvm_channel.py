"""Boot a Firecracker microVM and run one command in it.

Two backends do this: ``MicroVMExecutionBackend`` here and
``FirecrackerOTBackend`` in naZelo Critical. They differ in what the VM is
plugged into — the OT one builds a per-sandbox bridge, a tap and a Ghost PLC
container; this one does not — but the part that boots a microVM and speaks to
its guest agent was written twice, and the second copy drifted.

That drift was not theoretical. Driving TL4 on a machine with KVM for the first
time turned up nine defects in this exact stretch of code, and five of them were
present in BOTH copies:

* the vsock device was configured over the API *after* ``--config-file`` had
  already booted the VM, which Firecracker answers with a 400 — so the guest
  socket never appeared;
* the host then dialled ``<uds>_<port>``, which is the guest→host convention,
  while the agent binds and waits to be dialled;
* it connected the instant that socket existed, which is Firecracker being
  ready, not the guest — so it raced the boot and lost;
* the API responses were read and discarded without looking at the status, so a
  refusal looked exactly like an acceptance;
* and the console went to a pipe nobody read, so the 64 KiB buffer filled during
  kernel boot and Firecracker blocked on the write, freezing the guest mid-boot.

Two more were in the OT copy alone, both from having lost something the original
had: no ``root=`` on the kernel cmdline (panic, and ``panic=1`` reboots — an
endless loop), and no capability token, which the agent requires and without
which it "refuses all requests (fail closed)".

So this module exists to be the one place those decisions live. What a caller
supplies is what genuinely differs: the network interfaces, any extra kernel
arguments, and the machine size.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import socket as _socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

#: The port the guest agent binds inside the microVM (AF_VSOCK, CID_ANY). The
#: host asks Firecracker to bridge to it by number, so the two must agree.
GUEST_AGENT_PORT = 1024

#: The guest's context id. Fixed: the agent listens on CID_ANY and the host
#: names this when configuring the device.
GUEST_CID = 3

#: How long to wait for the guest agent to bind. This is guest BOOT time, not a
#: round trip — the system has to come up before anything can answer.
GUEST_READY_TIMEOUT_S = float(os.environ.get("NAZELO_GUEST_READY_TIMEOUT_S", "30"))

#: How long to wait for Firecracker's API socket to appear.
API_SOCKET_TIMEOUT_S = float(os.environ.get("NAZELO_FC_API_TIMEOUT_S", "10"))


@dataclass
class MicroVMSpec:
    """What to boot, and what the caller's topology adds to it."""

    kernel_path: str
    rootfs_path: str
    tmpdir: str
    #: The command the guest init will run, already tokenized.
    guest_command: list
    vcpu_count: int = 1
    mem_size_mib: int = 256
    #: Firecracker network-interface entries, e.g.
    #: ``[{"iface_id": "eth0", "host_dev_name": "tap-ot-abcd1234"}]``. Empty for
    #: a VM with no network.
    network_interfaces: tuple = ()
    #: Kernel arguments this topology needs — an ``ip=`` for a bridge that has
    #: no DHCP server, for instance.
    extra_boot_args: str = ""


@dataclass
class MicroVMHandle:
    """A booted microVM and everything stopping it must undo."""

    process: subprocess.Popen
    api_sock: str
    vsock_uds: str
    console_path: str
    stderr_path: str
    #: The per-run capability the guest agent demands; echoed in every request.
    agent_token: str
    _files: list = field(default_factory=list)

    @property
    def pid(self) -> int:
        return self.process.pid

    def alive(self) -> bool:
        return self.process.poll() is None


def build_vm_config(spec: MicroVMSpec, *, agent_token: str, vsock_uds: str) -> dict:
    """The Firecracker configuration file, complete.

    Note what is IN here rather than added afterwards: the vsock device.
    ``firecracker --config-file`` boots the microVM as soon as it has read this
    file, and Firecracker refuses device configuration once the guest is
    running — so a device added by a later API call is always too late.
    """
    boot_args = (
        # root= is not optional: without a root device the kernel panics, and
        # panic=1 turns that into an endless reboot rather than a stop, which
        # from the host looks like a VM that is running but never arrives.
        "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro "
        # The command is NOT here. It travels over vsock, where the agent
        # actually reads it. Putting it on the cmdline as well did three
        # things, all bad: the kernel splits the cmdline on whitespace and does
        # not honour quotes, so anything past a handful of words became
        # separate init variables and the guest panicked with "Too many boot
        # init vars" — which a short test command never reached; it published
        # the workload's command in the guest's own /proc/cmdline; and nothing
        # in the guest ever read it.
        #
        # The agent reads this at boot and, finding none, refuses every request.
        f"nazelo_agent_token={agent_token}"
    )
    if spec.extra_boot_args:
        boot_args += " " + spec.extra_boot_args.strip()

    config = {
        "boot-source": {
            "kernel_image_path": spec.kernel_path,
            "boot_args": boot_args,
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": spec.rootfs_path,
                "is_root_device": True,
                "is_read_only": True,
            }
        ],
        "machine-config": {
            "vcpu_count": spec.vcpu_count,
            "mem_size_mib": spec.mem_size_mib,
        },
        "vsock": {"guest_cid": GUEST_CID, "uds_path": vsock_uds},
    }
    if spec.network_interfaces:
        config["network-interfaces"] = list(spec.network_interfaces)
    return config


def launch(spec: MicroVMSpec) -> MicroVMHandle:
    """Start Firecracker on *spec*. Returns as soon as the process is up.

    The console goes to a FILE. With a pipe and no reader, the buffer fills
    during kernel boot and Firecracker blocks on the write — the guest freezes
    mid-boot, at a different line each run, while the host sees a process that
    is very much still running.
    """
    api_sock = os.path.join(spec.tmpdir, "api.sock")
    vsock_uds = os.path.join(spec.tmpdir, "vsock.sock")
    console_path = os.path.join(spec.tmpdir, "console.log")
    stderr_path = os.path.join(spec.tmpdir, "firecracker.err")

    agent_token = secrets.token_hex(32)
    config_path = os.path.join(spec.tmpdir, "vm_config.json")
    with open(config_path, "w", encoding="utf-8") as fh:
        json.dump(build_vm_config(spec, agent_token=agent_token, vsock_uds=vsock_uds), fh)

    console_file = open(console_path, "wb")
    stderr_file = open(stderr_path, "wb")
    process = subprocess.Popen(
        ["firecracker", "--api-sock", api_sock, "--config-file", config_path],
        stdout=console_file,
        stderr=stderr_file,
    )
    return MicroVMHandle(
        process=process,
        api_sock=api_sock,
        vsock_uds=vsock_uds,
        console_path=console_path,
        stderr_path=stderr_path,
        agent_token=agent_token,
        _files=[console_file, stderr_file],
    )


def wait_for_api_socket(handle: MicroVMHandle, deadline: float) -> None:
    """Wait until Firecracker's API socket exists, or the deadline passes."""
    stop = min(time.monotonic() + API_SOCKET_TIMEOUT_S, deadline)
    while not os.path.exists(handle.api_sock) and time.monotonic() < stop:
        if not handle.alive():
            return
        time.sleep(0.2)


def _connect_to_guest(handle: MicroVMHandle, deadline: float):
    """Open a bridged connection to the guest agent, waiting for it to be ready.

    Firecracker names its vsock endpoints by DIRECTION. ``<uds>_<port>`` is
    guest→host: the host listens there and the guest dials out. Our agent does
    the opposite — it binds and waits — so the host connects to the UDS itself
    and asks Firecracker to bridge, which is why ``<uds>_1024`` was never there
    to open.

    The socket existing means FIRECRACKER is ready, not the guest, so a single
    immediate attempt races the boot. Retry until the guest answers.
    """
    stop = min(time.monotonic() + GUEST_READY_TIMEOUT_S, deadline)
    last = b""
    while time.monotonic() < stop:
        if not handle.alive():
            break
        if not os.path.exists(handle.vsock_uds):
            time.sleep(0.25)
            continue
        candidate = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        candidate.settimeout(5)
        try:
            candidate.connect(handle.vsock_uds)
            candidate.sendall(f"CONNECT {GUEST_AGENT_PORT}\n".encode())
            ack = b""
            while not ack.endswith(b"\n") and len(ack) < 64:
                byte = candidate.recv(1)
                if not byte:
                    break
                ack += byte
            if ack.startswith(b"OK"):
                return candidate
            last = ack
        except OSError as exc:
            last = str(exc).encode()
        candidate.close()
        time.sleep(0.25)

    state = (
        f"exited rc={handle.process.returncode}" if not handle.alive() else "still running"
    )
    raise OSError(
        f"the guest agent never accepted a bridge to port {GUEST_AGENT_PORT} "
        f"within {GUEST_READY_TIMEOUT_S}s (last answer: "
        f"{last.decode(errors='replace').strip()!r}; firecracker {state})"
    )


def run_command(
    handle: MicroVMHandle,
    *,
    command: list,
    env: Optional[dict],
    cwd: Optional[str],
    max_output_bytes: int,
    read_deadline: float,
    boot_deadline: float,
    ca_pem: Optional[str] = None,
    services: tuple = (),
) -> tuple:
    """Run *command* in the guest. Returns ``(result, error)``.

    ``result`` is the agent's decoded answer, or ``None`` — in which case
    ``error`` says WHY in the caller's words. A bare "channel unavailable" sends
    an operator looking for a transport problem when the cause was a VM that
    exited, or an API that refused, or a guest that never came up.

    ``ca_pem`` carries the L7 proxy's interception authority when the host
    terminates TLS for this run. It travels here rather than in the disk image
    because it is issued PER RUN: the guest's filesystem is built read-only,
    before the authority exists, and an authority baked into an image would
    outlive the run that needed it. The agent installs it on a tmpfs and
    refuses the run if it cannot.
    """
    from nazelo.backends import read_vsock_response  # local: nazelo owns the framing

    wait_for_api_socket(handle, boot_deadline)

    if not os.path.exists(handle.api_sock):
        return None, (
            f"the Firecracker API socket {handle.api_sock} never appeared within "
            f"the boot window"
        )
    if not handle.alive():
        return None, (
            f"the Firecracker process exited (rc={handle.process.returncode}) "
            f"before the guest could be reached"
        )

    try:
        sock = _connect_to_guest(handle, boot_deadline)
    except OSError as exc:
        return None, f"the vsock exchange failed: {exc}"

    try:
        payload = json.dumps({
            # Compared in constant time by the agent; a mismatch is refused.
            "token": handle.agent_token,
            "command": command,
            "env": env or {},
            "cwd": cwd or "/",
            "max_output_bytes": max_output_bytes,
            # Omitted when the run does not terminate TLS: an agent that reads
            # no key installs nothing, which is the common case.
            **({"ca_pem": ca_pem} if ca_pem else {}),
            # The ports whose doors the host has opened on <vsock uds>_<port>;
            # the agent listens on them in the guest. Omitted when there are
            # none, so an agent built before doors existed reads nothing new.
            **({"services": list(services)} if services else {}),
        }).encode() + b"\n"
        sock.sendall(payload)

        # The guest caps each stream at max_output_bytes, so a frame beyond
        # 4x + 64 KiB is oversized and refused rather than trusted.
        frame_cap = max_output_bytes * 4 + 65536
        data, truncated = read_vsock_response(
            sock, frame_cap=frame_cap, read_deadline=read_deadline
        )
        if truncated:
            return None, (
                "the guest response exceeded the bounded frame cap — rejecting "
                "an oversized frame"
            )
        return json.loads(data.decode("utf-8", errors="replace")), ""
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return None, f"the vsock exchange failed: {exc}"
    finally:
        try:
            sock.close()
        except OSError:
            pass


def diagnostic_tail(handle: MicroVMHandle, limit: int = 4000) -> str:
    """The guest console and Firecracker's stderr, for an error message.

    Read from files, so nothing depends on what survived a kill. This is the
    only account of what the guest actually did, and it was already being
    collected — into a pipe nobody read.
    """
    out = ""
    for path, label in ((handle.console_path, "guest console"),
                        (handle.stderr_path, "firecracker")):
        try:
            with open(path, "rb") as fh:
                text = fh.read().decode(errors="replace").strip()
        except OSError:
            text = ""
        if text:
            out += f"\n--- {label} (tail) ---\n{text[-limit:]}"
    return out


def terminate(handle: MicroVMHandle, *, grace_s: float = 5.0) -> None:
    """Stop the VM and release the console files. Safe to call twice."""
    try:
        handle.process.terminate()
        try:
            handle.process.wait(timeout=grace_s)
        except subprocess.TimeoutExpired:
            handle.process.kill()
            handle.process.wait()
    except OSError:
        pass
    for fh in handle._files:
        try:
            fh.close()
        except OSError:
            pass
    handle._files = []
