"""Run one external job in the VZ guest image under QEMU — a stand-in for
nazelo-vz-runner where Virtualization.framework cannot run (CI without nested
virtualization, a Linux workstation).

    python3 qemu_exchange.py ARCH KERNEL INITRD DISK CPUS MEMORY_MIB DEADLINE_SECONDS

Same arguments, same stdin/stdout contract and same port protocol as the Swift
runner: the request tar from stdin goes to the guest's virtio port "nazelo"
framed by an 8-byte big-endian length, the framed answer comes back to stdout,
and one byte acknowledges it. The VM mirrors the VZ one: virtio-pci, one
read-only virtio-blk disk, the console on virtio (hvc0, sent to stderr), the
exchange port on virtio-serial, no network, no shared directory. Under TCG
emulation it boots and runs slowly, but it boots the very image VZ would.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


def read_exactly(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(1 << 20, n - len(buf)))
        if not chunk:
            raise EOFError(f"the guest closed the port after {len(buf)} of {n} bytes")
        buf += chunk
    return bytes(buf)


def main(arch, kernel, initrd, disk, cpus, memory_mib, deadline):
    request = sys.stdin.buffer.read()
    work = tempfile.mkdtemp(prefix="nazelo-qemu-")
    port_path = os.path.join(work, "nazelo.sock")
    console_log = os.path.join(work, "console.log")
    if arch == "arm64":
        machine = ["qemu-system-aarch64", "-M", "virt", "-cpu", "max"]
    else:
        machine = ["qemu-system-x86_64", "-M", "q35", "-cpu", "max"]
    if os.access("/dev/kvm", os.R_OK | os.W_OK) and arch == {
            "x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine):
        machine += ["-accel", "kvm"]
    qemu = subprocess.Popen(machine + [
        "-smp", cpus, "-m", memory_mib, "-nographic", "-nodefaults", "-no-reboot",
        "-kernel", kernel, "-initrd", initrd,
        "-append", "console=hvc0 rdinit=/init panic=-1 quiet",
        "-drive", f"file={disk},if=none,format=raw,readonly=on,id=root",
        "-device", "virtio-blk-pci,drive=root",
        "-device", "virtio-serial-pci,id=vser",
        "-chardev", f"file,id=console,path={console_log}",
        "-device", "virtconsole,chardev=console",
        "-chardev", f"socket,id=exchange,path={port_path},server=on,wait=off",
        "-device", "virtserialport,chardev=exchange,name=nazelo",
        "-nic", "none",
    ], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    killer = threading.Timer(float(deadline), qemu.kill)
    killer.start()
    status = 1
    try:
        while not os.path.exists(port_path):
            if qemu.poll() is not None:
                raise RuntimeError(f"qemu exited: {qemu.stderr.read().decode(errors='replace')}")
            time.sleep(0.05)
        sock = socket.socket(socket.AF_UNIX)
        sock.connect(port_path)
        sock.sendall(len(request).to_bytes(8, "big") + request)
        size = int.from_bytes(read_exactly(sock, 8), "big")
        answer = read_exactly(sock, size)
        sys.stdout.buffer.write(answer)
        sys.stdout.buffer.flush()
        sock.sendall(b"\x01")
        status = 0
        qemu.wait(30)
    except Exception as exc:  # noqa: BLE001 — reported on stderr, like the runner
        print(f"qemu_exchange: {type(exc).__name__}: {exc}", file=sys.stderr)
    finally:
        killer.cancel()
        if qemu.poll() is None:
            qemu.kill()
            qemu.wait()
        try:
            with open(console_log, "rb") as f:
                sys.stderr.buffer.write(f.read()[-(1 << 16):])
        except OSError:
            pass
        shutil.rmtree(work, ignore_errors=True)
    return status


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:8]))
