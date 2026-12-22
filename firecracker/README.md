# Firecracker Rootfs & Kernel Tooling

Build artifacts required by `MicroVMExecutionBackend` (TL4 — Hardened), the
Firecracker backend that ships in this package. (The `nazelo-critical`
package's `FirecrackerOTBackend` reuses the same kernel + rootfs artifacts.)

| Artifact                 | Purpose                              | Target size |
|--------------------------|--------------------------------------|-------------|
| `rootfs.ext4`            | Minimal Linux filesystem for the VM  | < 50 MB     |
| `vmlinux`                | Uncompressed kernel (no modules)     | ~10 MB      |
| `nazelo-guest-agent-*`   | vsock command executor (static musl) | ~500 KB     |

## Quick start (dev / CI)

Needs Docker (the rootfs and the agent are built in containers), `e2fsprogs`,
and root (the image is loop-mounted).

```bash
# Build an Alpine-based rootfs + fetch a matching kernel
sudo ./build_alpine_rootfs.sh     # produces rootfs.ext4 + vmlinux + nazelo-guest-agent-amd64

# Verify
ls -lh rootfs.ext4 vmlinux
file rootfs.ext4    # ext2/ext3/ext4 filesystem
file vmlinux        # ELF 64-bit / ELF 32-bit (depends on target arch)
```

Options: `--arch <amd64|aarch64|armv7>` (below), `--size <MB>` for the image,
`--out <dir>` (default: this directory), and `--with-python`, which adds
`python3` to the guest (about 160 MB instead of 15–40 MB).

## Architecture overview

### Dev / local (Alpine Linux)

Alpine is the ideal base for Firecracker dev rootfs because:

- **Tiny** — base install is ~5 MB, well within the 50 MB budget.
- **musl-based** — no glibc baggage, fast boot (~125 ms to shell).
- **Multi-arch** — official `alpine` Docker images exist for `amd64`,
  `aarch64` (arm64), `armv7` (armhf), matching our IoT/Edge targets.
- **`apk`** — deterministic, fast package manager.

The script uses a temporary Docker container to export the filesystem,
then packs it into an ext4 image. No host Alpine install required.

### Cross-architecture builds

For IoT/Edge targets (e.g. Raspberry Pi fleets on BalenaOS), pass the
`--arch` flag:

```bash
# ARM64 rootfs (RPi 4/5, Jetson Nano, BalenaOS aarch64)
sudo ./build_alpine_rootfs.sh --arch aarch64

# ARMv7 rootfs (RPi 3 32-bit, older BalenaOS)
sudo ./build_alpine_rootfs.sh --arch armv7
```

This relies on `docker buildx` with QEMU user-static registered
(`docker run --privileged multiarch/qemu-user-static --reset -p yes`).
The `SandboxProfile.target_arch` field carries the architecture through
the BLAKE3-signed capability token so the backend picks the correct
rootfs at runtime.

### Production (Yocto / Balena)

For production deployments, **do not use Alpine**. Instead:

1. **Yocto / OpenEmbedded** — build a purpose-specific image with only
   the packages your OT simulation needs. Keep `curl` or an equivalent
   TLS-capable client: busybox `wget` sends GET and POST and nothing else, so a
   workload in that guest could not issue a PUT, PATCH or DELETE over TLS at
   all — a limit of the image, not of the tier. Produces reproducible,
   CVE-auditable rootfs for any target architecture (ARM, RISC-V, x86).

2. **Balena base images** — if the fleet already runs BalenaOS, derive
   the rootfs from the matching `balenalib/<device>-alpine` or
   `balenalib/<device>-debian` base to guarantee driver/kernel compat.

In both cases the resulting `rootfs.ext4` is dropped into the same
path `MicroVMExecutionBackend` expects (`NAZELO_FIRECRACKER_ROOTFS`) — the
boot flow is identical.

### Kernel (`vmlinux`)

Firecracker requires an **uncompressed ELF kernel** (not bzImage).

- **Dev**: the script downloads a pre-built kernel (`vmlinux-6.1.141`) from
  Firecracker's CI bucket (`s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.13/<arch>/`)
  matching the target arch — **but only against a pinned SHA-256**. This
  kernel is the guest kernel of the TL4 microVM (the highest isolation tier),
  so an unverified artifact would compromise every hardened sandbox. The
  digests are pinned in `KERNEL_SHA256[<arch>]` in the script for `x86_64` and
  `aarch64`; `arm` (armv7) has none. `NAZELO_VMLINUX_SHA256_<arch>=<digest>`
  (kernel arch: `x86_64`, `aarch64`, `arm`), or `NAZELO_VMLINUX_SHA256` for any,
  overrides it (obtain one with `curl -sL "$FC_KERNEL_URL" | sha256sum`).
  Without a digest the build **refuses to download** rather than trust the
  network — an armv7 build does until one is given; a download failure or
  digest mismatch is a hard build failure, not a warning.
- **Prod**: build a minimal `defconfig` kernel with `CONFIG_VIRTIO_*`,
  `CONFIG_EXT4_FS`, `CONFIG_NET` enabled. Strip modules; Firecracker
  does not support `initrd` module loading.

## Guest agent (`nazelo-guest-agent`)

The rootfs includes a minimal Rust binary that listens directly on
`AF_VSOCK` port 1024 inside the Firecracker microVM. No `socat` or
UDS bridge required — the agent binds natively to `VMADDR_CID_ANY`.

### Protocol

The host-side `MicroVMExecutionBackend` connects to vsock CID 3, port 1024.
The guest agent accepts the connection directly on `AF_VSOCK`.

**Request** (one JSON object per connection, newline-terminated):
```json
{"command": ["echo", "hello"], "env": {"KEY": "VAL"}, "cwd": "/",
 "ca_pem": "-----BEGIN CERTIFICATE-----\n…"}
```

`ca_pem` is optional and carries the L7 proxy's interception authority when the
host terminates TLS for that run. It travels here rather than in the disk image
because it is issued PER RUN: the guest's filesystem is read-only and was built
before the authority existed, and an authority baked into an image would outlive
the run that needed it.

The agent writes it, mounting a tmpfs when the rootfs refuses the write, and
points the workload at it through `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS` — set only where the caller has not.
If it cannot install it, the agent **refuses to run the command**: running
anyway would leave the workload rejecting the proxy's certificate, so the
request goes out encrypted and unread while the tier claims to police it.

The command is NOT on the kernel command line. It used to be copied there as
well; the kernel splits its cmdline on whitespace and does not honour quotes, so
anything past a handful of words became separate init variables and the guest
panicked with "Too many boot init vars" before reaching userspace.

**Response**:
```json
{"exit_code": 0, "stdout": "hello\n", "stderr": ""}
```

The request also takes `max_output_bytes` and `services` (the service-door
ports), and the response carries `truncated` and `doors` beside these.

### Boot sequence

1. `init` starts `nazelo-guest-agent` from `/etc/inittab`
   (`::respawn:/usr/local/bin/nazelo-guest-agent`), so it does not wait for
   OpenRC's runlevels and is restarted if it dies
2. The agent binds directly to `AF_VSOCK` port 1024
3. Host connects to `{vsock_uds}_1024` -> Firecracker VMM -> guest vsock:1024 -> agent

`init-agent.sh` is copied into the image as
`/usr/local/share/nazelo-init-agent.sh`, for a deployment that would rather
start the agent from OpenRC's `local` service; nothing in this build uses it.

### Building separately

```bash
cd guest-agent
# Native build
cargo build --release

# Cross-compile for aarch64 (requires target installed)
cargo build --release --target aarch64-unknown-linux-musl
```

The `build_alpine_rootfs.sh` script handles cross-compilation
automatically via a Docker-based Rust builder.

## File layout

```
firecracker/
  README.md                  # this file
  build_alpine_rootfs.sh     # dev rootfs + kernel + agent builder
  guest-agent/               # nazelo-guest-agent Rust crate
    Cargo.toml
    src/main.rs              # vsock agent (~660 lines)
    init-agent.sh            # optional OpenRC boot script; the build starts the agent from inittab
  rootfs.ext4                # (generated, gitignored)
  vmlinux                    # (generated, gitignored)
  nazelo-guest-agent-*       # (generated, gitignored)
```

`rootfs.ext4`, `vmlinux` and `nazelo-guest-agent-*` are build artifacts, not
source; the repository's `.gitignore` lists them.
