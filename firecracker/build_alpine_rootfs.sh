#!/usr/bin/env bash
# build_alpine_rootfs.sh — Generate a minimal rootfs.ext4 + vmlinux for Firecracker.
#
# Usage:
#   sudo ./build_alpine_rootfs.sh [--arch <amd64|aarch64|armv7>] [--size <MB>] [--out <dir>] [--with-python]
#
# Requires: docker (with buildx + QEMU binfmt for cross-arch), e2fsprogs.
# Produces: rootfs.ext4 (~15-40 MB, ~160 MB with Python), vmlinux (~10 MB).
# --with-python adds python3: the adversarial suite an attested run needs is in Python.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# ── defaults ─────────────────────────────────────────────────────────
ARCH="amd64"
SIZE_MB=""
WITH_PYTHON=0
OUT_DIR="$SCRIPT_DIR"
ALPINE_VERSION="3.20"
# FC_KERNEL_VERSION lives beside the URL and the pinned digests further down:
# the version, where it is fetched from, and the hash of what comes back are one
# fact. Splitting them is how the version drifted from the URL that serves it.

# ── parse args ───────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)  ARCH="$2";    shift 2 ;;
        --size)  SIZE_MB="$2"; shift 2 ;;
        --out)   OUT_DIR="$2"; shift 2 ;;
        --with-python) WITH_PYTHON=1; shift ;;
        -h|--help)
            head -9 "$0" | tail -7
            exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

# Python and its standard library do not fit the 48 MB a bare guest needs.
if [[ -z "$SIZE_MB" ]]; then
    if [[ "$WITH_PYTHON" == 1 ]]; then SIZE_MB=160; else SIZE_MB=48; fi
fi
EXTRA_PACKAGES=""
if [[ "$WITH_PYTHON" == 1 ]]; then EXTRA_PACKAGES="python3"; fi

# ── arch mapping ─────────────────────────────────────────────────────
# Docker platform string, Rust target triple, and Firecracker kernel artifact.
declare -A DOCKER_PLATFORM=( [amd64]="linux/amd64"  [aarch64]="linux/arm64"       [armv7]="linux/arm/v7"          )
declare -A RUST_TARGET=(     [amd64]="x86_64-unknown-linux-musl" [aarch64]="aarch64-unknown-linux-musl" [armv7]="armv7-unknown-linux-musleabihf" )
declare -A KERNEL_ARCH=(     [amd64]="x86_64"        [aarch64]="aarch64"           [armv7]="arm"                   )

PLATFORM="${DOCKER_PLATFORM[$ARCH]:-}"
RTARGET="${RUST_TARGET[$ARCH]:-}"
KARCH="${KERNEL_ARCH[$ARCH]:-}"

if [[ -z "$PLATFORM" ]]; then
    echo "Error: unsupported architecture '$ARCH'. Supported: amd64, aarch64, armv7" >&2
    exit 1
fi

ROOTFS="$OUT_DIR/rootfs.ext4"
VMLINUX="$OUT_DIR/vmlinux"
AGENT_DIR="$SCRIPT_DIR/guest-agent"
AGENT_BIN="$OUT_DIR/nazelo-guest-agent-${ARCH}"
CONTAINER_NAME="nazelo-rootfs-builder-$$"
AGENT_BUILD_NAME="nazelo-agent-builder-$$"
MNT_DIR=$(mktemp -d)

cleanup() {
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true
    docker rm -f "$AGENT_BUILD_NAME" 2>/dev/null || true
    if mountpoint -q "$MNT_DIR" 2>/dev/null; then
        umount "$MNT_DIR" 2>/dev/null || true
    fi
    rmdir "$MNT_DIR" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> Building rootfs for arch=$ARCH (platform=$PLATFORM), size=${SIZE_MB}MB"

# ── step 1: compile nazelo-guest-agent ───────────────────────────────
echo "--- Step 1/5: Compiling nazelo-guest-agent for $RTARGET..."

if [[ ! -d "$AGENT_DIR/src" ]]; then
    echo "Error: guest-agent source not found at $AGENT_DIR" >&2
    exit 1
fi

# Build the agent as a static musl binary inside a Docker container.
# This avoids requiring the host to have the target toolchain installed.
docker run --rm \
    --platform "$PLATFORM" \
    -v "$AGENT_DIR":/build:ro \
    -v "$OUT_DIR":/out \
    rust:1.82-alpine${ALPINE_VERSION} \
    sh -c "
        apk add --no-cache musl-dev >/dev/null 2>&1
        cp -r /build /tmp/agent && cd /tmp/agent
        cargo build --release --target $RTARGET 2>/dev/null \
            || cargo build --release
        cp target/*/release/nazelo-guest-agent /out/nazelo-guest-agent-${ARCH} 2>/dev/null \
            || cp target/release/nazelo-guest-agent /out/nazelo-guest-agent-${ARCH}
    "

if [[ ! -f "$AGENT_BIN" ]]; then
    echo "Error: guest agent binary not produced at $AGENT_BIN" >&2
    exit 1
fi

AGENT_SIZE=$(du -k "$AGENT_BIN" | cut -f1)
echo "    nazelo-guest-agent: ${AGENT_SIZE}KB"

# ── step 2: create Alpine container ─────────────────────────────────
echo "--- Step 2/5: Pulling Alpine $ALPINE_VERSION ($PLATFORM)..."
docker pull --platform "$PLATFORM" "alpine:$ALPINE_VERSION" >/dev/null

echo "--- Step 3/5: Installing packages in container..."
# NOTE: everything below is ONE `&&` chain, so the first command that fails
# silently drops every command after it. That is not hypothetical: this list
# used to contain `rc-update add mdev sysinit`, and mdev is not an OpenRC
# service in Alpine 3.20. It failed, and hostname, networking, the `local`
# service and every inittab line — the guest agent among them — were never
# applied. The rootfs booted into a truncated configuration and stalled.
# devfs populates /dev here; virtio needs no hotplug manager.
#
# Do not add a comment INSIDE the chain: each line ends with a backslash, so
# a `#` would comment out the commands that follow it.
docker create \
    --platform "$PLATFORM" \
    --name "$CONTAINER_NAME" \
    "alpine:$ALPINE_VERSION" \
    /bin/sh -c "
        apk add --no-cache \
            openrc \
            util-linux \
            ca-certificates \
            iproute2 \
            iptables \
            busybox-extras \
            curl \
            $EXTRA_PACKAGES \
        && rc-update add devfs sysinit \
        && rc-update add dmesg sysinit \
        && rc-update add hostname boot \
        && rc-update add networking boot \
        && rc-update add local default \
        && echo 'nazelo-firecracker' > /etc/hostname \
        && echo 'ttyS0::respawn:/sbin/getty 115200 ttyS0' >> /etc/inittab \
        && echo '::respawn:/usr/local/bin/nazelo-guest-agent' >> /etc/inittab \
        && echo 'auto lo'            >  /etc/network/interfaces \
        && echo 'iface lo inet loopback' >> /etc/network/interfaces \
        && echo '# eth0 is configured by the kernel (ip= on the cmdline), not' >> /etc/network/interfaces \
        && echo '# here: the microVM bridge carries no DHCP server, so asking for' >> /etc/network/interfaces \
        && echo '# a lease stalls boot waiting for one that never comes — before' >> /etc/network/interfaces \
        && echo '# the runlevel that starts the guest agent.' >> /etc/network/interfaces \
        && echo 'iface eth0 inet manual' >> /etc/network/interfaces \
        && passwd -d root
    " >/dev/null

# Do NOT swallow this. Everything that makes the rootfs bootable happens in
# that container: apk add, and the rc-update calls that build the service
# graph. `2>/dev/null || true` hid whether any of it worked, so a failed
# rc-update produced a rootfs whose OpenRC references a service that does not
# exist — which is exactly what the guest then complained about ("needs non
# existent service `dev`") while stalling in sysinit, twenty-five seconds from
# a boot that never finished. The build reported success throughout.
if ! docker start -a "$CONTAINER_NAME"; then
    echo "Error: rootfs configuration failed inside the builder container." >&2
    echo "  Nothing above this line was silenced; read it for the failing step." >&2
    exit 1
fi

# ── step 3: export filesystem to ext4 image ─────────────────────────
echo "--- Step 4/5: Exporting to ext4 image (${SIZE_MB}MB)..."

dd if=/dev/zero of="$ROOTFS" bs=1M count="$SIZE_MB" status=none
mkfs.ext4 -F -q -L nazelo-rootfs "$ROOTFS"

mount -o loop "$ROOTFS" "$MNT_DIR"
docker export "$CONTAINER_NAME" | tar -xf - -C "$MNT_DIR" 2>/dev/null

# Ensure /dev nodes exist (Firecracker provides virtio-mmio, not PCI)
mkdir -p "$MNT_DIR"/{dev,proc,sys,run,tmp} "$MNT_DIR/usr/local/share"

# `docker export` carries the container markers with it, and OpenRC reads them:
# it announced itself as "starting up Linux 6.1.141 (x86_64) [DOCKER]" inside a
# microVM, took the container path, and then complained that hwdrivers and
# machine-id "need non existent service `dev`" — because in container mode it
# never starts the services that provide it. Boot crawled and never reached the
# runlevel where the guest agent starts.
#
# This is a real machine as far as the guest is concerned. Remove the markers so
# OpenRC treats it as one.
rm -f "$MNT_DIR/.dockerenv"

# Inject nazelo-guest-agent binary and init script
install -m 755 "$AGENT_BIN" "$MNT_DIR/usr/local/bin/nazelo-guest-agent"
# The agent starts from inittab (above), not from OpenRC's `local` service.
#
# Its only job is to accept one command over vsock, and vsock is up as soon as
# the kernel is: gating it behind a service manager reaching its DEFAULT
# runlevel lends the command channel the fragility of every service in front of
# it. That is not theoretical — this guest sat in the boot runlevel for
# twenty-five seconds over hwdrivers and a missing `dev` service, and from the
# host it read as an agent that never answered.
#
# inittab respawns it too, so a crash is recovered rather than ending the run.
# init-agent.sh is kept for a deployment that would rather wire it into OpenRC,
# but nothing here depends on that path.
install -m 755 "$AGENT_DIR/init-agent.sh" "$MNT_DIR/usr/local/share/nazelo-init-agent.sh"
echo "    Injected nazelo-guest-agent + init script into rootfs"

umount "$MNT_DIR"

# Shrink to actual content size + 2MB headroom
e2fsck -fy "$ROOTFS" >/dev/null 2>&1 || true
resize2fs -M "$ROOTFS" >/dev/null 2>&1 || true

ACTUAL_SIZE=$(du -m "$ROOTFS" | cut -f1)
echo "    rootfs.ext4: ${ACTUAL_SIZE}MB -> $ROOTFS"

# ── step 4: fetch pre-built kernel — pinned by SHA-256, verified, fail-closed ──
echo "--- Step 5/5: Fetching vmlinux for $KARCH..."

# This kernel becomes the guest kernel of the TL4 microVM — the highest
# isolation tier. An unverified artifact here compromises every hardened
# sandbox, so it enters ONLY against a pinned digest: download to a temp file,
# verify SHA-256, then move into place. A download failure or digest mismatch
# is a HARD build failure, never a warning (G23).
#
# Pin the expected digest per kernel arch. Obtain it ONCE from a trusted
# fetch and record it here (or override via NAZELO_VMLINUX_SHA256_<KARCH>):
#   curl -sL "$FC_KERNEL_URL" | sha256sum
# Leaving a digest empty is intentional: the build refuses to pull an
# unverified kernel rather than trusting the network.
# Pinned 2026-08-19, the first time these artifacts were built on a machine with
# KVM. Each digest was obtained by fetching the URL below and hashing it:
#   curl -sL "$FC_KERNEL_URL" | sha256sum
# An empty digest still means "refuse to pull": that is the fail-closed default,
# not an oversight, and it is what a new architecture starts from.
declare -A KERNEL_SHA256=(
    [x86_64]="b36a4a1b10f33b9cfdcde3d1a787d9c090556a3edb211cd06d1f3f9a6c7e8724"
    [aarch64]="69aa3308219ec1a070bc9a8e7f80c3b34056fed8ae05efb44e55f73b31adde44"
    [arm]=""
)

# Upstream moved, and nothing noticed because nobody could build this without
# KVM. The old path — v1.10/<arch>/vmlinux-5.10.bin — is a 404 today: the CI
# bucket names its kernels by FULL version and no .bin suffix. Kept together
# with the digests above, because a URL and the hash of what it serves are one
# fact, not two.
FC_KERNEL_VERSION="6.1.141"
FC_KERNEL_BASE="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.13/${KARCH}"
FC_KERNEL_URL="${FC_KERNEL_BASE}/vmlinux-${FC_KERNEL_VERSION}"

# Per-arch env override, e.g. NAZELO_VMLINUX_SHA256_x86_64=abc...
_env_var="NAZELO_VMLINUX_SHA256_${KARCH}"
EXPECTED_SHA256="${!_env_var:-${NAZELO_VMLINUX_SHA256:-${KERNEL_SHA256[$KARCH]:-}}}"

if [[ -z "$EXPECTED_SHA256" ]]; then
    echo "ERROR: no pinned SHA-256 for the $KARCH kernel." >&2
    echo "  Refusing to download an unverified kernel for the TL4 microVM." >&2
    echo "  Pin it in KERNEL_SHA256[$KARCH] (get it once with:" >&2
    echo "    curl -sL '$FC_KERNEL_URL' | sha256sum )" >&2
    echo "  or set ${_env_var}=<digest>." >&2
    exit 1
fi

if ! command -v curl >/dev/null; then
    echo "ERROR: curl is required to fetch and verify the kernel." >&2
    exit 1
fi
if ! command -v sha256sum >/dev/null; then
    echo "ERROR: sha256sum is required to verify the kernel." >&2
    exit 1
fi

VMLINUX_TMP="$(mktemp "${VMLINUX}.XXXXXX")"
trap 'rm -f "$VMLINUX_TMP"' EXIT
HTTP_CODE=$(curl -sL -w "%{http_code}" -o "$VMLINUX_TMP" "$FC_KERNEL_URL" || true)
if [[ "$HTTP_CODE" != "200" ]]; then
    echo "ERROR: kernel download failed (HTTP $HTTP_CODE) from $FC_KERNEL_URL" >&2
    exit 1
fi

ACTUAL_SHA256=$(sha256sum "$VMLINUX_TMP" | cut -d' ' -f1)
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
    echo "ERROR: kernel digest mismatch — refusing to use it." >&2
    echo "  expected: $EXPECTED_SHA256" >&2
    echo "  actual:   $ACTUAL_SHA256" >&2
    echo "  url:      $FC_KERNEL_URL" >&2
    exit 1
fi

chmod 644 "$VMLINUX_TMP"
mv "$VMLINUX_TMP" "$VMLINUX"        # atomic move only after verification
trap - EXIT
KERNEL_SIZE=$(du -m "$VMLINUX" | cut -f1)
echo "    vmlinux: ${KERNEL_SIZE}MB (sha256 verified) -> $VMLINUX"

# ── done ─────────────────────────────────────────────────────────────
echo ""
echo "==> Done. Artifacts in $OUT_DIR:"
ls -lh "$ROOTFS" "$AGENT_BIN" 2>/dev/null || ls -lh "$ROOTFS"
ls -lh "$VMLINUX" 2>/dev/null || true
echo ""
echo "Rootfs includes:"
echo "  - Alpine $ALPINE_VERSION base ($ARCH)"
echo "  - nazelo-guest-agent (native AF_VSOCK on port 1024)"
echo "  - OpenRC init (auto-starts agent on boot)"
echo ""
echo "Next: configure FirecrackerOTBackend to use these artifacts."
echo "  export NAZELO_FIRECRACKER_ROOTFS=$ROOTFS"
echo "  export NAZELO_FIRECRACKER_KERNEL=$VMLINUX"
