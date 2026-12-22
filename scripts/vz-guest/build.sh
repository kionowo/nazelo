#!/usr/bin/env bash
# Build the naZelo Virtualization.framework guest — on Linux, as root:
#
#   sudo scripts/vz-guest/build.sh OUT_DIR NAZELO_WHEEL [ARCH] [ROOTFS_TARBALL]
#
# ARCH is amd64 (Intel Macs) or arm64 (Apple silicon), this machine's by
# default. OUT_DIR receives `kernel` (Ubuntu's linux-image-virtual: the bzImage
# on amd64, the uncompressed `Image` VZ requires on arm64), `initrd.gz`
# (busybox, the virtio and ext4 drivers), `rootfs.img` (ext4, mounted read-only
# by the guest: Ubuntu with python3, bubblewrap, gcc, gfortran and naZelo in
# /opt/nazelo) and `ARCH`, plus `SHA256SUMS`. The network is used here, never
# by a job. Needs: cpio, e2fsprogs, zstd, python3 — and, to build for another
# architecture than this machine's, qemu-user-static registered with binfmt
# (the chroot then runs the foreign binaries emulated).
set -euo pipefail
out=$(realpath -m "$1")
wheel=$(realpath "$2")
arch=${3:-$(dpkg --print-architecture)}
case "$arch" in
    amd64|arm64) ;;
    *) echo "build.sh: ARCH must be amd64 or arm64, not $arch" >&2; exit 64 ;;
esac
rootfs_url=${4:-https://cloud-images.ubuntu.com/wsl/releases/24.04/current/ubuntu-noble-wsl-$arch-wsl.rootfs.tar.gz}
here=$(dirname "$(realpath "$0")")
if [ "$arch" != "$(dpkg --print-architecture)" ]; then
    qemu=$([ "$arch" = arm64 ] && echo qemu-aarch64 || echo qemu-x86_64)
    if [ ! -e "/proc/sys/fs/binfmt_misc/$qemu" ]; then
        echo "build.sh: building $arch here needs qemu-user-static registered with binfmt ($qemu)" >&2
        exit 69
    fi
fi
mkdir -p "$out"
work=$(mktemp -d)
cleanup() {
    for m in dev/pts dev proc sys; do umount -l "$work/root/$m" 2>/dev/null || true; done
    rm -rf -- "$work"
}
trap cleanup EXIT

# 1. The root file system, provisioned in a chroot.
mkdir -p "$work/root"
if [ -f "$rootfs_url" ]; then cp "$rootfs_url" "$work/rootfs.tar.gz"
else curl -fsSL "$rootfs_url" -o "$work/rootfs.tar.gz"; fi
tar -xzf "$work/rootfs.tar.gz" -C "$work/root" --numeric-owner
root=$work/root
for m in proc sys dev dev/pts; do mkdir -p "$root/$m"; done
mount -t proc proc "$root/proc"
mount -t sysfs sysfs "$root/sys"
mount --bind /dev "$root/dev"
mount --bind /dev/pts "$root/dev/pts"
rm -f "$root/etc/resolv.conf"
cp /etc/resolv.conf "$root/etc/resolv.conf"
cp "$wheel" "$root/tmp/"
chroot "$root" /bin/bash -euo pipefail -c "
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends linux-image-virtual \
    python3 python3-venv bubblewrap gcc gfortran libc6-dev kmod busybox-static
id -u nazelo >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin nazelo
python3 -m venv /opt/nazelo
/opt/nazelo/bin/pip install -q /tmp/$(basename "$wheel")
rm -f /tmp/$(basename "$wheel")
apt-get clean
rm -rf /var/lib/apt/lists/*
"
install -m 0755 "$here/guest-init" "$root/usr/local/sbin/nazelo-guest-init"
: > "$root/etc/resolv.conf"
for m in dev/pts dev proc sys; do umount -l "$root/$m"; done

# 2. The kernel, and an initramfs with the drivers to reach the image.
kernel=$(printf '%s\n' "$root"/boot/vmlinuz-* | sort -V | tail -1)
version=${kernel##*/vmlinuz-}
initrd=$work/initrd
mkdir -p "$initrd"/{bin,sbin,dev,proc,sys,newroot,lib/modules/"$version"}
# The guest's own busybox, of the guest's architecture.
cp "$root/usr/bin/busybox" "$initrd/bin/busybox"
for applet in sh mount umount sleep mkdir echo switch_root; do ln -s busybox "$initrd/bin/$applet"; done
for applet in modprobe poweroff; do ln -s ../bin/busybox "$initrd/sbin/$applet"; done
for driver in virtio_pci virtio_blk virtio_console ext4; do
    modprobe -d "$root" -S "$version" --show-depends "$driver" | while read -r action source _; do
        [ "$action" = insmod ] || continue
        rel=${source#"$root"}
        target="$initrd$rel"
        mkdir -p "$(dirname "$target")"
        case "$source" in
            *.zst) zstd -qdc "$source" > "${target%.zst}" ;;
            *.xz) xz -dc "$source" > "${target%.xz}" ;;
            *.gz) gzip -dc "$source" > "${target%.gz}" ;;
            *) cp "$source" "$target" ;;
        esac
    done
done
cp "$root/lib/modules/$version"/modules.builtin* "$initrd/lib/modules/$version/"
depmod -b "$initrd" "$version"
install -m 0755 "$here/initrd-init" "$initrd/init"
python3 "$here/boot_kernel.py" "$arch" "$kernel" "$out/kernel"
echo "$arch" > "$out/ARCH"
(cd "$initrd" && find . -print0 | cpio --null -o --format=newc --quiet | gzip -9) > "$out/initrd.gz"

# 3. The image: the root file system as ext4, sized to it.
rm -rf "$root/boot"/initrd.img* "$root/var/cache/apt"/*.bin
size_mib=$(( $(du -sm "$root" | cut -f1) * 13 / 10 + 256 ))
rm -f "$out/rootfs.img"
mkfs.ext4 -q -L nazelo-guest -d "$root" "$out/rootfs.img" "${size_mib}M"
chmod 0644 "$out/kernel" "$out/initrd.gz" "$out/rootfs.img" "$out/ARCH"
(cd "$out" && sha256sum kernel initrd.gz rootfs.img ARCH > SHA256SUMS && cat SHA256SUMS)
