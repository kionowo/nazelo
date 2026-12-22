#!/usr/bin/env bash
# Trusted Linux fixture only. Run after installing linux-image-virtual,
# busybox-static, kmod, cpio and zstd on an ephemeral Ubuntu CI runner.
set -euo pipefail
destination=$(realpath "$1")
mkdir -p "$destination"
root=$(mktemp -d "$destination/initrd.XXXXXX")
trap 'rm -rf -- "$root"' EXIT
kernel=$(printf '%s\n' /boot/vmlinuz-*-generic | sort -V | tail -1)
test -f "$kernel"
version=${kernel##*/vmlinuz-}
mkdir -p "$root"/{bin,sbin,dev,proc,sys,lib/modules/"$version"}
cp /usr/bin/busybox "$root/bin/busybox"
for applet in sh mount cat nproc awk; do ln -s busybox "$root/bin/$applet"; done
for applet in modprobe poweroff; do ln -s ../bin/busybox "$root/sbin/$applet"; done
for driver in virtio_pci virtio_console; do
    dependencies=$(modprobe -S "$version" --show-depends "$driver")
    while read -r action source _; do
        [ "$action" = insmod ] || continue
        target="$root$source"
        mkdir -p "$(dirname "$target")"
        case "$source" in
            *.zst) zstd -dc "$source" > "${target%.zst}" ;;
            *.xz) xz -dc "$source" > "${target%.xz}" ;;
            *.gz) gzip -dc "$source" > "${target%.gz}" ;;
            *) cp "$source" "$target" ;;
        esac
    done <<< "$dependencies"
done
cp /lib/modules/"$version"/modules.builtin* "$root/lib/modules/$version/"
depmod -b "$root" "$version"
cp "$(dirname "$0")/init" "$root/init"
chmod 0755 "$root/init"
mknod "$root/dev/console" c 5 1
mknod "$root/dev/null" c 1 3
cp "$kernel" "$destination/kernel"
(cd "$root" && find . -print0 | cpio --null -o --format=newc | gzip -9) > "$destination/initrd.gz"
chmod 0644 "$destination/kernel" "$destination/initrd.gz"
sha256sum "$destination/kernel" "$destination/initrd.gz"
