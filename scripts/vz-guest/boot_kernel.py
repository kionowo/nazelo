"""Write the kernel Virtualization.framework boots, from Ubuntu's vmlinuz.

    python3 boot_kernel.py ARCH VMLINUZ OUT

amd64: the bzImage as it is. arm64: VZLinuxBootLoader boots only an
uncompressed ARM64 ``Image``, and Ubuntu ships it gzip-compressed or wrapped
in an EFI zboot image (an ``MZ`` PE file whose payload is gzip or zstd); the
payload is extracted and decompressed, and the result must carry the ARM64
Image magic ("ARM\\x64" at offset 0x38) or nothing is written.
"""
import gzip
import shutil
import struct
import subprocess
import sys

ARM64_MAGIC = b"ARM\x64"


def decompress(data: bytes, kind: str) -> bytes:
    if kind == "gzip":
        return gzip.decompress(data)
    if kind == "zstd":
        return subprocess.run(["zstd", "-qdc"], input=data, capture_output=True,
                              check=True).stdout
    raise ValueError(f"unsupported compression {kind!r}")


def arm64_image(data: bytes) -> bytes:
    if data[:2] == b"\x1f\x8b":
        data = decompress(data, "gzip")
    elif data[:2] == b"MZ" and data[4:8] == b"zimg":
        # EFI zboot: payload offset and size at 8 and 12, compression name at 24.
        offset, size = struct.unpack_from("<II", data, 8)
        kind = data[24:56].split(b"\0", 1)[0].decode()
        data = decompress(data[offset:offset + size], kind)
    if data[0x38:0x3C] != ARM64_MAGIC:
        raise ValueError("not an uncompressed ARM64 Image after extraction")
    return data


def main(arch: str, vmlinuz: str, out: str) -> None:
    if arch == "amd64":
        shutil.copyfile(vmlinuz, out)
        return
    if arch != "arm64":
        raise SystemExit(f"unsupported architecture {arch!r}")
    with open(vmlinuz, "rb") as f:
        image = arm64_image(f.read())
    with open(out, "wb") as f:
        f.write(image)
    print(f"arm64 Image: {len(image)} bytes")


if __name__ == "__main__":
    main(*sys.argv[1:4])
