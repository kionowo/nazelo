#!/usr/bin/env bash
# Sandbox live-isolation capability probe.
#
# Run this with root on any Linux box (Oracle Cloud Always-Free VM, a throwaway
# cloud VM, etc.) to discover what the host actually allows before running the
# live isolation tests (M1 egress netns, M2 CAN, M3 diode, Firecracker/KVM).
# It only *observes* + creates/destroys throwaway resources; it changes nothing
# permanent.
#
#   sudo bash scripts/sandbox_live_probe.sh
#
# Paste the whole output back. Nothing here needs special hardware except the
# final /dev/kvm check (Firecracker only).
set -u

say() { printf '\n=== %s ===\n' "$1"; }
ok()  { printf '  [OK]   %s\n' "$1"; }
no()  { printf '  [MISS] %s\n' "$1"; }

say "identity / kernel"
id
uname -a
printf 'unprivileged_bpf_disabled = '; cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null || echo '?'

say "tooling"
for t in clang bpftool tc ip cansend candump python3; do
  if command -v "$t" >/dev/null 2>&1; then ok "$t -> $(command -v "$t")"; else no "$t ABSENT"; fi
done
echo '  (install on Debian/Ubuntu: apt-get install -y clang llvm libbpf-dev bpftool iproute2 can-utils linux-modules-extra-$(uname -r))'

say "M1/M3 substrate: netns + veth + clsact"
if ip netns add zprobe 2>/dev/null; then
  ip link add zva type veth peer name zvb 2>/dev/null \
    && ip link set zvb netns zprobe 2>/dev/null \
    && tc qdisc add dev zva clsact 2>/dev/null \
    && ok "netns + veth + clsact egress hook work" \
    || no "veth/clsact FAILED (need CAP_NET_ADMIN)"
  ip netns del zprobe 2>/dev/null; ip link del zva 2>/dev/null
else
  no "ip netns add FAILED (not privileged?)"
fi

say "M2: vcan (virtual CAN)"
modprobe vcan 2>/dev/null || true
if ip link add dev vcan0 type vcan 2>/dev/null; then
  ok "vcan0 created — CAN tests are runnable here"
  ip link del vcan0 2>/dev/null
else
  no "vcan unavailable (kernel lacks the module — need linux-modules-extra or a stock distro kernel)"
fi

say "eBPF program load (the real blocker for M1/M2/M3 drop behaviour)"
if command -v clang >/dev/null 2>&1 && command -v bpftool >/dev/null 2>&1; then
  tmp="$(mktemp -d)"
  cat > "$tmp/min.c" <<'EOF'
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
SEC("classifier/egress")
int probe(struct __sk_buff *skb) { return 0; }
char _license[] SEC("license") = "GPL";
EOF
  if clang -O2 -target bpf -c "$tmp/min.c" -o "$tmp/min.o" 2>"$tmp/err"; then
    mkdir -p /sys/fs/bpf 2>/dev/null
    if bpftool prog load "$tmp/min.o" /sys/fs/bpf/zprobe 2>>"$tmp/err"; then
      ok "bpftool prog load works — nazelo's eBPF filters can be exercised live"
      rm -f /sys/fs/bpf/zprobe
    else
      no "bpftool prog load FAILED:"; sed 's/^/       /' "$tmp/err"
    fi
  else
    no "clang BPF compile FAILED:"; sed 's/^/       /' "$tmp/err"
  fi
  rm -rf "$tmp"
else
  no "clang/bpftool missing — install them, then re-run"
fi

say "Firecracker: /dev/kvm (only needed for the microVM backend)"
if [ -e /dev/kvm ]; then ok "/dev/kvm present — Firecracker/vsock testable"; else no "/dev/kvm absent (needs nested virtualization; M1/M2/M3 do NOT need it)"; fi

say "nazelo's own view (if run from a nazelo checkout with deps installed)"
python3 - <<'PY' 2>/dev/null || echo "  (skip: install nazelo first — pip install -e .)"
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.protocols import NullEvidenceRecorder
print("  EbpfEgressController.is_available():",
      EbpfEgressController(NullEvidenceRecorder()).is_available())
PY

say "done — paste everything above"
