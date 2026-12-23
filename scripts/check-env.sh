#!/usr/bin/env bash
set -euo pipefail

FAIL=0
WARN=0

ok()   { printf "[OK]   %s\n" "$1"; }
warn() { printf "[WARN] %s\n" "$1"; WARN=$((WARN + 1)); }
fail() { printf "[FAIL] %s\n" "$1"; FAIL=$((FAIL + 1)); }

echo "==> Checking eBPF development environment..."

# 1. OS check
if [[ "$(uname -s)" != "Linux" ]]; then
  fail "Linux kernel required, got $(uname -s)"
  exit 1
fi

# 2. Kernel version >= 5.8 (required by BPF_MAP_TYPE_RINGBUF)
KREL="$(uname -r)"
KMAJOR="$(echo "$KREL" | cut -d. -f1)"
KMINOR="$(echo "$KREL" | cut -d. -f2)"
if (( KMAJOR > 5 || (KMAJOR == 5 && KMINOR >= 8) )); then
  ok "Kernel version: ${KREL} (>= 5.8)"
else
  fail "Kernel version: ${KREL} (BPF_MAP_TYPE_RINGBUF requires >= 5.8)"
fi

# 3. Kernel BTF availability
if [[ -r /sys/kernel/btf/vmlinux ]]; then
  BTF_SIZE="$(ls -lh /sys/kernel/btf/vmlinux | awk '{print $5}')"
  ok "BTF available: /sys/kernel/btf/vmlinux (${BTF_SIZE})"
else
  fail "Missing /sys/kernel/btf/vmlinux (CO-RE requires CONFIG_DEBUG_INFO_BTF=y)"
fi

# 4. Clang compiler
if command -v clang >/dev/null 2>&1; then
  ok "clang: $(clang --version | head -n1)"
else
  fail "clang not found (install: sudo apt install -y clang llvm)"
fi

# 5. bpftool
if command -v bpftool >/dev/null 2>&1; then
  ok "bpftool: $(bpftool version 2>/dev/null | head -n1 || echo 'installed')"
else
  fail "bpftool not found (install: sudo apt install -y linux-tools-common linux-tools-$(uname -r))"
fi

# 6. libbpf headers
if [[ -f /usr/include/bpf/bpf_helpers.h ]]; then
  ok "libbpf headers: /usr/include/bpf/bpf_helpers.h"
else
  fail "libbpf headers not found (install: sudo apt install -y libbpf-dev)"
fi

# 7. Keep in sync with go.mod and cilium/ebpf.
if command -v go >/dev/null 2>&1; then
  GOVER="$(go version | awk '{print $3}' | sed 's/^go//')"
  GMAJOR="$(echo "$GOVER" | sed -E 's/^([0-9]+).*/\1/')"
  GMINOR="$(echo "$GOVER" | sed -E 's/^[0-9]+\.([0-9]+).*/\1/')"
  if [[ "$GMAJOR" =~ ^[0-9]+$ && "$GMINOR" =~ ^[0-9]+$ ]] && (( GMAJOR > 1 || (GMAJOR == 1 && GMINOR >= 25) )); then
    ok "Go version: ${GOVER} (>= 1.25)"
  else
    fail "Go version: ${GOVER} (cilium/ebpf v0.22.0 requires >= 1.25)"
  fi
else
  fail "go not found (install Go >= 1.25)"
fi

# 8. Privilege / capability check
if [[ "${EUID}" -eq 0 ]]; then
  ok "Running as root (full eBPF privilege)"
elif command -v capsh >/dev/null 2>&1 && capsh --print | grep -q 'cap_bpf'; then
  ok "CAP_BPF detected"
else
  warn "Not running as root and CAP_BPF not detected (run probe with sudo ./bin/probe)"
fi

echo "==> Summary: ${FAIL} failed, ${WARN} warnings"
if (( FAIL > 0 )); then
  exit 1
fi
