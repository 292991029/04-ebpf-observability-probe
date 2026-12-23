#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/bench-stats.sh"

TARGET_URL="${TARGET_URL:-http://127.0.0.1:8080/fast}"
BIN="${BIN:-./bin/probe}"
METRICS_URL="${METRICS_URL:-http://127.0.0.1:9090/metrics}"

THREADS=4
CONNS=50
DURATION=30
ROUNDS=3
WARMUP=10

if [[ "${1:-}" == "--quick" ]]; then
  THREADS=2
  CONNS=20
  DURATION=10
  ROUNDS=1
  WARMUP=5
  echo "==> Quick low-resource benchmark mode (-t${THREADS} -c${CONNS} -d${DURATION}s, ${ROUNDS} round)"
else
  echo "==> Full L3 benchmark mode (-t${THREADS} -c${CONNS} -d${DURATION}s, ${ROUNDS} rounds)"
fi

command -v wrk >/dev/null 2>&1 || { echo "ERROR: wrk not installed"; exit 1; }
test -x "${BIN}" || { echo "ERROR: ${BIN} not built (run make build)"; exit 1; }

read_cpu_ticks() {
  local pid="$1"
  awk '{print $14 + $15}' "/proc/${pid}/stat"
}

echo "==> Group A: Baseline (probe OFF)"
run_wrk_batch "Baseline"
QPS_A="${BENCH_QPS}"
P99_A="${BENCH_P99}"

echo "==> Starting probe in headless mode..."
sudo -v
BENCH_DIR="$(mktemp -d)"
sudo -n "${BIN}" --headless --redact-logs --metrics-addr 127.0.0.1:9090 >"$BENCH_DIR/probe.log" 2>&1 &
WRAP_PID=$!

PROBE_PID=""
cleanup() {
  # Signal the probe PID directly in case sudo wrapper exits or delays forwarding.
  if [[ -n "${PROBE_PID:-}" && -d "/proc/$PROBE_PID" ]]; then
    sudo -n kill -TERM "$PROBE_PID" 2>/dev/null || kill -TERM "$PROBE_PID" 2>/dev/null || true
  fi
  if [[ -d "/proc/$WRAP_PID" ]]; then
    kill -TERM "$WRAP_PID" 2>/dev/null || sudo -n kill -TERM "$WRAP_PID" 2>/dev/null || true
  fi
  wait "${WRAP_PID}" 2>/dev/null || true
  if [[ -n "${PROBE_PID:-}" && -d "/proc/$PROBE_PID" ]]; then
    for ((i=0; i<30; i++)); do
      [[ -d "/proc/$PROBE_PID" ]] || break
      sleep 0.1
    done
    if [[ -d "/proc/$PROBE_PID" ]]; then
      sudo -n kill -KILL "$PROBE_PID" 2>/dev/null || true
    fi
  fi
  rm -f -- "$BENCH_DIR/wrk.out" "$BENCH_DIR/probe.log"
  rmdir -- "$BENCH_DIR"
}
trap cleanup EXIT
for ((attempt=0; attempt<100; attempt++)); do
  [[ -d "/proc/$WRAP_PID" ]] || break
  if [[ -f "$BENCH_DIR/probe.log" ]]; then
    PROBE_PID="$(read_probe_pid "$BENCH_DIR/probe.log")"
    [[ -z "$PROBE_PID" ]] || break
  fi
  sleep 0.1
done
if ! [[ "$PROBE_PID" =~ ^[0-9]+$ ]] || ! test -d "/proc/$WRAP_PID" || ! test -r "/proc/$PROBE_PID/status"; then
  echo "ERROR: no running probe reported its PID; check startup logs and rebuild with make build" >&2
  head -n 8 "$BENCH_DIR/probe.log" >&2
  exit 1
fi

CPU_TICKS_START="$(read_cpu_ticks "${PROBE_PID}" 2>/dev/null || echo 0)"
CLK_TCK="$(getconf CLK_TCK)"
NCPU="$(nproc)"

echo "==> Group B: Probe ON (PID=${PROBE_PID})"
run_wrk_batch "Probe ON" "$PROBE_PID"
RSS_KB="$BENCH_RSS_KB"
QPS_B="${BENCH_QPS}"
P99_B="${BENCH_P99}"

CPU_TICKS_END="$(read_cpu_ticks "${PROBE_PID}" 2>/dev/null || echo "${CPU_TICKS_START}")"
TOTAL_SECS=$((ROUNDS * DURATION + WARMUP))
CPU_SINGLE_PCT="$(awk -v d="$((CPU_TICKS_END - CPU_TICKS_START))" -v hz="${CLK_TCK}" -v s="${TOTAL_SECS}" 'BEGIN {printf "%.2f", (d/hz/s)*100}')"
CPU_HOST_PCT="$(awk -v sp="${CPU_SINGLE_PCT}" -v n="${NCPU}" 'BEGIN {printf "%.2f", sp/n}')"
RSS_MIB="$(awk -v kb="${RSS_KB}" 'BEGIN {printf "%.1f", kb/1024}')"
DROPS="$(curl -sf "${METRICS_URL}" | awk '/^ebpf_probe_ringbuf_dropped_total / {print $2}' || echo "N/A")"
QPS_LOSS="$(awk -v a="${QPS_A}" -v b="${QPS_B}" 'BEGIN {if (a>0) printf "%.2f", ((a-b)/a)*100; else print "N/A"}')"
P99_DELTA="$(awk -v a="$P99_A" -v b="$P99_B" 'BEGIN {printf "%+.6f", b-a}')"

cat <<EOF

## L3 Benchmark Summary

- Kernel: $(uname -r)
- vCPU / RAM: ${NCPU} vCPU / $(free -h | awk '/Mem:/ {print $2}')
- Workload: \`wrk -t${THREADS} -c${CONNS} -d${DURATION}s --latency ${TARGET_URL}\` (${ROUNDS} round(s))

| Metric | Baseline (OFF) | Probe ON | Delta / Value | MVP Target |
| :--- | :---: | :---: | :---: | :---: |
| QPS | ${QPS_A} | ${QPS_B} | loss ${QPS_LOSS}% | < 2.0% |
| p99 Latency | ${P99_A} ms | ${P99_B} ms | ${P99_DELTA} ms | < +0.2ms |
| Probe CPU (host-normalized) | - | ${CPU_HOST_PCT}% | single-core ${CPU_SINGLE_PCT}% | < 2.0% |
| Probe RSS (mid-round median) | - | ${RSS_MIB} MiB | - | < 128 MiB |
| RingBuffer Drops | - | ${DROPS} | - | == 0 |
EOF
