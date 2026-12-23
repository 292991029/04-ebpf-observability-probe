#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${TARGET_URL:-http://127.0.0.1:8080/fast}"
BIN="${BIN:-./bin/probe}"
METRICS_URL="${METRICS_URL:-http://127.0.0.1:9090/metrics}"

THREADS=4
CONNS=50
DURATION=30
ROUNDS=3

if [[ "${1:-}" == "--quick" ]]; then
  THREADS=2
  CONNS=20
  DURATION=10
  ROUNDS=1
  echo "==> Quick low-resource benchmark mode (-t${THREADS} -c${CONNS} -d${DURATION}s, ${ROUNDS} round)"
else
  echo "==> Full L3 benchmark mode (-t${THREADS} -c${CONNS} -d${DURATION}s, ${ROUNDS} rounds)"
fi

command -v wrk >/dev/null 2>&1 || { echo "ERROR: wrk not installed"; exit 1; }
test -x "${BIN}" || { echo "ERROR: ${BIN} not built (run make build)"; exit 1; }

extract_qps() { awk '/Requests\/sec:/ {print $2}'; }
extract_p99() { awk '/99%/ {print $2}'; }

median() {
  printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {if (NR%2==1) print a[(NR+1)/2]; else print (a[NR/2]+a[NR/2+1])/2}'
}

run_wrk_batch() {
  local label="$1"
  local -a qps_arr=()
  local -a p99_arr=()

  echo "==> Warmup (5s) for ${label}..."
  wrk -t2 -c10 -d5s "${TARGET_URL}" >/dev/null

  for ((r=1; r<=ROUNDS; r++)); do
    echo "==> ${label} round ${r}/${ROUNDS}..."
    local out
    out="$(wrk -t"${THREADS}" -c"${CONNS}" -d"${DURATION}s" --latency "${TARGET_URL}")"
    local q p
    q="$(echo "${out}" | extract_qps)"
    p="$(echo "${out}" | extract_p99)"
    echo "    QPS=${q}  p99=${p}"
    qps_arr+=("${q}")
    p99_arr+=("${p}")
  done

  BENCH_QPS="$(median "${qps_arr[@]}")"
  BENCH_P99="${p99_arr[$((ROUNDS/2))]}"
}

read_cpu_ticks() {
  local pid="$1"
  awk '{print $14 + $15}' "/proc/${pid}/stat"
}

echo "==> Group A: Baseline (probe OFF)"
run_wrk_batch "Baseline"
QPS_A="${BENCH_QPS}"
P99_A="${BENCH_P99}"

echo "==> Starting probe in headless mode..."
sudo "${BIN}" --headless --metrics-addr :9090 >/tmp/mini-pixie-bench.log 2>&1 &
WRAP_PID=$!
sleep 2
PROBE_PID="$(pgrep -n -f "${BIN}" || echo "${WRAP_PID}")"

cleanup() {
  sudo kill -TERM "${PROBE_PID}" 2>/dev/null || true
  wait "${WRAP_PID}" 2>/dev/null || true
}
trap cleanup EXIT

CPU_TICKS_START="$(read_cpu_ticks "${PROBE_PID}" 2>/dev/null || echo 0)"
CLK_TCK="$(getconf CLK_TCK)"
NCPU="$(nproc)"
RSS_KB="$(awk '/VmRSS:/ {print $2}' "/proc/${PROBE_PID}/status" 2>/dev/null || echo 0)"

echo "==> Group B: Probe ON (PID=${PROBE_PID})"
run_wrk_batch "Probe ON"
QPS_B="${BENCH_QPS}"
P99_B="${BENCH_P99}"

CPU_TICKS_END="$(read_cpu_ticks "${PROBE_PID}" 2>/dev/null || echo "${CPU_TICKS_START}")"
TOTAL_SECS=$((ROUNDS * DURATION + 5))
CPU_SINGLE_PCT="$(awk -v d="$((CPU_TICKS_END - CPU_TICKS_START))" -v hz="${CLK_TCK}" -v s="${TOTAL_SECS}" 'BEGIN {printf "%.2f", (d/hz/s)*100}')"
CPU_HOST_PCT="$(awk -v sp="${CPU_SINGLE_PCT}" -v n="${NCPU}" 'BEGIN {printf "%.2f", sp/n}')"
RSS_MB="$(awk -v kb="${RSS_KB}" 'BEGIN {printf "%.1f", kb/1024}')"
DROPS="$(curl -sf "${METRICS_URL}" | awk '/^ebpf_probe_ringbuf_dropped_total / {print $2}' || echo "N/A")"
QPS_LOSS="$(awk -v a="${QPS_A}" -v b="${QPS_B}" 'BEGIN {if (a>0) printf "%.2f", ((a-b)/a)*100; else print "N/A"}')"

cat <<EOF

## L3 Benchmark Summary

- Kernel: $(uname -r)
- vCPU / RAM: ${NCPU} vCPU / $(free -h | awk '/Mem:/ {print $2}')
- Workload: \`wrk -t${THREADS} -c${CONNS} -d${DURATION}s --latency ${TARGET_URL}\` (${ROUNDS} round(s))

| Metric | Baseline (OFF) | Probe ON | Delta / Value | MVP Target |
| :--- | :---: | :---: | :---: | :---: |
| QPS | ${QPS_A} | ${QPS_B} | loss ${QPS_LOSS}% | < 2.0% |
| p99 Latency | ${P99_A} | ${P99_B} | compare manually | < +0.2ms |
| Probe CPU (host-normalized) | - | ${CPU_HOST_PCT}% | single-core ${CPU_SINGLE_PCT}% | < 2.0% |
| Probe RSS | - | ${RSS_MB} MB | - | < 128 MB |
| RingBuffer Drops | - | ${DROPS} | - | == 0 |
EOF
