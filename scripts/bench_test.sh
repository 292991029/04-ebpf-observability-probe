#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/bench-stats.sh"

assert_eq() {
  if [[ "$1" != "$2" ]]; then
    printf 'expected %s, got %s\n' "$1" "$2" >&2
    exit 1
  fi
}

assert_eq '0.000500000' "$(extract_p99_ms <<< ' 99% 500ns')"
assert_eq '0.700000000' "$(extract_p99_ms <<< ' 99% 700us')"
assert_eq '2.500000000' "$(extract_p99_ms <<< ' 99% 2.50ms')"
assert_eq '1000.000000000' "$(extract_p99_ms <<< ' 99% 1s')"
for malformed in '99% n/a' '90% 1ms' '99% 1day' ''; do
  if extract_p99_ms <<< "$malformed"; then
    echo "accepted malformed wrk output" >&2
    exit 1
  fi
done
assert_eq '1.5' "$(median 2 1)"
assert_eq '3' "$(median 3)"
assert_eq '4321' "$(read_probe_pid /dev/stdin <<'LOG'
level=WARN msg="unrelated warning" probe_pid=123
level=INFO msg="mini-pixie eBPF tracer started (headless mode; Ctrl+C to stop)" probe_pid=4321 mode=l7
LOG
)"

# Simulate both batches with three different latency units. The sampler
# signals the background mock so that RSS can only be read during a round.
BENCH_DIR="$(mktemp -d)"
trap 'rm -f -- "$BENCH_DIR"/{wrk.out,ready,sampled}; rmdir -- "$BENCH_DIR"' EXIT
THREADS=1 CONNS=1 TARGET_URL=fixture WARMUP=1 ROUNDS=3 DURATION=2
p99_values=('1000us' '9ms' '0.002s')
qps_values=(300 100 200)
rss_values=(2048 8192 1024)
wrk() {
  [[ "$*" == *--latency* ]] || return 0
  if [[ -n "$probe_pid" ]]; then
    touch "$BENCH_DIR/ready"
    local attempt
    for ((attempt=0; attempt<200; attempt++)); do
      [[ ! -f "$BENCH_DIR/sampled" ]] || break
      sleep 0.02
    done
    [[ -f "$BENCH_DIR/sampled" ]] || return 1
    rm -f -- "$BENCH_DIR/ready" "$BENCH_DIR/sampled"
  fi
  printf ' 99%% %s\nRequests/sec: %s\n' "${p99_values[r-1]}" "${qps_values[r-1]}"
}
read_rss_kb() {
  [[ "$1" == 'fixture' && -f "$BENCH_DIR/ready" ]] || return 1
  touch "$BENCH_DIR/sampled"
  echo "${rss_values[r-1]}"
}
run_wrk_batch "baseline"
assert_eq 2 "$BENCH_P99"
assert_eq 200 "$BENCH_QPS"
run_wrk_batch "under load" fixture
assert_eq 2 "$BENCH_P99"
assert_eq 200 "$BENCH_QPS"
assert_eq 2048 "$BENCH_RSS_KB"
echo 'Benchmark statistics checks passed.'
