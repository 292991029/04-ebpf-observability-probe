#!/usr/bin/env bash
# Sourced by bench.sh and its offline regression test.
export LC_ALL=C

# Read only this run's startup message. Other processes may be running
# the same binary, and the PID of sudo need not be the PID of the probe.
read_probe_pid() {
  awk '/mini-pixie eBPF tracer started/ {
    for (i=1; i<=NF; i++) if ($i ~ /^probe_pid=[1-9][0-9]*$/) {
      sub(/^probe_pid=/, "", $i)
      print $i
      exit
    }
  }' "$1"
}

extract_qps() {
  awk '$1 == "Requests/sec:" && $2 ~ /^[0-9]+([.][0-9]+)?$/ { value=$2 }
       END { if (value == "") exit 1; print value }'
}

extract_p99_ms() {
  awk '$1 == "99%" {
         value=$2
         if (value !~ /^[0-9]+([.][0-9]+)?(ns|us|ms|s)$/) exit 1
         unit=value
         sub(/^[0-9.]+/, "", unit)
         sub(/[a-z]+$/, "", value)
         factor=(unit=="ns" ? 0.000001 : unit=="us" ? 0.001 : unit=="ms" ? 1 : 1000)
         printf "%.9f\n", value * factor
         found=1
         exit
       }
       END { if (!found) exit 1 }'
}

median() {
  (($# > 0)) || return 1
  printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1}
    END { printf "%.9g\n", NR%2 ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2 }'
}

read_rss_kb() {
  awk '$1 == "VmRSS:" { value=$2 }
       END { if (value !~ /^[0-9]+$/) exit 1; print value }' "/proc/$1/status"
}

run_wrk_batch() {
  local label="$1" probe_pid="${2:-}"
  local -a qps_arr=() p99_arr=() rss_arr=()
  local r out q p rss wrk_pid

  echo "==> Warmup (${WARMUP}s) for ${label}..."
  wrk -t2 -c10 -d"${WARMUP}s" "${TARGET_URL}" >/dev/null
  for ((r=1; r<=ROUNDS; r++)); do
    echo "==> ${label} round ${r}/${ROUNDS}..."
    if [[ -n "$probe_pid" ]]; then
      # Sample halfway through each measured round, after warmup. Do not
      # silently report zero if wrk or the probe has already exited.
      wrk -t"${THREADS}" -c"${CONNS}" -d"${DURATION}s" --latency "${TARGET_URL}" >"$BENCH_DIR/wrk.out" &
      wrk_pid=$!
      sleep "$((DURATION / 2))"
      if ! kill -0 "$wrk_pid" 2>/dev/null || ! rss="$(read_rss_kb "$probe_pid")"; then
        wait "$wrk_pid" || true
        echo "ERROR: cannot sample probe RSS under load" >&2
        return 1
      fi
      wait "$wrk_pid"
      rss_arr+=("$rss")
      out="$(cat "$BENCH_DIR/wrk.out")"
    else
      out="$(wrk -t"${THREADS}" -c"${CONNS}" -d"${DURATION}s" --latency "${TARGET_URL}")"
    fi
    q="$(extract_qps <<<"$out")" || { echo "ERROR: missing wrk QPS" >&2; return 1; }
    p="$(extract_p99_ms <<<"$out")" || { echo "ERROR: invalid wrk p99" >&2; return 1; }
    echo "    QPS=${q}  p99=${p}ms${rss:+  RSS=${rss}KiB}"
    qps_arr+=("$q")
    p99_arr+=("$p")
  done
  BENCH_QPS="$(median "${qps_arr[@]}")"
  BENCH_P99="$(median "${p99_arr[@]}")"
  if [[ -n "$probe_pid" ]]; then
    BENCH_RSS_KB="$(median "${rss_arr[@]}")"
  fi
}
