#!/usr/bin/env bash
set -euo pipefail

BASE_HTTP="${BASE_HTTP:-http://127.0.0.1:8080}"
BASE_HTTPS="${BASE_HTTPS:-https://127.0.0.1:8443}"
LIGHT_LOAD=0

if [[ "${1:-}" == "--light-load" ]]; then
  LIGHT_LOAD=1
fi

echo "==> Running lightweight smoke requests against ${BASE_HTTP}"
curl -sf "${BASE_HTTP}/fast" >/dev/null && echo "[OK] GET /fast"
curl -sf "${BASE_HTTP}/slow" >/dev/null && echo "[OK] GET /slow (120ms)"
curl -sf "${BASE_HTTP}/users/12345" >/dev/null && echo "[OK] GET /users/12345"
curl -sf "${BASE_HTTP}/users/67890" >/dev/null && echo "[OK] GET /users/67890"
curl -sf "${BASE_HTTP}/redis-op" >/dev/null && echo "[OK] GET /redis-op"
curl -sf "${BASE_HTTP}/db-query?sleep=0.08" >/dev/null && echo "[OK] GET /db-query?sleep=0.08"

echo "==> Running HTTPS smoke request against ${BASE_HTTPS}"
curl -skf "${BASE_HTTPS}/fast" >/dev/null && echo "[OK] HTTPS GET /fast"

if (( LIGHT_LOAD == 1 )); then
  if command -v wrk >/dev/null 2>&1; then
    echo "==> Running low-resource load test: wrk -t2 -c10 -d5s ${BASE_HTTP}/fast"
    wrk -t2 -c10 -d5s "${BASE_HTTP}/fast"
  else
    echo "[WARN] wrk not installed; skipping --light-load"
  fi
fi

echo "==> Smoke test finished."
