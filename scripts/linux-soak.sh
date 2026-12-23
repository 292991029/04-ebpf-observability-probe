#!/bin/sh
# Opt in only inside a disposable Linux guest. Each target process is a
# loopback-only HTTP fixture owned by this test.
set -eu
before=$(bpftool -j link show)
result=0
MINI_PIXIE_PROBE=./bin/probe MINI_PIXIE_SOAK=1 ./bin/probe.test \
  -test.run '^TestProbeSoak$' -test.v -test.timeout=32m || result=$?
sleep 1
after=$(bpftool -j link show)
if [ "$before" != "$after" ]; then
    echo 'BPF link list changed during soak test.' >&2
    exit 1
fi
echo 'BPF link list restored after soak test.'
exit "$result"
