#!/bin/sh
# Use a disposable VM. Other BPF workloads changing links will invalidate
# this comparison, even if the test fixture itself has shut down correctly.
set -eu
before=$(bpftool -j link show)
MINI_PIXIE_PROBE=./bin/probe ./bin/probe.test \
    -test.run '^TestProbe(Loopback|SeriesBudget)$' -test.v -test.timeout=60s
sleep 1
after=$(bpftool -j link show)
if [ "$before" != "$after" ]; then
    echo 'BPF link list changed during the lifecycle test.' >&2
    exit 1
fi
echo 'BPF link list restored after shutdown.'
