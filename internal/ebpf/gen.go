package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target $GOARCH probe ../../bpf/probe.bpf.c -- -I../../bpf/headers
