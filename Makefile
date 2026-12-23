BINARY := bin/probe
VMLINUX_H := bpf/headers/vmlinux.h
BPF_BTF := /sys/kernel/btf/vmlinux

.PHONY: check-env tidy vmlinux generate build test test-race test-bench linux-check lint clean run demo-up demo-down smoke bench bench-quick

check-env:
	@chmod +x scripts/check-env.sh
	@./scripts/check-env.sh

tidy:
	go mod tidy

vmlinux: $(VMLINUX_H)

$(VMLINUX_H):
	@test -f $(BPF_BTF) || (echo "ERROR: $(BPF_BTF) not found (kernel BTF required)" && exit 1)
	@command -v bpftool >/dev/null 2>&1 || (echo "ERROR: bpftool not found" && exit 1)
	@mkdir -p bpf/headers
	@set -e; tmp=$$(mktemp "$(VMLINUX_H).XXXXXX"); trap 'rm -f "$$tmp"' EXIT; \
		bpftool btf dump file $(BPF_BTF) format c > "$$tmp"; \
		mv "$$tmp" "$(VMLINUX_H)"
	@echo "Generated $(VMLINUX_H)"

GOARCH ?= $(shell go env GOARCH)

generate: $(VMLINUX_H)
	cd internal/ebpf && go run github.com/cilium/ebpf/cmd/bpf2go -go-package ebpf -cc clang -cflags "-O2 -g -Wall -Werror" -target $(GOARCH) probe ../../bpf/probe.bpf.c -- -I../../bpf/headers

build: generate
	@mkdir -p bin
	go build -o $(BINARY) ./cmd/probe

# Linux's loader references generated types even during go test and go vet.
# Other platforms can run the Go tests without kernel headers or bpf2go.
ifeq ($(shell go env GOOS),linux)
test test-race lint: generate
endif

test:
	go test -v ./...

test-race:
	go test -race -v ./...

test-bench:
	bash scripts/bench_test.sh

# Explicit opt-in only, for an isolated Linux VM with BPF privileges.
linux-check: build
	go test -c -o bin/probe.test ./cmd/probe
	sh scripts/linux-check.sh

.PHONY: linux-soak
linux-soak: build
	go test -c -o bin/probe.test ./cmd/probe
	sh scripts/linux-soak.sh

lint:
	go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "SKIP: golangci-lint not installed"; \
	fi

run: build
	sudo ./$(BINARY)

demo-up:
	@chmod +x demo/nginx/gen-cert.sh
	@./demo/nginx/gen-cert.sh
	docker compose -f demo/docker-compose.yml up -d --build

demo-down:
	docker compose -f demo/docker-compose.yml down

smoke:
	@chmod +x scripts/smoke-test.sh
	@./scripts/smoke-test.sh

bench:
	@chmod +x scripts/bench.sh
	@./scripts/bench.sh

bench-quick:
	@chmod +x scripts/bench.sh
	@./scripts/bench.sh --quick

clean:
	rm -rf bin/
	rm -f internal/ebpf/*_bpfel.go internal/ebpf/*_bpfel.o internal/ebpf/*_bpfeb.go internal/ebpf/*_bpfeb.o
	rm -f *.test coverage.out
