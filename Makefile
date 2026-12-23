BINARY := bin/probe
VMLINUX_H := bpf/headers/vmlinux.h
BPF_BTF := /sys/kernel/btf/vmlinux

.PHONY: check-env tidy vmlinux generate build test test-race lint clean run demo-up demo-down bench

check-env:
	@chmod +x scripts/check-env.sh
	@./scripts/check-env.sh

tidy:
	go mod tidy

vmlinux:
	@test -f $(BPF_BTF) || (echo "ERROR: $(BPF_BTF) not found (kernel BTF required)" && exit 1)
	@command -v bpftool >/dev/null 2>&1 || (echo "ERROR: bpftool not found" && exit 1)
	@mkdir -p bpf/headers
	bpftool btf dump file $(BPF_BTF) format c > $(VMLINUX_H)
	@echo "Generated $(VMLINUX_H)"

generate:
	@test -f $(VMLINUX_H) || $(MAKE) vmlinux
	go generate ./internal/ebpf/...

build: generate
	@mkdir -p bin
	go build -o $(BINARY) ./cmd/probe

test:
	go test -v ./...

test-race:
	go test -race -v ./...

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
	@if [ -f demo/docker-compose.yml ]; then \
		docker compose -f demo/docker-compose.yml up -d; \
	else \
		echo "TODO: demo/docker-compose.yml will be added in Phase 2"; \
	fi

demo-down:
	@if [ -f demo/docker-compose.yml ]; then \
		docker compose -f demo/docker-compose.yml down; \
	else \
		echo "TODO: demo/docker-compose.yml will be added in Phase 2"; \
	fi

bench:
	@if [ -x scripts/bench.sh ]; then \
		./scripts/bench.sh; \
	else \
		echo "TODO: scripts/bench.sh will be added in Phase 4"; \
	fi

clean:
	rm -rf bin/
	rm -f internal/ebpf/*_bpfel.go internal/ebpf/*_bpfel.o internal/ebpf/*_bpfeb.go internal/ebpf/*_bpfeb.o
	rm -f *.test coverage.out
