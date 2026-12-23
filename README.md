# mini-pixie — 基于 eBPF 的零侵入可观测性探针

> 无需修改业务代码、无需引入语言 SDK、无需重启服务，基于 **C (`libbpf` CO-RE) + Go (`cilium/ebpf` + `bubbletea/v2` + Prometheus)** 实现跨语言零侵入 L4/L7 与 OpenSSL HTTPS 流量观测。

## 当前进度

- [x] 技术预研究与架构/工程规范定稿
- [x] **Phase 1 工程骨架与 L4 TCP 连接追踪实现**（待 Ubuntu 24.04 VM 实机编译与加载验证）
  - 支持 IPv4 / IPv6（含 IPv4-mapped IPv6 `::ffff:x.x.x.x`）TCP 主动建联（`connect`）、被动接收（`accept`/`accept4`）与关闭（`close`/`tcp_close`）事件追踪
  - 采集四元组、`tgid`、`pid`、`fd`、`conn_seq`、`comm`、`cgroup_id`
  - 优雅退出与 `probe_stats`（`events_emitted` / `ringbuf_drops` / `map_full_drops`）汇总输出
- [x] **Phase 2 Syscall 载荷采集 + 流重组 + HTTP/1.1 解析 + 低资源靶场**（待 Ubuntu 24.04 VM 实机验证）
  - 内核态新增 12 个 `read/write/sendto/recvfrom/readv/writev` tracepoint（`enter` O(1) 过滤、`exit` 仅在 `ret > 0` 时上报）
  - 用户态新增协议 Sniffer（HTTP/1.1 → Redis RESP → MySQL Wire）、HTTP/1.1 流式解析器（Keep-Alive、Chunked、截断重同步、路径归一化 `:id`、Fuzzing）与连接流重组器（16 KB 上限、60s GC）
  - 低资源 `demo/docker-compose.yml` 靶场（总内存上限 `< 500 MiB`）与 `scripts/smoke-test.sh`
- [x] **Phase 3 Redis / MySQL 协议解析 + OpenSSL HTTPS 明文抓取**（待 Ubuntu 24.04 VM 实机验证）
  - 内核态新增 8 个 OpenSSL uprobe/uretprobe（同时覆盖 `SSL_write/read` 与 OpenSSL 3.x `SSL_write_ex/read_ex`），采用 Syscall-Stack FD 关联并自动抑制密文重复上报
  - 用户态新增 Redis RESP2/RESP3 基础解析器（支持 Pipelining、Key 前缀脱敏防泄露 Value）与 MySQL Wire 解析器（支持 `COM_QUERY`、`COM_STMT_PREPARE/EXECUTE`、ResultSet、SQL 指纹归一化与慢查询阈值标记）
  - 新增 `internal/discovery` 自动扫描宿主机与容器内 `/proc/<pid>/root/.../libssl.so*`，按 `(dev, ino)` 去重挂载
- [x] **Phase 4 `bubbletea/v2` 四视图 TUI + Prometheus `/metrics` + 聚合引擎 + L3 压测脚本**（待 Ubuntu 24.04 VM 实机验证）
  - 新增 `internal/discovery/service.go`（cgroup v2/v1 容器短 ID 解析与服务名缓存）
  - 新增 `internal/aggregator`（HDR Histogram `1us..60s` 滚动窗口、拓扑有向边、基数上限 `2048` 折叠 `__overflow__`、慢查询与 Redis 热点 Key 统计）
  - 新增 `internal/exporter`（独立 Prometheus Registry 暴露契约 7 项指标于 `:9090/metrics`）
  - 新增 `internal/tui`（`charm.land/bubbletea/v2` AltScreen 四视图仪表盘：`[1]` Overview RED、`[2]` Live Traffic、`[3]` Slow SQL/Hot Keys、`[4]` Topology，支持 `[p]` 暂停、`[s]` 排序、`[/]` 过滤）
  - 新增 `scripts/bench.sh`（支持完整 3 轮与低资源 `--quick` 压测模式）与 `docs/notes/benchmark-report-template.md`

## 文档索引

- [IDEA.md](IDEA.md) — 原始构想
- [docs/01-pre-research-report.md](docs/01-pre-research-report.md) — 技术预研究报告与 ADR-001~004
- [docs/02-system-architecture-spec.md](docs/02-system-architecture-spec.md) — 系统架构、共享 ABI 与协议规范
- [docs/03-engineering-standards.md](docs/03-engineering-standards.md) — 目录结构、编码红线、测试与压测验收规范
- [docs/notes/verifier-pitfalls.md](docs/notes/verifier-pitfalls.md) — eBPF Verifier 与内核排错笔记
- [docs/notes/benchmark-report-template.md](docs/notes/benchmark-report-template.md) — L3 性能压测报告模板

## 快速启动（Ubuntu 24.04 LTS）

```bash
# 1. 安装依赖（首次）
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev linux-tools-common \
  linux-tools-$(uname -r) pkg-config git curl

# 2. 环境自检（确认内核 >= 5.8、BTF、clang、bpftool、Go >= 1.24）
make check-env

# 3. 拉取依赖并生成 go.sum
make tidy

# 4. 运行跨平台 ABI 单元测试
make test-race

# 5. 导出当前内核 vmlinux.h、生成 bpf2go 绑定并编译 bin/probe
make vmlinux
make build

# 6. 运行 Phase 4 交互式 TUI（非 TTY 或 --headless 自动切换文本流）+ Prometheus :9090/metrics
sudo ./bin/probe
# 可选参数：
# sudo ./bin/probe --headless --metrics-addr :9090 --window 10s --enable-tls=true --slow-sql=50ms
# sudo ./bin/probe --ssl-lib=/lib/x86_64-linux-gnu/libssl.so.3
# sudo ./bin/probe --mode l4 --pid <PID> --cgroup-id <ID> --log-level debug

# 查看 Prometheus 指标
curl -s http://127.0.0.1:9090/metrics | grep ebpf_probe_

# 7. 启动低资源测试靶场（总内存上限 < 500 MiB）并执行轻量冒烟/压测
make demo-up
make smoke
make bench-quick                # 低资源快速压测 (-t2 -c20 -d10s)
# make bench                    # 完整 L3 压测 (-t4 -c50 -d30s, 3 轮取中位数)
make demo-down

# 8. 运行 Fuzzing 测试（可选）
go test -fuzz=FuzzParse -fuzztime=10s ./internal/protocol/http1/...

# 9. 验证退出后内核无残留挂载
sudo bpftool link show
```
