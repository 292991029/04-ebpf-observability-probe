# mini-pixie — 基于 eBPF 的零侵入可观测性探针

> 无需修改业务代码、无需引入语言 SDK、无需重启服务，基于 **C (`libbpf` CO-RE) + Go (`cilium/ebpf` + `bubbletea/v2` + Prometheus)** 实现跨语言零侵入 L4/L7 与 OpenSSL HTTPS 流量观测。

## 端点增加后，内存和计数怎样变化

打开[聚合器压力实验](examples/seriesbench/report.html)，可比较 32、2,048 和 4,096 个端点在 1、10、60 秒窗口下的表现。9 组实验共输入 16,276,608 个合成请求，27 次空闲后恢复都通过。详见[实验方法](docs/05-聚合器压力实验.md)。

另外两组在隔离 Linux 内核里运行了实际探针。20,307 次回环请求与解析数、聚合快照逐组一致。查看[持续负载、内存对照与复测命令](docs/06-持续负载与内存.md)，区分 Go 堆占用、进程 RSS 和内核事件丢失。

## 先看一次异常如何恢复

直接打开[中文离线诊断报告](examples/diagnosis/report.html)，无需安装 Go 或加载探针。演示用合成的 20 个时间窗展示基线、异常、数据丢失与恢复。展开逐窗记录，可核对哪两次观测触发了结论。

使用 Go 1.25 或更高版本，可在 Windows 或 Linux 上复跑同一份数据。

```bash
go run ./cmd/diagnose --input examples/diagnosis/windows.jsonl
go run ./cmd/diagnose --demo-normal
```

在隔离 Linux 环境中，探针的 `--snapshot-out` 可把完整的聚合窗口写入新文件，默认关闭。[离线诊断说明](docs/04-offline-diagnosis.md)介绍阈值与输入格式。[Linux 验收记录](Linux验收.md)包含本地 HTTP 回环测试、内存样本和退出检查。

## 当前进度

- [x] 技术预研究与架构/工程规范定稿
- [x] **Phase 1 工程骨架与 L4 TCP 连接追踪实现**（Ubuntu 6.8 内核已验证编译、加载和退出）
  - 支持 IPv4 / IPv6（含 IPv4-mapped IPv6 `::ffff:x.x.x.x`）TCP 主动建联（`connect`）、被动接收（`accept`/`accept4`）与关闭（`close`/`tcp_close`）事件追踪
  - 采集四元组、`tgid`、`pid`、`fd`、`conn_seq`、`comm`、`cgroup_id`
  - 优雅退出与 `probe_stats`（`events_emitted` / `ringbuf_drops` / `map_full_drops`）汇总输出
- [x] **Phase 2 Syscall 载荷采集 + 流重组 + HTTP/1.1 解析 + 低资源靶场**（已验证 100 次 HTTP 回环请求，Docker 多服务场景待测）
  - 内核态新增 12 个 `read/write/sendto/recvfrom/readv/writev` tracepoint（`enter` O(1) 过滤、`exit` 仅在 `ret > 0` 时上报）
  - 用户态新增协议 Sniffer（HTTP/1.1 → Redis RESP → MySQL Wire）、HTTP/1.1 流式解析器（Keep-Alive、Chunked、截断重同步、路径归一化 `:id`、Fuzzing）与连接流重组器（16 KB 上限、60s GC）
  - 低资源 `demo/docker-compose.yml` 靶场（总内存上限 `< 500 MiB`）与 `scripts/smoke-test.sh`
- [x] **Phase 3 Redis / MySQL 协议解析 + OpenSSL HTTPS 明文抓取**（待 Ubuntu 24.04 VM 实机验证）
  - 内核态新增 OpenSSL uprobe/uretprobe（覆盖 `SSL_write/read`、OpenSSL 3.x `SSL_write_ex/read_ex`、握手抑制钩子 `SSL_do_handshake/accept/connect` 以及 `SSL_free` 清理），采用 Syscall-Stack FD 关联、`is_tls` 持续抑制与 `ssl_ptr` 回退隔离，避免密文误解析与并发 `fd=-1` 碰撞
  - 用户态新增 Redis RESP2/RESP3 解析器（覆盖 `%`/`~`/`>`/`,`/`=`/`!` 与 `>16KB` 值流式排空、Key 脱敏及 `EVAL`/`CONFIG`/`ACL` 参数抑制）与 MySQL Wire 解析器（支持服务端握手 Greeting 跳过、`COM_QUERY`、`COM_STMT_PREPARE/EXECUTE`、ResultSet、SQL 注释/十六进制字面量剥离与 UTF-8 安全指纹归一化）
  - 新增 `internal/discovery` 自动扫描宿主机与容器内 `/proc/<pid>/root/.../libssl.so*`（含 `aarch64-linux-gnu` 与带空格路径，过滤 `SHN_UNDEF` 符号），按 `(dev, ino)` 去重挂载
- [x] **Phase 4 `bubbletea/v2` 四视图 TUI + Prometheus `/metrics` + 聚合引擎 + L3 压测脚本**（已验证无界面模式和指标导出，交互 TUI 与完整压测待测）
  - 新增 `internal/discovery/service.go`（cgroup v2/v1 容器短 ID 解析与服务名缓存）
  - 新增 `internal/aggregator`（HDR Histogram `1us..60s` 滚动窗口、拓扑有向边、基数上限 `2048` 折叠 `__overflow__`、慢查询与 Redis 热点 Key 统计）
  - 新增 `internal/exporter`（独立 Prometheus Registry 暴露 `requests_total`、`request_duration_seconds`、`slow_queries_total`、`active_connections`、`ringbuf_dropped_total`、`map_full_drops_total`、`truncated_events_total`、`events_emitted_total`、`cardinality_overflow_total`、`active_incidents` 共 10 项指标于 `127.0.0.1:9090/metrics`）
  - 新增 `internal/tui`（`charm.land/bubbletea/v2` AltScreen 四视图仪表盘：`[1]` Overview RED、`[2]` Live Traffic、`[3]` Slow SQL/Hot Keys、`[4]` Topology，支持 `[p]` 暂停、`[s]` 排序、`[/]` 过滤）
  - 新增 `scripts/bench.sh`（支持完整 3 轮与低资源 `--quick` 压测模式）与 `docs/notes/benchmark-report-template.md`

## 文档索引

- [IDEA.md](IDEA.md) — 原始构想
- [修复与建议.md](修复与建议.md) — 构建、指标和压测修复记录与验证范围
- [docs/01-pre-research-report.md](docs/01-pre-research-report.md) — 技术预研究报告与 ADR-001~004
- [docs/02-system-architecture-spec.md](docs/02-system-architecture-spec.md) — 系统架构、共享 ABI 与协议规范
- [docs/03-engineering-standards.md](docs/03-engineering-standards.md) — 目录结构、编码红线、测试与压测验收规范
- [docs/04-offline-diagnosis.md](docs/04-offline-diagnosis.md) — 基线训练、异常证据与恢复条件
- [聚合器压力实验](docs/05-聚合器压力实验.md) — 九组端点与时间窗口对照
- [持续负载与内存](docs/06-持续负载与内存.md) — 聚合器改动前后对照与 Linux 回环负载
- [Linux 验收记录](Linux验收.md) — 构建、回环流量、进程内存和挂载回收
- [后续开发建议与路线图](docs/07-follow-up-recommendations.md) — 当前验证边界矩阵与 P0–P3 优先级建议
- [安全、隐私与最小权限部署指南](docs/08-security-and-privacy.md) — 暴露面收敛、最小 Capabilities、脱敏边界与上线检查清单
- [docs/notes/verifier-pitfalls.md](docs/notes/verifier-pitfalls.md) — eBPF Verifier 与内核排错笔记
- [docs/notes/benchmark-report-template.md](docs/notes/benchmark-report-template.md) — L3 性能压测报告模板

## 快速启动（Ubuntu 24.04 LTS）

```bash
# 1. 安装依赖（首次）
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev linux-tools-common \
  linux-tools-$(uname -r) pkg-config git curl

# 2. 确认已安装 Go >= 1.25，再检查内核 >= 5.8、BTF、clang 和 bpftool
make check-env

# 3. 按仓库中的 go.mod 和 go.sum 拉取并核对依赖
go mod download
go mod verify

# 4. Linux 下 make 会先导出缺失的内核头，再为测试和构建生成绑定
# 更换内核后可运行 make -B vmlinux 强制刷新头文件
make test-race build

# 5. 用固定样本检查压测统计，无需运行探针或 wrk
make test-bench

# 6. 运行 Phase 4 交互式 TUI（非 TTY 或 --headless 自动切换文本流）+ Prometheus 127.0.0.1:9090/metrics
sudo ./bin/probe
# 可选参数：
# sudo ./bin/probe --headless --redact-logs --metrics-addr 127.0.0.1:9090 --window 10s --workers 4 --seed-existing=true --dedup-same-host=false
# sudo ./bin/probe --enable-tls=true --slow-sql=50ms --ssl-lib=/lib/x86_64-linux-gnu/libssl.so.3
# sudo ./bin/probe --mode l4 --pid <PID> --cgroup-id <ID> --log-level debug

# 查看 Prometheus 指标与探针自诊断状态
curl -s http://127.0.0.1:9090/metrics | grep ebpf_probe_
curl -s http://127.0.0.1:9090/debug/status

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
