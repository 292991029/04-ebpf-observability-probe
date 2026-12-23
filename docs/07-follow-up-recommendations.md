# 07 - 后续开发建议与路线图（Follow-up Recommendations）

> **评估基准日期**：2026 年 12 月 23 日  
> **关联记录**：[修复与建议.md](../修复与建议.md) · [Linux验收.md](../Linux验收.md) · [05-聚合器压力实验.md](05-聚合器压力实验.md) · [06-持续负载与内存.md](06-持续负载与内存.md) · [08-security-and-privacy.md](08-security-and-privacy.md)

本文基于目前为止的真实测试证据，客观梳理**已验证边界**、**尚未实测的风险点**以及**按优先级排序的后续开发建议**，避免在核心链路尚未闭环前继续堆叠边缘功能。

---

## 1. 当前验证边界矩阵

| 模块 / 能力 | 状态 | 已有证据 / 缺口说明 |
| :--- | :---: | :--- |
| 内核 eBPF 编译与加载（Linux 6.8） | ✅ 已实机验证 | QEMU 隔离 `6.8.0-139-generic` 通过 `bpftool 7.4.0` + `clang 18.1.3` + `bpf2go` 加载，退出后 BPF link 列表完整还原 |
| HTTP/1.1 回环采集与计数一致性 | ✅ 已实机验证 | 100 次基础回环 + 20,307 次持续负载均满足 `sent == parsed == jsonl`，`ringbuf_drops=0` |
| 聚合器内存控制（稀疏 → HDR） | ✅ 已验证 | 2,048 低频端点堆占用从 279,312 KiB 降至 608.1 KiB；4,096 端点 Linux 持续负载 RSS 稳在 50–62 MiB |
| Prometheus 导出器与基数封顶 | ✅ 已验证 | 单测与 Linux 回环验证 7 项指标及 `{__overflow__}` 共享折叠桶 |
| 离线快照与异常诊断（`cmd/diagnose`） | ✅ 已离线验证 | 合成 20 窗回归及 Linux 回环 2 窗回放通过；已新增 `StreamAnalyzer` 在线闭环接入探针、Prometheus `ebpf_probe_active_incidents` 与 TUI 告警栏（待 Go/Linux 复测）；阈值尚未用真实故障流量校准 |
| Go 协议解析器单测与 `bench_test.sh` | ✅ 已离线验证 | Windows 13 包 51 项竞态单测通过；`bench_test.sh` 离线统计逻辑通过 |
| **OpenSSL 3.x HTTPS（`SSL_read/write[_ex]`）** | ❌ 待实机验证 | QEMU 验收显式禁用了 TLS；尚未在真实 `libssl.so.3`（Ubuntu 24.04 `3.0.13`）上实测明文抓取与密文抑制 |
| **MySQL 慢查询 / Redis 热点 Key 实流量** | ❌ 待实机验证 | 已补齐 MySQL 8.0 `CLIENT_DEPRECATE_EOF` 与 `COM_STMT_PREPARE` 定义包状态机修复及单测，尚未接真实 `mysql:8.0` / `redis:7-alpine` 容器抓包 |
| **Docker Compose 多容器与 `/proc/<pid>/root`** | ❌ 待实机验证 | `demo/docker-compose.yml` 与容器内 `libssl.so` 扫描路径尚未在完整 Ubuntu VM 中拉起测试 |
| **交互式 `bubbletea/v2` TUI** | ❌ 待实机验证 | 仅通过无 TTY/headless 模式与 mock `Model` 单测，尚未在真实终端（含 80×24 小窗口）交互测试 |
| **完整 Ubuntu 原生构建与 `wrk` 基准压测** | ❌ 待实机验证 | 当前 Linux 产物为 Windows 交叉编译 + QEMU 软件模拟，**不代表生产吞吐或真实 `< 2%` CPU / `< +0.2ms` 开销** |

---

## 2. 按优先级排序的后续开发建议

### P0（最高优先级）：闭环核心卖点的真实 Linux 验收
> **目标**：在继续扩展新特性之前，先让原定 MVP 的所有核心承诺拿到真实 Ubuntu 24.04 实测数据。

1. **在完整 Ubuntu 24.04 amd64 虚拟机（原生 Go `>= 1.25` + Docker）执行全链路验收**：
   - `make check-env && make test-race && make build`（补齐原生 Linux 编译与竞态检测证据）；
   - `make demo-up && make smoke` 验证 **Nginx HTTPS (`:8443`)、HTTP、MySQL 慢查询（`COM_STMT_PREPARE`/`EXECUTE` 与 `COM_QUERY`）、Redis `SET`/`GET`** 四条链路同时抓取且无密文重复上报、无 Redis value 泄露；
   - 确认容器内 `libssl.so.3`（Debian/Alpine 路径差异）能被 `internal/discovery` 正确发现并挂载。
2. **完成真实 `make bench-quick` 与 `make bench` 基准压测**：
   - 将实测数据填入 `docs/notes/benchmark-report-template.md`，重点观察 QPS 损耗 `< 2%`、p99 增量 `< 0.2ms`、整机归一化 CPU `< 2%`、负载期中位数 RSS `< 128 MiB` 与 `ringbuf_drops == 0`。
   - 若实测出现丢事件或高 CPU，再针对性调大 RingBuffer、优化热路径锁粒度或采样率。
3. **补齐自动化多协议端到端验收脚本**：
   - 参考 `scripts/linux-check.sh` 思路，在靶场跑通后沉淀一个覆盖 HTTPS / MySQL / Redis 断言的集成脚本。

### P1（真实场景可靠性与长期运行补强）
1. **探针启动前既有长连接的懒发现（Lazy Discovery）**
   - **现状：已实现用户态预填充**（`internal/discovery/proc_sockets*.go` + `Loader.SeedExistingConns`，默认 `--seed-existing=true` 启动时扫描 `/proc/<pid>/fd` 与 `/proc/<pid>/net/tcp{,6}` 预填 `conn_info_map`），**待 Ubuntu 24.04 实机验证**。
2. **同机双侧观测去重与角色归因**
   - **现状：已实现可选客户端镜像去重**（`internal/stream/dedup.go` + `--dedup-same-host`，按 TTL 抑制同机已观测 Server 侧的镜像 Client 事务），**待实机多容器压测验证并确定是否设为默认开启**。
3. **进程级标签预算的宽限期回收（TTL / LRU）**
   - 现状：`Expire()` 已释放过期样本内存，但 `endpoints` / `edges` / `hotKeys` 的 Map Key 仍永久保留以防 Prometheus 序列无界增长。在频繁滚动发布或临时端口场景下，长期运行后旧服务会占满 2,048 个明细名额，迫使新服务落入 `__overflow__`。
   - 建议：先用固定滚动替换用例量化新端点被折叠的比例；再设计带长宽限期（如 1h 空闲）的 Key 回收，并同步调用 Prometheus `DeleteLabelValues` 避免导出侧残留僵尸序列。
4. **容器重启/新建后的 OpenSSL 动态库周期发现**
   - 现状：`discovery.DiscoverOpenSSLLibs` 仅在探针启动时执行一次。目标容器升级或重建后，新进程加载的 `libssl.so`（不同 `(dev, ino)`）不会被自动挂载。
   - 建议：增加轻量后台轮询（如 30s）或 `sched_process_exec` 触发增量发现，对新 inode 自动挂载 uprobe 并在旧容器退出后回收失效 link。
5. **补齐 IPv6 双栈实流量回归**
   - 在 Linux 测试中增加显式 IPv6 回环（`[::1]`）与 IPv4-mapped IPv6（`::ffff:127.0.0.1`）客户端用例，真正实机闭合 `[PIT-002]`。

### P2（体验打磨、诊断校准与展示整理）
1. **交互式 TUI 实机检查**：在真实终端（含 80×24 窄窗口、SSH 断连/SIGWINCH 窗口缩放）验证 `bubbletea/v2` 四视图排版、`/` 过滤输入中文/退格、退出后终端光标与 AltScreen 正常恢复。
2. **用真实故障注入校准离线诊断阈值**：在 `demo` 靶场中构造延迟注入（`/slow` / `?sleep=0.2`）、数据库重启与流量突增，评估 `internal/diagnosis` 当前固定阈值（`M + max(0.6M, 5ms, 6*MAD)` 等）的误报率与漏报率。
3. **补充 `hotKeys` / `cmd/probe` 的可观测细节**：将 `cmd/probe/main.go` 中 `events_emitted` 按事件类型拆分，方便定位异常场景下是 L4 事件激增还是 TLS 抑制失效。
4. **文档与仓库规范微调**：后续版本若继续扩写文档，可统一 `docs/` 编号与命名风格，并补充实机压测数据与终端演示 GIF 至 `README.md`。

### P3（Phase 5 进阶扩展，独立立项评估）
> 以下事项明确超出当前 MVP 边界，仅在 P0 全部闭环后按需启动：
- **Go TLS（`crypto/tls`）明文抓取**：通过解析 Go ELF 与反汇编定位所有 `RET` 指令挂 `uprobe`，规避 goroutine 栈扩容导致 `uretprobe` 崩溃。
- **HTTP/2 & gRPC 解析**：引入二进制帧与 HPACK 动态表状态同步（需评估探针启动时丢失动态表的降级策略）。
- **`fentry` / `fexit` 替代部分 `kprobe`**：在支持的内核上进一步降低钩子调用开销。
- **`io_uring` 网络 I/O** 观测与 **Kubernetes Pod / Service 元数据同步**。
- **轻量 Web 服务拓扑大屏**（或直接提供现成 Grafana Dashboard JSON 复用 Prometheus `/metrics`）。

---

## 3. 后续每次迭代的最低验证门禁

1. **跨平台快速门禁（Windows / Linux 均可）**：
   - `go vet ./...`
   - `go test -race -count=1 ./...`
   - `bash scripts/bench_test.sh`（以及全部 `.sh` 文件 `bash -n`）
2. **Linux 内核与生命周期门禁（隔离测试 VM）**：
   - `make linux-check`（编译、加载、回环计数对账、退出后 `bpftool link` 列表完全还原）
   - 涉及聚合/内存/缓冲区改动时加跑：`make linux-soak` 与 `go run ./cmd/seriesbench`
3. **涉及协议/TLS 改动时**：
   - 在 `demo/docker-compose.yml` 实测 `make smoke` 与对应 `go test -fuzz=... -fuzztime=10s`；
   - 新踩到的内核或 Verifier 问题同步沉淀到 [verifier-pitfalls.md](notes/verifier-pitfalls.md)。
