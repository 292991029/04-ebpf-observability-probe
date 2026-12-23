# 03 - 工程开发与验收规范（Engineering & Acceptance Standards）

> **关联文档**：技术选型与风险分析见 [01-pre-research-report.md](file:///d:/agy%20develop/04-ebpf-observability-probe/docs/01-pre-research-report.md)；共享 ABI、Map 与协议规范见 [02-system-architecture-spec.md](file:///d:/agy%20develop/04-ebpf-observability-probe/docs/02-system-architecture-spec.md)。

---

## 1. 标准仓库目录结构

```text
04-ebpf-observability-probe/
├── IDEA.md                         # 原始构想文档（只读留档）
├── Makefile                        # 统一构建、生成、测试、靶场与压测入口
├── go.mod / go.sum                 # Go 模块依赖（cilium/ebpf v0.22.0, bubbletea/v2 等）
├── bpf/                            # 内核态 eBPF C 源码
│   ├── headers/
│   │   ├── vmlinux.h               # 通过 bpftool 导出（Git 忽略，或按需提交快照）
│   │   └── common.h                # 与 Go 共享的 ABI 结构体、枚举与常量
│   ├── probe.bpf.c                 # 主入口、Maps 声明与 license
│   ├── sock_trace.bpf.h            # L4 connect/accept/tcp_close 钩子
│   ├── syscall_trace.bpf.h         # read/write/sendto/recvfrom/readv/writev 采集
│   └── openssl_uprobe.bpf.h        # SSL_read/write[_ex] 明文采集与 FD 关联
├── cmd/
│   └── probe/
│       └── main.go                 # CLI flags、权限检查、优雅退出编排
├── internal/
│   ├── ebpf/                       # bpf2go 生成物与加载/卸载/uprobe 挂载封装
│   │   ├── gen.go                  # //go:generate go run github.com/cilium/ebpf/cmd/bpf2go ...
│   │   ├── loader.go               # RingBuffer 读取、配置下发、probe_stats 轮询
│   │   └── abi.go                  # probe_event_t 零反射小端序解码 + 偏移校验
│   ├── discovery/                  # cgroup v2 / procfs / Docker 容器名与 libssl.so.3 发现
│   ├── stream/                     # 连接流缓冲、ConnKey 状态机、60s GC、懒发现
│   ├── protocol/                   # Sniffer 与各 L7 解析器（纯 Go，跨平台可单测）
│   │   ├── http1/
│   │   ├── redis/
│   │   ├── mysql/
│   │   └── testdata/               # Golden Fixture 原始抓包字节流样本
│   ├── aggregator/                 # HDR Histogram、基数保护、慢查询环缓、拓扑边聚合
│   ├── exporter/                   # Prometheus /metrics HTTP 服务
│   └── tui/                        # charm.land/bubbletea/v2 终端仪表盘
├── demo/                           # 本地仿真测试靶场
│   ├── docker-compose.yml          # nginx(HTTP+HTTPS) + api-server + mysql + redis
│   ├── nginx/                      # 配置与自签名 TLS 证书生成脚本
│   └── api-server/                 # /fast, /slow, /db-query, /redis-op 测试接口
├── scripts/
│   ├── check-env.sh                # 校验内核版本、BTF、clang、bpftool、权限
│   └── bench.sh                    # 基线 vs 开探针 wrk 自动化压测脚本
└── docs/
    ├── 01-pre-research-report.md
    ├── 02-system-architecture-spec.md
    ├── 03-engineering-standards.md
    └── notes/
        └── verifier-pitfalls.md    # 内核 Verifier 踩坑笔记（Phase 1 起持续维护）
```

---

## 2. 开发环境与工具链基线

### 2.1 运行模式
- **编码与 L1 单元测试**：Windows IDE 通过 Remote-SSH 连接 Ubuntu 24.04 LTS 虚拟机（推荐 VMware Workstation Pro，2–4 核 CPU，4–8 GB 内存，30 GB 动态磁盘，NAT 网络 + OpenSSH Server）。纯 Go 协议解析器与聚合器单测在 Windows 和 Linux 下均可直接运行。
- **编译 eBPF / 集成测试 / 压测**：全部在 Ubuntu 24.04 LTS 虚拟机内执行。

### 2.2 依赖版本矩阵

| 组件 | 最低要求 | 推荐基线（Ubuntu 24.04） | 校验命令 |
| :--- | :--- | :--- | :--- |
| Linux Kernel | `>= 5.8`（RingBuffer 要求） | `6.8 GA` 或 `7.0 HWE` | `uname -r` |
| 内核 BTF | 必须存在 | `/sys/kernel/btf/vmlinux` | `ls -lh /sys/kernel/btf/vmlinux` |
| Clang / LLVM | `>= 15` | `>= 18`（24.04 默认源） | `clang --version` |
| `libbpf-dev` / `bpftool` | 系统匹配内核 | `linux-tools-$(uname -r)` | `bpftool version` |
| Go | `>= 1.25.0`（`cilium/ebpf v0.22.0` 要求） | `>= 1.25.0` | `go version` |
| Docker Engine + Compose | Compose v2 | `docker.io` + `docker-compose-v2` | `docker compose version` |
| `wrk` | 任意可用版 | `apt install wrk` | `wrk --version` |

### 2.3 标准 `Makefile` 目标契约

| 目标 | 职责 |
| :--- | :--- |
| `make check-env` | 运行 `scripts/check-env.sh`，确认 BTF、Clang、bpftool 与 Go 版本就绪 |
| `make vmlinux` | 在缺少内核头时用 bpftool 生成，成功后才替换目标。换内核时用 `make -B vmlinux` 刷新 |
| `make generate` | 调用 `go generate ./internal/ebpf/...` 触发 `bpf2go` 生成字节码与 Go 绑定（带 `-target amd64`，自动注入 `__TARGET_ARCH_x86`） |
| `make build` | 编译输出 `bin/probe`（依赖 `generate`） |
| `make test` | 运行全部跨平台单元测试（`go test ./...`） |
| `make test-race` | Linux 下先生成绑定，再开启竞态检测（`go test -race ./...`），合并前必过 |
| `make test-bench` | 用固定的 wrk 样本检查单位换算、中位数和负载期常驻内存采样 |
| `make lint` | 运行 `go vet ./...` 与 `golangci-lint run` |
| `make demo-up` / `demo-down` | 一键拉起 / 销毁 `demo/docker-compose.yml` 靶场 |
| `make bench` | 运行 `scripts/bench.sh`，输出基线 vs 开启探针对比报告 |

### 2.4 生成物与 Git 管理规范
- `bpf/headers/vmlinux.h`（体积较大且与开发机内核版本强相关）：默认加入 `.gitignore`，由 `make vmlinux` 本地生成（如未来需跨环境离线编译再按架构单独归档）。
- `bpf2go` 生成的 `*_bpfel.go` 与 `*_bpfel.o`：Phase 1–2 期间可加入 `.gitignore` 并统一由 `make generate` 生成；发布 Release 前通过 CI 编译产物附件交付。
- **Commit 规范**：采用 Conventional Commits，例如 `feat(bpf): track tcp_v6_connect dual-stack sockets`、`fix(mysql): fold IN clause literals for fingerprinting`。

---

## 3. 代码编写规范（强制红线）

### 3.1 eBPF C 强制红线
1. **必须 CO-RE**：读取任何内核结构体字段（如 `struct sock`、`struct task_struct`）必须使用 `BPF_CORE_READ()` 或 `BPF_CORE_READ_INTO()`，禁止直接指针解引用内核结构。
2. **禁止大栈变量**：单个函数内局部变量总大小严格控制在 **128B 以内**（硬上限为 512B）。`struct probe_event_t` 必须从 `scratch_heap`（Per-CPU Array）获取。
3. **显式常量边界裁剪**：每次调用 `bpf_probe_read_user()` / `bpf_ringbuf_output()` 前，必须对长度执行**无符号常量上界保护**：
   ```c
   if (len == 0)
       return 0;
   if (len > MAX_PAYLOAD_SIZE)
       len = MAX_PAYLOAD_SIZE;
   ```
4. **临时 Map 零泄漏**：写入 `active_connect_map`、`active_accept_map`、`active_read_args_map`、`active_ssl_args_map` 的临时记录，必须在对应出口/错误分支执行 `bpf_map_delete_elem()`。
5. **内联与许可证**：公共辅助函数标注 `static __always_inline`；主程序必须声明 `char LICENSE[] SEC("license") = "Dual BSD/GPL";`（否则部分 helper 无法通过加载）。
6. **自监控计数**：每次 `bpf_ringbuf_output()` 失败、Map 更新失败或发生载荷截断，必须在 `probe_stats` 中累加对应字段，禁止静默丢弃。
7. **有界循环**：处理 `readv`/`writev` 的 `iovec` 阵列时限制最大分段数（默认 `MAX_IOVEC_COUNT = 4`），避免触发 Verifier 指令数上限。

### 3.2 Go 用户态工程规范
1. **生命周期与优雅退出**：所有后台 Goroutine 必须绑定 `context.Context`。收到 `SIGINT`/`SIGTERM` 时，按严格逆序关闭：`ringbuf.Reader` → 全部 `link.Link`（含 uprobe/kprobe/tracepoint）→ `ebpf.Collection` → HTTP server / TUI 终端恢复。
2. **热路径低分配**：`internal/ebpf/abi.go` 使用 `binary.LittleEndian` 直接解码切片，避免 `encoding/binary.Read` 反射；协议解析路径复用缓冲切片，减少 GC 压力。
3. **安全与日志**：结构化日志统一使用标准库 `log/slog`；默认禁止将 HTTP Authorization 头、Cookie 或 Redis `SET` value 写入日志/指标/TUI。
4. **并发安全**：`aggregator` 与 `tui` 间通过只读快照（Snapshot copy）或 `sync.RWMutex` 隔离，全部并发变更路径必须通过 `go test -race`。

---

## 4. 分层测试与性能压测规范

### 4.1 L1 单元测试（跨平台，Windows / Linux 均必跑）
- **ABI 对齐校验**：通过常量表断言 Go 解码器偏移与 `docs/02-system-architecture-spec.md` 第 3.2 节逐字段一致。
- **Golden Fixture 协议测试**（`internal/protocol/*/testdata/`）：
  - **HTTP/1.1**：单包请求、Header/Body 拆包、Keep-Alive 连续请求、500 错误、Chunked 响应、路径归一化（`/users/12345` 与 UUID）。
  - **Redis（RESP）**：`GET`/`SET`/`HGETALL`、Pipelining 批量请求、`-ERR` 响应、Key 前缀脱敏。
  - **MySQL Wire**：`COM_QUERY`、`COM_STMT_PREPARE`/`EXECUTE`、`OK`/`ERR`/多包 ResultSet、SQL 指纹与慢查询阈值判定。
- **模糊测试（Fuzzing）**：为每个解析器补充 `FuzzParse(f *testing.F)`，确保任意随机/畸形字节流不会 panic 或死循环（CI/交付前至少各运行 `10s`）。

### 4.2 L2 集成测试（Ubuntu VM + `demo/docker-compose.yml`）
靶场组件契约：
- **`nginx`**：暴露 HTTP `:8080` 与自签名 HTTPS `:8443`（动态链接宿主机/镜像内 `libssl.so.3`），反向代理至 `api-server`。
- **`api-server`**：提供 4 个固定接口：
  - `GET /fast`：直接返回 `200 OK`（供高并发 QPS 基线压测）。
  - `GET /slow`：休眠 `120ms` 后返回 `200 OK`（验证 p99 抖动捕获）。
  - `GET /db-query`：执行 MySQL `SELECT`（含慢查询参数 `?sleep=0.08`）。
  - `GET /redis-op`：执行 Redis `SET` + `GET`（验证热点 Key 与 RESP 解析）。
- **`mysql`**（8.0）与 **`redis`**（7.x）：通过内部 bridge 网络互联。

冒烟验收检查项：
- `curl http://localhost:8080/fast` → 探针捕获 HTTP `GET /fast 200`。
- `curl -k https://localhost:8443/fast` → 探针捕获 HTTPS 明文（`is_tls=1`），无密文乱码重复上报。
- `curl "http://localhost:8080/db-query?sleep=0.08"` → 探针捕获 `SELECT ...` 归一化指纹并触发慢查询告警。
- `curl http://localhost:8080/redis-op` → 探针捕获 `SET`/`GET` 命令且不泄露 value 内容。

### 4.3 L3 性能压测规范（`scripts/bench.sh`）
- **压测命令基准**：
  ```bash
  # 针对纯内存 /fast 接口进行对比压测（避免 DB 锁掩盖探针自身开销）
  wrk -t4 -c50 -d30s http://localhost:8080/fast
  ```
- **对比方式**：先跑 10s 预热；分别采集 **A 组（关闭探针）** 与 **B 组（开启探针 `--headless` 模式，避免 TUI 渲染干扰）** 各 3 轮取中位数。
- **验收口径与红线**：

| 指标 | 计算口径 | MVP 通过阈值 |
| :--- | :--- | :---: |
| **业务 QPS 损耗** | `(QPS_A - QPS_B) / QPS_A` | **`< 2.0%`** |
| **业务 p99 延迟增量** | `p99_B - p99_A` | **`< 0.2 ms`** |
| **探针自身 CPU 占用** | `pidstat` 采集 30s 均值（**按整机总核归一化口径**，报告中同时注明单核占比） | **`< 2.0%`** |
| **探针常驻内存 (RSS)** | 每轮压测中点取 `VmRSS`，统一换算为十进制 MB，三轮取中位数 | **`< 128 MB`** |
| **内核丢事件数** | `ebpf_probe_ringbuf_dropped_total` 增量 | **`== 0`** |

- **压测报告必备表头**：记录内核版本、VM vCPU/内存规格、Go 版本、RingBuffer 大小、A/B 三轮原始数据与中位数。

---

## 5. 分阶段里程碑验收门禁

| 阶段 | 周期参考 | 核心交付物 | 可量化验收门禁 |
| :--- | :---: | :--- | :--- |
| **Phase 1：骨架与 L4** | 第 1 周 | `check-env.sh`、`Makefile`、C/Go 骨架、L4 `connect`/`accept`/`tcp_close` 追踪 | 1. `/sys/kernel/btf/vmlinux` 就绪；<br>2. 终端实时打印新建 IPv4/IPv6（含 mapped）TCP 四元组、`tgid`、`comm`、`cgroup_id`；<br>3. `Ctrl+C` 退出后 `bpftool link show` 无残留 |
| **Phase 2：RingBuffer + HTTP/1.1** | 第 2–3 周 | Syscall Tracepoints（含 `readv`/`writev`）、`probe_event_t` ABI、流重组、HTTP/1.1 解析与归一化、L1 单测 | 1. `go test -race ./...` 全绿 + HTTP fuzz 无 panic；<br>2. 对 `demo` 靶场打流能准确抓取 Method/Path/Status/延迟；<br>3. `/users/123` 与 `/users/456` 正确合并为 `/users/:id` |
| **Phase 3：MySQL/Redis + OpenSSL TLS** | 第 4–5 周 | MySQL/Redis 解析器、慢查询检测、OpenSSL `SSL_read/write[_ex]` uprobe + FD 关联 | 1. 抓出 `mysql` 慢查询 SQL 指纹与 `redis` 热点命令；<br>2. `curl -k https://localhost:8443/fast` 抓出 HTTP 明文且无密文重复事件；<br>3. 靶场容器重启/替换后能自动重挂载 `libssl.so.3` |
| **Phase 4：TUI + Prometheus + 压测交付** | 第 6–7 周 | `bubbletea/v2` 四视图 TUI、`/metrics` 导出、L3 压测报告、演示 GIF、`verifier-pitfalls.md` | 1. 4 个 TUI Tab 流畅切换（250ms 节流）；<br>2. `curl :9090/metrics` 包含全部契约指标；<br>3. 达成第 4.3 节 L3 压测全部红线（QPS 损耗 < 2%、零丢事件） |
| **Phase 5：可选进阶（Backlog）** | 按需 | Go TLS（ELF `RET` 指令 uprobe）、HTTP/2 & gRPC 解析、Web 服务拓扑大屏、K8s Metadata | 独立立项并更新本规范后再启动 |

---

## 6. 附录：`docs/notes/verifier-pitfalls.md` 排错记录模板

每当在 Ubuntu VM 调试期间遇到 eBPF Verifier 拒绝加载或 uprobe/kprobe 异常时，按以下模板沉淀至 `docs/notes/verifier-pitfalls.md`：

```markdown
### [PIT-001] 标题简述（例：bpf_ringbuf_output 触发 R2 min value is negative）
- **环境**：Kernel 6.8.0-xx / Clang 18.x / cilium-ebpf v0.22.0
- **报错日志关键行**：粘贴 Verifier 拒绝的关键 3–5 行
- **根因分析**：说明 Verifier 推断的值域/空指针/栈大小问题
- **修复方式**：给出修复前后的关键代码片段 diff
- **验证结果**：重新加载与测试通过截图/输出摘要
```
