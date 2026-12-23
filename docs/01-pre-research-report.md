# 01 - 技术预研究报告（Pre-Research Report）

> **调研基准日期**：2026 年 12 月  
> **目标平台**：Ubuntu 24.04 LTS（Linux 6.8 GA / 7.0 HWE，内置 BTF）  
> **锁定路线**：路线 B — 内核态 C（`libbpf` + `vmlinux.h` CO-RE）+ 用户态 Go（`cilium/ebpf` + `bpf2go` + `bubbletea/v2` + Prometheus）

---

## 核心研究问题与总结论

**主问题**：在 Ubuntu 24.04 LTS 上，如何用 **C（CO-RE）+ Go（`cilium/ebpf`）** 构建一个零侵入、CPU 开销 `< 2%`、同时覆盖 L4 连接拓扑、L7 明文协议（HTTP/1.1、Redis、MySQL）与 OpenSSL HTTPS 明文的 eBPF 可观测性探针，且规避内核 Verifier 与跨版本偏移陷阱？

**子问题**：
1. 内核态连接追踪与 L7 字节流捕获应选 Syscall Tracepoint、Transport Kprobe 还是 Hybrid 方案？
2. OpenSSL 3.x 环境下如何稳定捕获 HTTPS 明文并与 socket FD 可靠关联？
3. 在 `< 2%` CPU 与零丢事件约束下，技术栈版本、数据通道、容器发现与协议范围应如何取舍？

**核心结论（Conclusion First）**：
1. **内核采集采用 Hybrid 混合架构**：L4 连接生命周期通过 `connect`/`accept`/`tcp_close` 组合钩子建立 `(tgid, fd) ↔ struct sock* ↔ 4-tuple` 映射（必须同时覆盖 IPv4 与 IPv6 双栈）；L7 载荷捕获挂在 Syscall Tracepoint 边界（覆盖 `read`/`write`/`sendto`/`recvfrom`/`readv`/`writev`），利用 `conn_info_map` 做 O(1) 过滤，兼顾 ABI 稳定性与多语言通用性。
2. **OpenSSL 3.x 必须同时挂标准与 `_ex` 符号，并优先采用 Syscall-Stack 关联 FD**：Ubuntu 24.04 LTS 默认 OpenSSL 为 `3.0.13`（`libssl3t64`），现代 `curl` 等客户端直接调用 `SSL_write_ex`/`SSL_read_ex`；且 OpenSSL `1.1.1 → 3.0 → 3.2` 内部结构体偏移频繁漂移，不应硬编码 `ssl_st/bio_st` 偏移，而应采用 Pixie 风格的活跃线程标记 + socket syscall 关联法。
3. **Go TLS `uretprobe` 存在崩溃风险，MVP 明确后置**：Go 协程栈动态扩容会破坏内核 `uretprobe` 返回地址，生产级工具（Beyla / eCapture）需反汇编 ELF 在 `RET` 指令挂 `uprobe`。首版聚焦 OpenSSL TLS；Go TLS 与 HTTP/2（gRPC）均列为 Phase 5 扩展。
4. **数据传输与用户态栈已锁定主流稳定组合**：`BPF_MAP_TYPE_RINGBUF`（内核 >= 5.8）+ `cilium/ebpf v0.22.0` + `HdrHistogram/hdrhistogram-go` + `charm.land/bubbletea/v2` + Prometheus `/metrics`。

---

## 1. 议题一：内核态数据捕获与连接追踪方案对比

### 结论
采用 **Hybrid（混合）方案**：传输层/VFS 边界钩子负责 **L4 连接生命周期与四元组映射**，Syscall Tracepoint 负责 **L7 原始字节流采集**，并以 `BPF_MAP_TYPE_LRU_HASH` 存储连接上下文、通过懒发现（Lazy Discovery）补全探针启动前已存在的长连接。

### 对比与证据

| 评估维度 | 纯 Syscall Tracepoint (`sys_enter_read`/`write` 等) | 纯 Transport Kprobe (`tcp_sendmsg`/`tcp_cleanup_rbuf`) | **Hybrid 混合方案（推荐）** |
| :--- | :--- | :--- | :--- |
| **API / ABI 稳定性** | **高**：tracepoint 由内核社区承诺稳定 | **中低**：内部函数签名及 `struct sock` 可能随内核变体变化（CO-RE 可缓解） | **高**：热路径采集基于稳定 tracepoint，连接建联用成熟稳定的 TCP 钩子 |
| **语言与协议无关性** | **高**：所有语言/运行时最终经由 syscall | **高**：均走内核 TCP 协议栈 | **高**：覆盖 Nginx / Go / Python / Java / C++ |
| **非网络 FD 噪声过滤** | 需主动排除普通文件、pipe、stdout | **天然仅含 TCP socket** | **低开销**：仅对已在 `conn_info_map` 登记的 socket `(tgid, fd)` 采集载荷 |
| **IP/Port 四元组获取** | 难（syscall 只看到整数 `fd`） | **容易**（直接访问 `struct sock *`） | **容易**：在 `connect`/`accept` 握手点完成 `(tgid, fd) ↔ struct sock* ↔ 4-tuple` 绑定 |
| **TLS 密文处理** | 仍需配合 OpenSSL `uprobe` | 仍需配合 OpenSSL `uprobe` | **天然协同**：`uprobe` 与 syscall 同属线程调用栈，便于抑制密文重复上报 |
| **Verifier 复杂度** | 低～中 | 中～高（解引用 `msghdr`/`iovec` 指针链） | **可控**：集中处理 `readv`/`writev` 有界循环与 `BPF_CORE_READ` |

**关键工程细节**：
1. **必须覆盖 `readv` / `writev`**：Nginx、Go `net/http`、Java Netty 等高并发服务广泛使用分散/聚集 I/O（`writev`/`readv`），仅挂 `read`/`write` 会严重漏抓响应头或请求体。
2. **双栈 IPv6 与 IPv4-mapped IPv6**：Go/Java 在 Linux 上默认创建 `AF_INET6` 双栈 Socket，IPv4 连接表现为 `::ffff:127.0.0.1`。因此必须同时挂载 `kprobe/tcp_v4_connect` 与 `kprobe/tcp_v6_connect`，且地址结构统一按 16 字节（IPv6）建模，在用户态将 IPv4-mapped IPv6 规范化为 IPv4 展示。
3. **连接关联标准路径**：
   - **主动建联（Client）**：`tracepoint/syscalls/sys_enter_connect`（暂存 `pid_tgid → fd`）→ `kprobe/tcp_v4_connect` / `kprobe/tcp_v6_connect`（或 `kprobe/security_socket_connect`，拿 `struct sock *`）→ `sys_exit_connect`（确认返回 `0` 或 `-EINPROGRESS` 后写入 `conn_info_map`）。
   - **被动接收（Server）**：`kretprobe/inet_csk_accept`（暂存 `pid_tgid → new_sk`）→ `tracepoint/syscalls/sys_exit_accept` / `sys_exit_accept4`（拿到返回 `new_fd` 后写入 `conn_info_map`）。
   - **连接关闭清理**：`kprobe/tcp_close` 与 `tracepoint/syscalls/sys_enter_close`，发出 `EVENT_CONN_CLOSE` 并删除 `conn_info_map` 表项。
4. **探针启动前已有长连接的懒发现（Lazy Discovery）**：对数据库/Redis 连接池等在探针启动前已建立的连接，`conn_info_map` 初始为空。用户态收到未知 `(tgid, fd)` 的首包时可按需读取 `/proc/<tgid>/fd/<fd>` 解析 socket inode 并反查 `/proc/<tgid>/net/tcp[6]` 补全四元组，或者在内核态利用 `bpf_get_current_task_btf()` 作为 Phase 4 可选增强。

### 来源（截至 2026-12）
- [Primary] Pixie 官方博客与架构文档（Syscall 边界采集 + `conn_info_map` 模型）：`px.dev`（截至 2026-12）。
- [Primary] Grafana Beyla 文档（OS socket/TCP 追踪 + TLS uprobe 混合架构）：`grafana.com`（截至 2026-12）。
- [Secondary] eBPF socket tracing 工程实践（`sys_enter_write` vs `tcp_sendmsg` / `tcp_cleanup_rbuf`、`connect`/`accept` FD-to-sock 交接模式）（截至 2026-12）。

---

## 2. 议题二：OpenSSL HTTPS 明文捕获与 FD 关联

### 结论
在 Ubuntu 24.04 LTS 上挂载 OpenSSL 3.x `uprobe`/`uretprobe` 时，**必须同时覆盖 `SSL_write`、`SSL_read`、`SSL_write_ex`、`SSL_read_ex` 四个导出符号**；FD 关联推荐 **Pixie 风格 Syscall-Stack 关联法**（零结构体偏移硬编码），而非硬编码 `ssl_st → bio_st → num` 偏移。**Go TLS** 因 `uretprobe` 协程栈扩容崩溃风险，在 MVP 阶段后置。

### 证据与技术分析

1. **Ubuntu 24.04 LTS 默认 OpenSSL 版本（已核实，截至 2026-12）**
   - 默认安装包：`libssl3t64`，上游版本 **OpenSSL 3.0.13**（Canonical 持续合入安全补丁，不跨大版本漂移）。
   - 典型共享库路径：`/lib/x86_64-linux-gnu/libssl.so.3`（容器内需通过 `/proc/<pid>/root/...` 解析）。
2. **陷阱一：OpenSSL 3.x `_ex` API 导致漏抓**
   - 现代构建的 `curl` 及部分 TLS 客户端直接调用 `SSL_write_ex` / `SSL_read_ex`：
     - `int SSL_write(SSL *s, const void *buf, int num)`
     - `int SSL_write_ex(SSL *s, const void *buf, size_t num, size_t *written)`
     - `int SSL_read(SSL *s, void *buf, int num)`（返回值即为读取字节数）
     - `int SSL_read_ex(SSL *s, void *buf, size_t num, size_t *readbytes)`（**返回值为 `1` 表示成功，实际读取字节数须通过 `uretprobe` 读取第 4 参数指针 `size_t *readbytes`**）
   - 挂载前可通过 `nm -D /lib/x86_64-linux-gnu/libssl.so.3 | grep -E "SSL_(read|write)"` 校验符号存在性。
3. **陷阱二：跨版本结构体偏移漂移**
   - **OpenSSL 1.1.1**：`ssl_st` 与 `bio_st` 布局相对固定。
   - **OpenSSL 3.0**：`BIO` 新增 `libctx` 等字段，原有硬编码偏移全部错位。
   - **OpenSSL 3.2**：`SSL` 结构体新增字段，导致 `rbio`/`wbio` 相对偏移再次移动。
   - 若直接硬编码指针偏移读取 `wbio->num`，跨版本会读到错误 FD（如恒为垃圾值），导致四元组匹配失败。
4. **推荐 FD 关联方案：Syscall-Stack 关联法**
   - `uprobe/SSL_write[_ex]` 与 `uprobe/SSL_read[_ex]` 入口：以 `pid_tgid` 为 Key 写入 `active_ssl_args_map`（记录 `SSL *s`、`buf`、`readbytes_ptr`、`is_write`、`in_ssl=1`）。
   - 当同一线程在 TLS 函数执行期间触发下层 `sys_enter_read/write/sendto/recvfrom`：
     - 发现 `active_ssl_args_map[pid_tgid]` 存在 → 将 `SSL *s` 与当前 `fd` 绑定写入 `ssl_fd_map`，同时**抑制本次 syscall 密文事件上报**（避免重复与乱码噪声）。
   - `uretprobe/SSL_read[_ex]` 与 `uprobe/SSL_write[_ex]`（或在 `SSL_write_ex` 出口按 `*written` 确认实际写入量）：携带已绑定的 `(tgid, fd)`，从 `buf` 安全拷贝明文载荷并打标 `is_tls = 1` 写入 RingBuffer。
5. **为何 Go TLS 后置？**
   - Go 运行时采用可动态扩容的 Goroutine 连续栈（Stack Copy）。内核 `uretprobe` 会篡改调用栈上的返回地址并插入 trampoline；一旦函数执行期间发生栈拷贝/缩容，程序返回时将触发严重异常甚至进程崩溃（SIGSEGV/panic）。
   - 工业界方案（Grafana Beyla / eCapture）需要解析 Go ELF 符号表、反汇编目标函数找到所有 `RET` 指令并逐一挂载 `uprobe`。该复杂度超出 MVP 5–7 周预算，建议作为 Phase 5 独立特性推进。

### 来源（截至 2026-12）
- [Primary] Ubuntu 24.04 LTS / ServerPilot 官方包信息（`libssl3t64` OpenSSL 3.0.13）（截至 2026-12）。
- [Primary] Pixie 官方技术博客（BIO-native SSL 与 syscall 上下文关联方法）：`px.dev`（截至 2026-12）。
- [Primary] `eCapture` GitHub 仓库（OpenSSL 1.0.2/1.1.1/3.x 版本检测与偏移管理机制）：`github.com/gojue/ecapture`（截至 2026-12）。
- [Secondary] Aurva / 技术分析文章（OpenSSL 1.1.1 vs 3.0 `libctx` vs 3.2 `ssl_st` 偏移漂移分析）（截至 2026-12）。
- [Secondary] OpenSSL 3 `curl` `SSL_write_ex` / `SSL_read_ex` uprobe 实战分析（截至 2026-12）。

---

## 3. 议题三：技术栈版本调研与架构决策记录（ADRs）

### ADR-001：内核与用户态技术栈选择（已锁定路线 B）
- **状态**：Accepted（用户已拍板）
- **决策**：内核态采用 **C（`libbpf` + `vmlinux.h` CO-RE）**；用户态采用 **Go（`cilium/ebpf v0.22.0` + `bpf2go`）**。
- **对比**：

| 维度 | 路线 B：C + Go (`libbpf` + `cilium/ebpf`) **[已选]** | 路线 A：全栈 Rust (`aya-ebpf` + `aya`) |
| :--- | :--- | :--- |
| 生态成熟度与参考实现 | 极高（Cilium、Beyla、eCapture 均为 C/Go 范式） | 中高（成长快，但 OpenSSL 3.x / Go TLS 实战案例相对少） |
| Verifier 排错资料 | 最丰富，`bpftool`/`clang` 原生工具链契合 | 需额外理解 LLVM/Rust 生成字节码与 `bpf-linker` 差异 |
| 工具链复杂度 | `clang` + `llvm` + `libbpf-dev` + `go`（稳定版） | 需 `rust nightly` + `bpf-linker` |
| 内存安全与跨端共享结构 | 需严格维护 C struct ↔ Go struct ABI 对齐（`bpf2go` 自动生成辅助） | 纯 Rust 共享 crate，编译期保证内存安全 |

- **依赖基线（截至 2026-12）**：
  - `github.com/cilium/ebpf`：**`v0.22.0`**（最低要求 Go 1.21+，工程规范推荐使用受上游维护的 Go **1.24+**）。
  - `bpf2go` 随 `cilium/ebpf/cmd/bpf2go` 管理，用于 `go generate` 编译 `.bpf.c` 并自动生成嵌入字节码的 Go 加载器代码。

### ADR-002：内核 → 用户态数据传输通道
- **状态**：Accepted
- **决策**：选用 **`BPF_MAP_TYPE_RINGBUF`**，并通过 `github.com/cilium/ebpf/ringbuf` 消费。
- **理由与权衡**：
  - **对比 `BPF_MAP_TYPE_PERF_EVENT_ARRAY`**：Perf Buffer 按 CPU 独立分配环缓冲区，易出现单核爆满而其他核空闲的内存浪费，且跨核事件顺序难以全局保序、需要额外拷贝；RingBuffer（Linux **>= 5.8**）支持跨 CPU 共享内存池、严格全局 FIFO 顺序、`bpf_ringbuf_reserve` + `submit` 减少一次拷贝，与 Ubuntu 24.04 LTS（6.8+ / 7.0 HWE）完美匹配。
  - **代价**：高并发瞬时写满仍可能丢事件，因此必须搭配 `probe_stats` Per-CPU 计数与用户态告警指标。

### ADR-003：用户态统计聚合与展示层选型（已锁定）
- **状态**：Accepted（用户已拍板）
- **决策**：
  - 尾延迟聚合：**`github.com/HdrHistogram/hdrhistogram-go`**（1us ～ 60s，3 位有效数字）。
  - 交互式终端 UI：**`charm.land/bubbletea/v2`**（如 `v2.2.0`，注意 v2 已迁移至 vanity import path **`charm.land/bubbletea/v2`**，不再使用旧的 `github.com/charmbracelet/bubbletea`）。
  - 指标导出：**`github.com/prometheus/client_golang`**（暴露 `/metrics` 端点）。
  - **Web 服务拓扑大屏**：列为可选扩展（Phase 5），不纳入首版 MVP。

### ADR-004：首版 L7 协议范围收敛
- **状态**：Accepted
- **决策**：MVP 支持 **HTTP/1.1**、**Redis（RESP）**、**MySQL Wire Protocol** 及 **HTTPS（HTTP/1.1 over OpenSSL）**；**HTTP/2 & gRPC** 与 **Go TLS** 列为 Non-Goals / Phase 5 Backlog。
- **理由**：HTTP/2 引入二进制帧多路复用、流控及 HPACK 动态压缩表，状态机与探针启动后抓不到连接头表的同步问题复杂度远超 HTTP/1.1，纳入首版会严重挤占内核稳定性与压测调优时间。

### 来源（截至 2026-12）
- [Primary] `github.com/cilium/ebpf` 发布记录（`v0.22.0`、`go.mod` Go 1.21+ 要求、`cmd/bpf2go`、`ringbuf` 包）（截至 2026-12）。
- [Primary] `charm.land/bubbletea/v2` 与 `github.com/charmbracelet/bubbletea` v2 迁移说明（截至 2026-12）。
- [Primary] `github.com/HdrHistogram/hdrhistogram-go` 官方仓库说明（截至 2026-12）。

---

## 4. 议题四：Verifier 约束、容器靶场适配与 `< 2%` CPU 性能预算

### 结论
在 Ubuntu 24.04（`CONFIG_DEBUG_INFO_BTF=y`）上达成 10,000 QPS 下 **探针 CPU < 2%、QPS 损耗 < 2%、p99 增量 < 0.2ms** 的关键，在于“**内核极简过滤与定长截断 + Per-CPU 暂存堆 + 用户态批量异步解析**”。

### 关键技术约束与对策

1. **eBPF Verifier 常见限制与规避**
   - **512 字节栈上限**：禁止在栈上定义 `struct probe_event_t`（超过 1 KB）。对策：使用 `BPF_MAP_TYPE_PERCPU_ARRAY`（`max_entries = 1`）作为 `scratch_heap` 暂存事件。
   - **循环与边界检查**：`readv`/`writev` 的 `struct iovec` 遍历必须使用 `#pragma unroll` 或有界循环（例如最多读取前 4 个 `iovec` 段），每次调用 `bpf_probe_read_user` 前对长度做显式无符号常量上界检查（`if (len > MAX_PAYLOAD_SIZE) len = MAX_PAYLOAD_SIZE;`）。
   - **指针判空与 Map 返回值检查**：所有 `bpf_map_lookup_elem()` 返回值必须判空后再解引用，保证 Verifier 证明安全。
   - **CO-RE 兼容性**：统一使用 `BPF_CORE_READ()` 读取 `struct sock`、`struct task_struct` 等内核字段，杜绝硬编码内核偏移。
2. **Docker Compose 容器靶场跨 Namespace 适配**
   - **容器归属识别**：内核态通过 `bpf_get_current_cgroup_id()` 采集 cgroup v2 ID；用户态维护 `cgroup_id → container_name` 缓存，扫描 `/proc/<pid>/cgroup` 提取 Docker 容器 64 位 ID，并优先通过 Docker API（可选只读挂载 `/var/run/docker.sock`）或静态/进程名映射获取友好服务名（如 `nginx`、`api-server`、`mysql`、`redis`）。
   - **容器内 `libssl.so.3` 挂载**：宿主机路径与容器根文件系统隔离。用户态发现目标容器 PID 后，通过 `/proc/<pid>/root/lib/x86_64-linux-gnu/libssl.so.3`（并回退常见路径如 `/usr/lib/...`）打开 ELF 解析符号，使用 `link.OpenExecutable(path).Uprobe(...)` 挂载并按进程/inode 去重，避免重复挂载同一底层库文件。
3. **10,000 QPS 性能预算拆解（估算模型，待实机压测校准）**
   - **内核事件过滤率**：通过 `conn_info_map` 过滤非目标 FD（普通文件、日志、控制管道），仅保留 TCP socket 数据。
   - **单事件截断上限**：`MAX_PAYLOAD_SIZE = 1024` 字节。在 10k QPS（每请求约 2 次数据事件 ≈ 20k events/s）下，带宽上限约 `20,000 * ~1.1 KB ≈ 22 MB/s`；8 MB RingBuffer 可吸收约 **350ms** 的用户态调度抖动。
   - **用户态优化**：固定单 Goroutine 消费 `ringbuf.Reader` + 有界 Channel 解耦聚合与渲染；TUI 按 `250ms` 节流刷新，避免渲染抢占采集 CPU。

---

## 5. 不确定性声明与失效条件（Uncertainty Statement）

1. **未在实机 VM 验证的项**：
   - 本调研基于 2026-12 公开官方文档与行业实现；目标开发机尚未在 Ubuntu 24.04.5 虚拟机中实际运行 `uname -r`（Ubuntu 24.04 GA 为 **6.8**，24.04.5 HWE 栈为 **Linux 7.0**，两者均默认启用 `CONFIG_DEBUG_INFO_BTF=y`，但仍需在搭建阶段实机核验 `/sys/kernel/btf/vmlinux`）。
   - 10,000 QPS 下的 CPU / 内存 / p99 延迟增量数据当前为工程预算估算，**不是实测基准**；真实数据须在 Phase 4 按 `docs/03-engineering-standards.md` 的 L3 压测流程产出。
2. **单源依赖声明**：
   - `cilium/ebpf v0.22.0` 与 `bubbletea/v2` 的最新版本详情来源于 GitHub/官方发布索引检索，初始化 `go.mod` 时应以 `go get` 实际解析并锁定 `go.sum` 为准。
   - OpenSSL 3.0.13 仅针对 Ubuntu 24.04 官方源 `libssl3t64`；若靶场 Docker 镜像使用 Alpine（musl + 较新 OpenSSL 3.2/3.3）或 Debian 镜像，应以容器内实际 `libssl.so.3` 符号为准。
3. **结论失效条件（若出现以下情况需重新评估方案）**：
   - 目标应用使用 **`io_uring`** 进行异步网络 I/O（绕过传统 `read`/`write` syscall tracepoint），则 L7 采集需下沉至 `tcp_sendmsg`/`io_uring` 专用 tracepoint。
   - 目标应用使用 **OpenSSL 自定义 Memory BIO**（如部分框架只把 OpenSSL 当加解密状态机、自行调度 socket 读写），则 Syscall-Stack 关联法无法直接拿到 `fd`，需回退至基于版本特征的 BIO 偏移表或连接状态关联。
   - 目标应用**静态链接** BoringSSL / Rustls / Go TLS，则挂载 `/lib/.../libssl.so.3` 不会命中，必须直接挂载目标可执行文件或按各自运行时符号适配。
