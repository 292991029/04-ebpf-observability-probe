# 02 - 系统架构与协议规范（System Architecture & Protocol Spec）

> **关联文档**：决策背景与证据见 [01-pre-research-report.md](file:///d:/agy%20develop/04-ebpf-observability-probe/docs/01-pre-research-report.md)；目录、编码与测试规范见 [03-engineering-standards.md](file:///d:/agy%20develop/04-ebpf-observability-probe/docs/03-engineering-standards.md)。  
> **状态**：MVP 架构基线 v1.0（C `libbpf` CO-RE + Go `cilium/ebpf` + TUI + Prometheus）

---

## 1. Goals / Non-Goals / Anti-Goals

### Goals（MVP 必须达成）
1. **零侵入采集**：在不修改业务代码、不挂载 SDK、不重启目标服务的前提下，观测本机及 Docker Compose 容器内的 TCP 连接与 L7 流量。
2. **协议覆盖**：支持 **HTTP/1.1**、**Redis（RESP）**、**MySQL Wire Protocol** 及 **HTTPS（HTTP/1.1 over OpenSSL 3.x/1.1.1）**。
3. **核心指标**：准确输出各服务/接口/命令/SQL 的 `QPS`、`Error Rate`、`p50 / p95 / p99`（HDR Histogram）及慢请求/慢查询明细。
4. **服务拓扑**：自动推导 `(src_service → dst_service, protocol)` 调用边及边上的 QPS / 错误率 / p99。
5. **展示与导出**：内置交互式终端 TUI（`charm.land/bubbletea/v2`），并同步暴露 Prometheus `/metrics` HTTP 端点。
6. **低开销与自监控**：10,000 QPS 压测下探针 CPU `< 2%`、业务 p99 增量 `< 0.2ms`、零丢事件（或丢事件可精确观测告警）。

### Non-Goals（首版明确不做，归入 Phase 5 Backlog）
- **HTTP/2 & gRPC**（涉及多路复用流状态机与 HPACK 动态表同步）。
- **Go TLS / Rustls / BoringSSL 静态链接 TLS** 抓取。
- **Web 前端拓扑大屏** 与持久化时序存储（可由外部 Prometheus + Grafana 承接）。
- **分布式 Trace Context 注入**（不改写用户态报文，保持严格只读旁路）。
- **Kubernetes API Watch / Pod IP 元数据同步**（MVP 聚焦单机与 Docker Compose）。
- **`io_uring` 网络 I/O** 捕获与非 TCP（UDP/QUIC/HTTP3）L7 解析。

### Anti-Goals（即使功能“能跑”也判定为失败）
- **静默丢包**：RingBuffer 满或 Map 满时无计数、无告警，导致用户误以为流量消失。
- **高基数 OOM**：未对 HTTP URL 路径（如 `/users/123456`）、Redis Key、MySQL SQL 字面量做归一化，导致内存与 Prometheus 时间序列无限膨胀。
- **资源泄漏**：探针进程收到 `SIGINT`/`SIGTERM` 退出后，仍在内核残留 eBPF link、uprobe 或 pinned map，或持续拉高目标进程延迟。
- **目标进程崩溃**：因不安全的 `uretprobe` 挂载或越界操作影响被观测业务稳定性。

---

## 2. 端到端系统架构与数据流

```mermaid
flowchart LR
    subgraph Kernel["Linux Kernel Space (eBPF C / CO-RE)"]
        direction TB
        L4["L4 Lifecycle Hooks\n(connect / accept / tcp_close)"]
        SYS["Syscall Tracepoints\n(read/write/sendto/recvfrom/readv/writev)"]
        UP["OpenSSL Uprobes\n(SSL_read/write & _ex variants)"]
        MAPS["BPF Maps\n(conn_info_map / active_* / ssl_fd_map\nscratch_heap / probe_stats / probe_config)"]
        RB["BPF RingBuffer\n(events, 8 MB default)"]
        L4 --> MAPS
        SYS --> MAPS
        UP --> MAPS
        L4 --> RB
        SYS --> RB
        UP --> RB
    end

    subgraph User["User Space (Go / cilium-ebpf)"]
        direction TB
        LDR["Loader & Lifecycle\n(bpf2go / uprobe attach / graceful close)"]
        DISC["Service Discovery\n(cgroup_id / procfs / Docker name)"]
        DEMUX["Event Reader & Demux\n(ringbuf.Reader -> Conn Key)"]
        STREAM["Per-Conn Stream Buffer\n(TX/RX Reassembly, 16KB cap, 60s GC)"]
        PARSE["L7 Classifier & Parsers\n(HTTP/1.1 | Redis RESP | MySQL Wire)"]
        NORM["Normalizer & Slow Filter\n(Path/Key/SQL Fingerprint)"]
        AGG["Metrics & Topology Engine\n(HDR Histogram + Edge Map)"]
        OUT1["Terminal TUI\n(charm.land/bubbletea/v2)"]
        OUT2["Prometheus Exporter\n(/metrics HTTP endpoint)"]

        RB -->|"Zero-copy event stream"| DEMUX
        LDR -.->|"Attach & stats poll"| Kernel
        DISC -.->|"Enrich metadata"| AGG
        DEMUX --> STREAM --> PARSE --> NORM --> AGG
        AGG --> OUT1
        AGG --> OUT2
    end
```

---

## 3. 内核-用户态共享 ABI 与事件契约

> **字节序与对齐铁律**：统一使用主机字节序（x86_64/arm64 **小端序**）；结构体禁止隐式 padding，所有字段显式按自然边界排列并补齐 `pad`，确保 C 与 Go（`binary.LittleEndian` 手工切片解码，避免反射）逐字节完全一致。

### 3.1 枚举与常量定义

```c
#define MAX_PAYLOAD_SIZE 1024
#define TASK_COMM_LEN    16

enum mini_pixie_event_type {
    EVENT_CONN_OPEN  = 1,
    EVENT_CONN_CLOSE = 2,
    EVENT_DATA_TX    = 3, // 明文出向数据 (write/sendto/writev)
    EVENT_DATA_RX    = 4, // 明文入向数据 (read/recvfrom/readv)
    EVENT_TLS_TX     = 5, // OpenSSL SSL_write[_ex] 明文出向
    EVENT_TLS_RX     = 6, // OpenSSL SSL_read[_ex]  明文入向
};

enum conn_role_t {
    ROLE_UNKNOWN = 0,
    ROLE_CLIENT  = 1, // 由 connect() 发起
    ROLE_SERVER  = 2, // 由 accept()  接收
};

enum addr_family_t {
    ADDR_UNKNOWN = 0,
    ADDR_IPV4    = 2,  // AF_INET
    ADDR_IPV6    = 10, // AF_INET6
};
```

### 3.2 核心共享结构体（C 契约）

```c
struct conn_id_t {
    __u32 tgid;      // 进程 ID (用户态 PID)
    __s32 fd;        // 文件描述符
    __u64 conn_seq;  // 单连接单调递增序号，防 FD 复用串流
};

struct sock_tuple_t {
    __u8  src_ip[16]; // IPv4 存前 4 字节（其余置 0）；IPv6 存 16 字节网络序
    __u8  dst_ip[16];
    __u16 src_port;   // 主机序端口
    __u16 dst_port;   // 主机序端口
    __u8  family;     // ADDR_IPV4 / ADDR_IPV6
    __u8  role;       // ROLE_CLIENT / ROLE_SERVER
    __u8  pad[2];
};

// RingBuffer 事件头 + 截断载荷（固定头 104 字节 + 动态提交有效 payload_len 字节）
struct probe_event_t {
    __u64 ts_ns;                     // 0..7   bpf_ktime_get_ns()
    __u64 cgroup_id;                 // 8..15  bpf_get_current_cgroup_id()
    __u64 conn_seq;                  // 16..23 连接唯一序号
    __u32 tgid;                      // 24..27 进程 ID
    __u32 pid;                       // 28..31 线程 ID
    __s32 fd;                        // 32..35 Socket FD (-1 表示尚未完成关联)
    __u32 orig_len;                  // 36..39 原始读写字节数
    __u16 payload_len;               // 40..41 实际拷贝的载荷字节数 (0..MAX_PAYLOAD_SIZE)
    __u8  event_type;                // 42     enum mini_pixie_event_type
    __u8  is_tls;                    // 43     0=plain, 1=OpenSSL TLS
    __u8  comm[TASK_COMM_LEN];       // 44..59 进程短名
    struct sock_tuple_t tuple;       // 60..99 四元组 (40B)
    __u8  pad[4];                    // 100..103 对齐至 8 字节边界（头总计 104B）
    __u8  payload[MAX_PAYLOAD_SIZE]; // 104..1127 截断载荷
};
```

> **变长提交优化**：内核态写入 `scratch_heap` 后，调用 `bpf_ringbuf_output(&events, evt, header_size + payload_len, 0)`（其中 `header_size = 104`，且在 Verifier 可证明范围内裁剪 `payload_len <= MAX_PAYLOAD_SIZE`），避免小包（如 30B Redis 命令）占用完整的 1128B RingBuffer 空间。

*(注：若在 Go 中采用 `encoding/binary.Read` 解码 `probe_event_t` 头部，应配套单元测试校验 `sizeof(struct probe_event_t)` 与字段 `offsetof` 同 Go 侧偏移常量 100% 吻合。)*

---

## 4. BPF Maps 详细规格表

| Map 名称 | 类型 | Key | Value | `max_entries` | 写入 / 读取 / 清理时机 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `conn_info_map` | `BPF_MAP_TYPE_LRU_HASH` | `struct { u32 tgid; s32 fd; }` | `struct conn_info_t` (`conn_seq`, `tuple`, `sock_ptr`, `is_tls`, `last_ts`) | `65536` | `connect`/`accept` 写入；syscall/uprobe 读取；`tcp_close`/`sys_enter_close` 删除；**LRU 自动兜底防异常退出泄漏** |
| `sock_to_conn_map` | `BPF_MAP_TYPE_LRU_HASH` | `u64 sock_ptr` | `struct { u32 tgid; s32 fd; }` | `65536` | 建联时写入，供 `kprobe/tcp_close` 反向定位并清理 `conn_info_map` |
| `active_connect_map` | `BPF_MAP_TYPE_HASH` | `u64 pid_tgid` | `struct connect_args_t` (`fd`, `sock_ptr`) | `10240` | `sys_enter_connect` 写 → `tcp_v4/v6_connect` 补 `sock_ptr` → `sys_exit_connect` 删 |
| `active_accept_map` | `BPF_MAP_TYPE_HASH` | `u64 pid_tgid` | `u64 new_sock_ptr` | `10240` | `kretprobe/inet_csk_accept` 写 → `sys_exit_accept[4]` 读并删 |
| `active_read_args_map` | `BPF_MAP_TYPE_HASH` | `u64 pid_tgid` | `struct rw_args_t` (`fd`, `buf`, `iov`, `iovcnt`, `is_iov`) | `10240` | `sys_enter_{read,recvfrom,readv}` 写 → 对应 `sys_exit_*` 读并删 |
| `active_ssl_args_map` | `BPF_MAP_TYPE_HASH` | `u64 pid_tgid` | `struct ssl_args_t` (`ssl_ptr`, `buf`, `readbytes_ptr`, `is_write`, `is_ex`, `fd`) | `10240` | `uprobe/SSL_{read,write}[_ex]` 写 → syscall 期间填入 `fd` 并抑制密文 → 出口读并删 |
| `ssl_fd_map` | `BPF_MAP_TYPE_LRU_HASH` | `struct { u32 tgid; u64 ssl_ptr; }` | `s32 fd` | `32768` | 首次关联后缓存 `SSL* → fd`，加速后续 TLS 事件；连接关闭或 LRU 淘汰 |
| `scratch_heap` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` (固定 `0`) | `struct probe_event_t` | `1` | 替代栈变量，规避 512B Verifier 栈限制 |
| `events` | `BPF_MAP_TYPE_RINGBUF` | — | 变长 `probe_event_t` | `8 * 1024 * 1024` (8 MB) | 可通过 CLI 参数覆盖（须为 2 的幂次且页对齐） |
| `probe_stats` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` (固定 `0`) | `struct stats_t` (`events_emitted`, `ringbuf_drops`, `map_full_drops`, `truncated_events`, `tls_suppressed`) | `1` | 内核原子累加；用户态每 1s 聚合读取导出 Prometheus 与 TUI |
| `probe_config` | `BPF_MAP_TYPE_ARRAY` | `u32` (固定 `0`) | `struct config_t` (`self_tgid`, `filter_tgid`, `filter_cgroup_id`, `max_payload`, `enable_tls`) | `1` | 启动时由 Go Loader 写入，避免硬编码过滤逻辑（`self_tgid` 用于过滤探针自身流量防自循环） |

---

## 5. 用户态流重组与 L7 协议解析规范

### 5.1 连接流状态机与延迟计算
- **流 Key**：`ConnKey{Tgid, Fd, ConnSeq}`，防止进程复用 FD 后新旧连接数据串流。
- **独立双缓冲**：每个连接维护 `txBuf`、`rxBuf`（单方向上限 **16 KB**，超限则丢弃至下一个边界并累计自监控计数 `stream_overflows`）。
- **连接 GC**：收到 `EVENT_CONN_CLOSE` 立即排空并释放状态；对丢失 close 事件的连接，后台定时器按 **60 秒空闲超时** 回收。
- **请求-响应耗时计算**：
  - **Client 角色（主动 `connect`）**：`latency = rx_response_first_byte_ts - tx_request_last_ts`（记录为出向依赖调用）。
  - **Server 角色（被动 `accept`）**：`latency = tx_response_first_byte_ts - rx_request_last_ts`（记录为入向服务接口耗时）。
  - **同机双侧观测去重**：当靶场中 `nginx → api-server` 同处一台主机时，两侧均会被探针捕获；拓扑引擎按 `(src_ip:src_port, dst_ip:dst_port)` 配对优先采用 **Server 侧延迟**作为服务耗时，或标记观测角色避免重复计入同一条边的 QPS。

### 5.2 协议自动识别器（Sniffer）
按以下严格顺序检查连接的首个完整请求字节前缀，命中后**锁定该连接协议**（直到关闭）：
1. **HTTP/1.1**：前缀匹配 `GET `, `POST `, `PUT `, `DELETE `, `PATCH `, `HEAD `, `OPTIONS `（或响应前缀 `HTTP/1.`）。
2. **Redis（RESP）**：首字节为 `*`（Array）且随后紧跟数字及 `\r\n$`（Bulk String 命令帧），兼容内联 `PING\r\n`。
3. **MySQL Wire Protocol**：满足 4 字节包头（前 3 字节小端长度 `len >= 1 && len <= 16MB`，第 4 字节 `seq == 0`），且第 5 字节 command 属于 `{0x03 COM_QUERY, 0x0e COM_PING, 0x16 COM_STMT_PREPARE, 0x17 COM_STMT_EXECUTE, 0x01 COM_QUIT}`。
4. **Unknown**：连续 3 个数据块均未识别，则标记 `PROTO_UNKNOWN` 并暂停对该连接的深层解析（降低 CPU 浪费）。

### 5.3 各协议解析与归一化规则

| 协议 | 解析字段 | 事务配对机制 | 错误判定 | 归一化 / 脱敏防基数爆炸规则 |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP/1.1** | `method`, `path`, `host`, `status_code` | Keep-Alive **FIFO 请求队列**（支持管线化） | `status_code >= 500`（`4xx` 单独统计或可选计入） | 剥离 Query 参数 `?a=b`；路径段中纯数字、UUID、>=16 位 Hex 统一替换为 `:id`（例：`/orders/98765` → `/orders/:id`） |
| **Redis (RESP)** | `command`（大写）, `key_prefix` | RESP **FIFO 命令队列**（天然支持 Pipelining） | 响应首字节为 `-`（如 `-ERR` / `-WRONGTYPE`） | 仅保留命令名与 Key 的冒号前缀（例：`user:10086:profile` → `user:*`）；不记录 `SET` value 防止泄露敏感信息与爆内存 |
| **MySQL Wire** | `cmd_type`, `sql_fingerprint`, `is_slow` | 4B 包头 + `seq` 状态机；识别 `0x00 OK` / `0xFF ERR` / ResultSet 结束帧 | 首包为 `0xFF`（ERR Packet，提取错误码） | SQL 字面量归一化：字符串/数字替换为 `?`，`IN (1,2,3)` 折叠为 `IN (?)`；**`latency >= 50ms`（可配置）**记入慢查询环形明细池 |

---

## 6. 聚合、拓扑与展示层规范

### 6.1 HDR Histogram 规格
- 区间范围：`1 µs` ～ `60,000,000 µs`（60 秒），有效数字 `3` 位（单直方图内存约几十 KB）。
- **双视图策略**：
  - **TUI 实时窗口**：维护 10 秒/60 秒滚动桶，反映当前压测瞬间的 `p50/p95/p99` 抖动。
  - **Prometheus 累计指标**：导出累计计数与分位/固定 Bucket 直方图。
- 每个进程最多单独跟踪 `2048` 组 `(protocol, service, route_or_cmd)` 标签。其余请求共用一个额外的 `__overflow__` 组，每次折叠都会递增计数。聚合器和 Prometheus 共用标签，状态码分组和直方图桶仍会产生多条时间序列。拓扑独立保留最多 `1024` 条明细边和一条汇总边。

### 6.2 服务发现与拓扑有向边
- 通过 `cgroup_id → container_id → container_name`（优先 Docker 名称，回退 `comm` 进程名）解析服务标识。
- 维护有向边 `EdgeKey{SrcService, DstService, Protocol}`，记录：`qps`、`err_rate`、`p50_ms`、`p95_ms`、`p99_ms`、`active_conns`、`is_tls`。
- 对端若为外部 IP 或未识别容器，以 `ip:port`（如 `10.0.0.5:3306`）作为兜底服务节点名。

### 6.3 Prometheus `/metrics` 契约（默认 `:9090/metrics`）

| 指标名 | 类型 | 标签（严格受控白名单） | 说明 |
| :--- | :--- | :--- | :--- |
| `ebpf_probe_requests_total` | Counter | `service`, `protocol`, `endpoint`, `status_class` | 捕获的 L7 请求总数（`status_class`: `ok`/`4xx`/`5xx`/`err`） |
| `ebpf_probe_request_duration_seconds` | Histogram | `service`, `protocol`, `endpoint` | 请求延迟分布（固定桶：`0.0005`..`10` 秒） |
| `ebpf_probe_slow_queries_total` | Counter | `service`, `protocol` | 超过阈值的慢请求/慢 SQL 计数 |
| `ebpf_probe_active_connections` | Gauge | `protocol`, `tls` | 当前活跃追踪连接数 |
| `ebpf_probe_ringbuf_dropped_total` | Counter | — | 内核 `probe_stats.ringbuf_drops` 累计丢事件数 |
| `ebpf_probe_events_emitted_total` | Counter | `type` | 内核上报事件总数 |
| `ebpf_probe_cardinality_overflow_total` | Counter | — | 超过基数上限被折叠的端点计数 |

### 6.4 终端 TUI（`charm.land/bubbletea/v2`）布局与交互草图

```text
+------------------------------------------------------------------------------+
| mini-pixie v0.1 | Kernel 6.8 (BTF OK) | TLS: OpenSSL 3.0 | CPU: 1.1% Drop: 0 |
| [1] Overview (RED)   [2] Live Traffic   [3] Slow SQL/Hot Keys   [4] Topology |
+------------------------------------------------------------------------------+
| SERVICE       PROTO   ENDPOINT              QPS    ERR%   p50     p95    p99 |
| nginx         HTTPS   GET /api/orders/:id  1420    0.0%  1.2ms   2.8ms  4.1ms|
| api-server    HTTP    GET /db-query         680    0.3%  8.4ms  22.1ms 48.6ms|
| mysql         MYSQL   SELECT * FROM orders  680    0.0%  5.9ms  18.0ms 41.2ms|
| redis         REDIS   GET user:*           2890    0.0%  0.3ms   0.6ms  1.1ms|
+------------------------------------------------------------------------------+
| [Tab/1-4] Switch  [p] Pause  [f] Filter  [s] Sort  [/] Search  [q] Quit      |
+------------------------------------------------------------------------------+
```

- **刷帧节流**：每 `250ms` 从聚合引擎拉取不可变快照（Snapshot），杜绝 UI 渲染与事件消费锁竞争。
- **无 TTY 降级**：支持 `--headless` 模式（仅运行 Prometheus `/metrics` + 结构化 JSON 日志输出），便于 `wrk` 压测脚本与 CI 自动化运行。
