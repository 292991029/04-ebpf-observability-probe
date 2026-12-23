# 04 - 基于 eBPF 的零侵入可观测性探针（迷你版 Pixie）

> **一句话定位**：无需修改任何业务代码、无需引入语言 SDK、无需重启服务，通过 Linux 内核 eBPF 技术实时透视机器上所有服务的 HTTP / gRPC / MySQL / Redis / HTTPS 流量、延迟分布与服务拓扑。

---

## 1. 为什么做这个项目（核心含金量）

在云原生、SRE、基础架构和安全领域，**eBPF** 是过去几年最炙手可热的底层技术之一：
* 传统监控（OpenTelemetry SDK / Agent）侵入业务代码，不同语言（Go/Java/Python/C++）各维护一套库。
* **eBPF** 直接在 Linux 内核态安全沙箱中挂载钩子（Hook），以极低 CPU 开销（通常 < 2%）捕获全机 syscall、socket 流量与用户态函数调用，实现真正的**跨语言、零侵入**可观测性。

---

## 2. 系统架构设计

```mermaid
flowchart LR
    subgraph Kernel["Linux Kernel Space (内核态)"]
        TP["Tracepoints / Kprobes\n(sys_enter_read / write / tcp_connect)"]
        UP["Uprobes (可选进阶)\n(OpenSSL SSL_read/write / Go TLS)"]
        BPF["eBPF 过滤与状态追踪程序\n(BPF Maps: conn_id -> req_start_ts)"]
        RB["BPF RingBuffer\n(零拷贝高效环形队列)"]
        TP --> BPF
        UP --> BPF
        BPF --> RB
    end

    subgraph User["User Space (用户态控制面)"]
        Loader["CO-RE Loader (Aya / cilium-ebpf)"]
        Parser["L7 协议解析器\n(HTTP/1.1, MySQL, Redis, gRPC)"]
        Agg["实时聚合引擎\n(HDR Histogram 计算 p50/p95/p99)"]
        UI["展示层\n(终端 TUI 仪表盘 / Web 拓扑大屏 + Prometheus)"]
        RB -->|"事件流"| Loader
        Loader --> Parser --> Agg --> UI
    end
```

---

## 3. 核心模块与关键技术细节

### 3.1 内核态采集模块（eBPF C / Rust-Aya）
* **Socket 生命周期追踪**：挂载 `tcp_v4_connect`、`inet_csk_accept`、`tcp_close`，在 BPF HashMap 中维护 `(pid, fd) -> (src_ip, dst_ip, src_port, dst_port)` 映射，自动关联进程名与容器 cgroup ID。
* **数据流与耗时捕获**：挂载 `sys_enter_sendto/write` 与 `sys_exit_recvfrom/read`（或 `sock_ops`），记录请求发起时间戳与返回时间戳，截取前 256~1024 字节载荷送入 `BPF_MAP_TYPE_RINGBUF`。
* **CO-RE（Compile Once – Run Everywhere）**：基于内核 **BTF（BPF Type Format）**，让编译出的单二进制文件无需目标机装内核头文件即可跨内核版本运行。

### 3.2 高阶杀手锏：零配置 HTTPS 明文抓取（Uprobe）
* 原理：HTTPS 流量在进入内核网卡前已经被加密了，内核 socket 只能看到乱码；但应用在调用 `libssl.so` 的 `SSL_write` / `SSL_read`（或 Go 的 `crypto/tls.(*Conn).Write`）那一瞬间，数据还是**明文**。
* 用 `uprobe` / `uretprobe` 挂载到 OpenSSL 或 Go 二进制的 TLS 读写符号上，无需配置 CA 证书和代理，直接拿到加密请求的明文 HTTP 方法、URL 和状态码！

### 3.3 用户态协议解析与聚合
* **L7 协议识别器**：根据特征字节自动判断协议类型：
  * **HTTP/1.1**：解析 `GET/POST/PUT...`、URL、Status Code、Host。
  * **Redis（RESP 协议）**：解析 `GET / SET / HGETALL` 等命令名与耗时。
  * **MySQL 协议**：解析 `COM_QUERY` 提取 SQL 语句，实时抓出慢查询。
* **尾延迟统计**：使用 HDR Histogram 精确计算每个接口、每类 SQL 的 `p50 / p95 / p99 / QPS / 错误率`。
* **可视化呈现**：
  * **终端 TUI 模式**（如 `ratatui` / `bubbletea`）：像 `htop` / `k9s` 一样酷炫，SSH 上去直接看实时流量、慢请求排行。
  * **Web 模式**（可选）：轻量前端画实时服务调用拓扑图（Service Graph）+ 火焰图 / 延迟趋势图。

---

## 4. 推荐技术栈（两条主流路线二选一）

| 路线 | 内核态代码 | 用户态代码 | 特点 |
| :--- | :--- | :--- | :--- |
| **路线 A（推荐，全栈 Rust）** | Rust（`aya-ebpf`） | Rust（`aya` + `ratatui`） | 不用写 C，纯 Rust 共享数据结构，内存安全，单二进制极干净 |
| **路线 B（云原生最主流）** | C（`libbpf` + `vmlinux.h`） | Go（`cilium/ebpf` + `bubbletea`） | 贴合 Cilium / Beyla / Pixie 工业界真实写法，资料最多 |

---

## 5. 方案 1：Windows 本地开发与运行环境搭建指南（Ubuntu 24.04 虚拟机）

> 推荐使用 **Ubuntu 24.04 LTS Server** 虚拟机 + Windows IDE **Remote-SSH** 开发，零内核裁剪坑。

### 第一步：准备虚拟机软件（二选一）
1. **VMware Workstation Pro**（目前个人完全免费，推荐）或 **VirtualBox**。
2. 新建虚拟机配置建议：
   * 镜像：本项目准备下载的 `ubuntu-24.04.5-live-server-amd64.iso`
   * CPU：**2~4 核**（勾选开启虚拟化）
   * 内存：**4 GB**（若同时跑多个 Docker 测试服务可给 6~8 GB）
   * 硬盘：**30 GB**（动态分配，实际初始只占 4~5 GB）
   * 网络：**NAT 模式**（默认可上网）+ 如有需要配置端口转发或桥接，方便 Windows 侧 SSH 连接
   * 安装界面中务必勾选 **`Install OpenSSH server`**！

### 第二步：在 Ubuntu 虚拟机内验证内核 eBPF 支持
SSH 登录进 Ubuntu 后运行以下检查：
```bash
# 1. 查看内核版本（Ubuntu 24.04.5 通常为 6.8 ~ 6.17+）
uname -r

# 2. 确认 BTF 已开启（必须存在该文件，CO-RE 依赖它）
ls -lh /sys/kernel/btf/vmlinux

# 3. 换国内 apt 镜像源（可选，加快装包）并安装 eBPF 工具链
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev linux-tools-common \
    linux-tools-$(uname -r) pkg-config git curl docker.io docker-compose-v2

# 4. 导出当前内核的 vmlinux.h（C 路线需要）
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

### 第三步：本地仿真测试靶场（无线上集群也能完美压测）
在仓库中放一个 `demo/docker-compose.yml`，一键拉起：
* `nginx`（反向代理）
* `api-server`（一个简单 Go/Python HTTP 服务，提供 `/fast`、`/slow`、`/db-query` 接口）
* `mysql` + `redis`
* 用 `wrk -t4 -c50 -d30s http://localhost:8080/db-query` 打流量，同时运行你的探针即可实时观测所有跨服务调用！

---

## 6. 分阶段 MVP 路线图（约 5~7 周）

| 阶段 | 时间 | 核心目标 | 验收标准 |
| :--- | :---: | :--- | :--- |
| **Phase 1** | 第 1 周 | 环境搭通 + 跑通第一个 eBPF 程序（监听全机 `execve` / TCP 连接） | 终端能实时打印进程启动与新建 TCP 连接的四元组 |
| **Phase 2** | 第 2~3 周 | Socket 读写捕获 + RingBuffer + HTTP/1.1 协议解析 | 无需改代码，自动抓取 Nginx/API 的 HTTP Method、Path、Status、延迟 |
| **Phase 3** | 第 4~5 周 | 扩展 MySQL / Redis 协议解析 + Uprobe 抓 OpenSSL HTTPS 明文 | 能抓出慢 SQL、Redis 热点 Key，以及 `curl https://...` 的明文请求 |
| **Phase 4** | 第 6~7 周 | 终端 TUI / Web 拓扑面板 + 性能开销压测报告 | 展示高并发下探针 CPU < 2%、零丢事件，附录制 GIF 与 `docker compose` 演示 |

---

## 7. 怎么秀肌肉（README 必备交付物）

1. **震撼开场 GIF**：左屏跑 `wrk` 压测 + 触发慢 SQL，右屏你的探针实时跳动输出每个接口的 p99 延迟、慢 SQL 明文与服务调用拓扑。
2. **开销基准报告**：开启探针 vs 关闭探针，对 10,000 QPS HTTP 服务做压测对比，证明业务 QPS 损耗 < 2%、p99 延迟增量 < 0.2ms。
3. **排错与内核踩坑笔记**：记录你绕过 eBPF Verifier（验证器循环限制、边界检查、栈大小 512 字节限制）的真实实战经验——面试官必问！

---

## 8. 参考资料

* **Liz Rice《Learning eBPF》**（入门神书，O'Reilly 免费电子版）
* **Aya Book**（`aya-rs.dev`，Rust 写 eBPF 官方权威指南）
* **Grafana Beyla / Pixie / eCapture 源码**：学习如何解析协议与挂载 OpenSSL / Go TLS uprobe
