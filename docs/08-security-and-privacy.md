# 08 - 安全、隐私与最小权限部署指南（Security & Privacy）

> **关联文档**：[02-system-architecture-spec.md](02-system-architecture-spec.md) · [07-follow-up-recommendations.md](07-follow-up-recommendations.md) · [04-offline-diagnosis.md](04-offline-diagnosis.md)

eBPF 可观测性探针能够旁路捕获宿主机与容器内的网络四元组、HTTP/SQL/Redis 元数据以及 OpenSSL TLS 明文，本身属于**高敏感基础设施组件**。本文单独说明当前版本的暴露面、最小权限部署方案、数据脱敏边界与上线前检查清单。

---

## 1. 威胁模型与网络暴露面

### 1.1 默认监听行为（已收紧）
- 探针内置 HTTP 服务默认绑定 **`127.0.0.1:9090`**（仅限本机回环访问），暴露以下 3 个端点：
  - `GET /metrics`：Prometheus 指标（包含 `service`、`protocol`、归一化 `endpoint` 等标签）；
  - `GET /healthz`：存活状态（退出流程中返回 `503`）；
  - `GET /debug/status`：探针自诊断 JSON（含挂载的 `libssl.so` 路径、内核与流统计、活跃告警摘要）。
- **严禁直接将 `--metrics-addr :9090` 暴露在公网或不可信多租户网段**。如需被外部 Prometheus Server 抓取，必须通过本机反向代理/Sidecar 附加 TLS/mTLS 认证，或使用防火墙/NetworkPolicy 严格限制来源 IP。不需要 HTTP 暴露时可传 `--metrics-addr ""` 完全关闭。

### 1.2 OpenSSL Uprobe 攻击面与稳定性考量
- 挂载 `uprobe`/`uretprobe` 会在目标进程内存映像页触发内核态陷阱，虽然只读拷贝明文且不改写用户态报文，但仍建议：
  - 仅在明确需要观测 HTTPS 明文时开启 `--enable-tls=true`；
  - 生产或高敏机器上优先使用 `--pid` / `--cgroup-id` 限定观测范围，避免对无关系统进程或高吞吐加密服务无差别挂钩；
  - 探针仅以只读方式解析 `/proc/<pid>/root/.../libssl.so*`，不向目标容器文件系统写入任何文件。

---

## 2. 最小权限部署方案（替代完整 `root`）

在 Linux `>= 5.8`（如 Ubuntu 24.04）环境中，生产部署**不建议**长期以完整 `root` 身份运行探针，可按实际启用的功能授予最小 Linux Capabilities：

| 启用能力 | 所需 Capability | 说明 |
| :--- | :--- | :--- |
| 加载 eBPF 程序、RingBuffer 与 Maps | `CAP_BPF` | 核心必需 |
| 挂载 `kprobe` / `kretprobe` / `tracepoint` / `uprobe` | `CAP_PERFMON` | 核心必需（旧内核可能退化要求 `CAP_SYS_ADMIN`） |
| 解除 `RLIMIT_MEMLOCK`（`rlimit.RemoveMemlock()`） | `CAP_SYS_RESOURCE`（或将 `LimitMEMLOCK=infinity`） | 内核 `>= 5.11` 下失败仅记录 Warning 并继续运行，配合 `setcap` / `LimitMEMLOCK=infinity` 可免除此项 |
| 启动扫描其他进程 `/proc/<pid>/fd`（`--seed-existing=true`）与跨容器读取 `/proc/<pid>/root/.../libssl.so*` | `CAP_SYS_PTRACE`、`CAP_DAC_READ_SEARCH` | 可按需开启；若仅通过 `--pid` 观测同用户进程且关闭 `--seed-existing` / `--enable-tls` 则无需授予 |

### 2.1 `setcap` 示例
```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mini-pixie
sudo chown root:mini-pixie /opt/mini-pixie/bin/probe
sudo chmod 0750 /opt/mini-pixie/bin/probe
sudo setcap 'cap_bpf,cap_perfmon,cap_sys_ptrace,cap_dac_read_search+ep' /opt/mini-pixie/bin/probe
```
*(注：上述 `setcap` 与下方 systemd 单元为最小权限部署参考模板，尚未在真实 Ubuntu 24.04 生产宿主机逐项验证；不同内核/容器运行时对 `/proc/<pid>/root` 的访问判定可能略有差异，上线前请以实机日志为准。)*

### 2.2 加固 `systemd` 单元参考模板
```ini
[Unit]
Description=mini-pixie eBPF observability probe
After=network.target

[Service]
User=mini-pixie
Group=mini-pixie
ExecStart=/opt/mini-pixie/bin/probe --headless --redact-logs --metrics-addr 127.0.0.1:9090
Restart=on-failure
RestartSec=5s

LimitMEMLOCK=infinity
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelModules=yes
ProtectControlGroups=read-only
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
```

---

## 3. 数据分级、脱敏边界与已知残留风险

| 数据类别 | 处理方式 | 是否进入指标 / 快照 / 日志 |
| :--- | :--- | :--- |
| HTTP 请求/响应 Body、`Authorization`、`Cookie`、Query 参数（含 `RawTarget`） | 解析器剥离 `?`/`#` 并丢弃 Body，不保存 | **否** |
| Redis `SET` 等命令的 Value 与 `EVAL`/`CONFIG`/`ACL` 参数 | `parseRESPArrayWithSkip` 仅保留命令名与首个 Key，`cmdTakesKey` 屏蔽脚本与配置命令参数 | **否** |
| MySQL SQL 中的字符串/数字/十六进制（`0x...`）字面量、`/* ... */`/`-- ...`/`# ...` 注释、`IN (...)` 列表 | `NormalizeSQL` 剥离注释并替换为 `?` / `IN (?)`（按 Rune 安全截断至 160 字符） | **否** |
| HTTP URL 路径 | 纯数字、UUID、`>= 16` 位 Hex 替换为 `:id` | 是（归一化后） |
| Redis Key | 含 `:` 保留安全前缀并将动态后缀脱敏为 `*`；无 `:` 的含数字/特殊字符/超长动态 Key 脱敏为 `*` | 是（TUI / `/metrics`）；JSONL 快照再做 **SHA-256 截断哈希**（`REDIS-<16hex>`） |
| MySQL SQL 指纹 | 归一化模板（最长 160 字符） | 是（TUI / `/metrics`）；JSONL 快照再做 **SHA-256 截断哈希**（`MYSQL-<16hex>`） |
| 逐条实时请求日志（Headless stdout） | 默认打印摘要；**`--redact-logs` 开启后完全抑制** | 受 `--redact-logs` 控制 |

**已知残留风险（上线前需人工核对）**：
1. **自定义业务 ID 格式**：如 `/orders/ORD20261223ABC`、`usr_9f8a7b` 等非纯数字/非 UUID 路径段当前**不会**被自动折叠，可能同时带来基数上升和业务标识泄露。
2. **MySQL 表名 / 列名 / 进程名**：在 TUI 与 Prometheus `/metrics` 中保留原始表名（如 `orders`）与 `comm` 进程名；对外分享 `/metrics` 或 HTML 报告前需确认不违反内部命名保密要求。
3. **内核瞬时缓冲**：虽然用户态丢弃 Body/Value，但 eBPF 内核采集在截断上限（`MAX_PAYLOAD_SIZE = 1024`）内仍会短暂经由 RingBuffer 传递前 1 KB 明文载荷供协议解析。

---

## 4. 输出文件与内核资源安全

1. **快照文件防护**：`--snapshot-out` 使用 `os.O_WRONLY | os.O_EXCL | os.O_CREATE` 与权限 **`0600`**，拒绝覆盖已有文件或写入宽松权限文件。
2. **退出清理核验**：探针收到 `SIGINT` / `SIGTERM` 后按严格逆序关闭 `ringbuf.Reader` → 全部 `link.Link` → `ebpf.Collection`。维护或异常排查后可执行 `sudo bpftool link show` 确认无残留挂载。
3. **合规与授权**：仅在拥有明确管理权限与审计授权的自有测试机/生产机上运行；涉及多租户业务或个人信息合规（如 PII/GDPR）时，应在网关侧或探针 `--pid`/`--cgroup-id` 边界做明确隔离，并启用 `--redact-logs`。

---

## 5. 预发 / 生产上线前安全检查清单

- [ ] 确认 `--metrics-addr` 绑定 `127.0.0.1:9090`（或已通过 mTLS/防火墙隔离），未裸露 `:9090`。
- [ ] Headless / systemd 常驻运行时已开启 **`--redact-logs`**，避免 stdout/journald 留存逐条明文请求。
- [ ] 已评估是否需要 `--enable-tls=true`；无需抓取 HTTPS 明文时显式设置 `--enable-tls=false`。
- [ ] 已使用 `--pid` / `--cgroup-id` 或进程隔离限制采集范围（避免采集无关高敏服务）。
- [ ] 已校验非 root + 最小 Capabilities 启动正常，且 `systemd` 已配置 `NoNewPrivileges=yes` 与 `ProtectSystem=strict`。
- [ ] 若开启 `--snapshot-out`，确认目录属主受限且文件权限为 `0600`，并配置合理的日志轮转与保留期限。
- [ ] 在目标环境检查实际业务 URL / Redis Key 是否存在未被折叠的自定义敏感标识。
- [ ] 确认 `SIGTERM` 退出后 `sudo bpftool link show` 无残留挂载，且 `/metrics` 与 `/debug/status` 中 `ringbuf_drops`、`map_full_drops`、`truncated_events` 可持续观测。
