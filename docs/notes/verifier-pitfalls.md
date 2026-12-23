# eBPF Verifier 与内核实战踩坑笔记

> 本文件按 [03-engineering-standards.md](file:///d:/agy%20develop/04-ebpf-observability-probe/docs/03-engineering-standards.md) 第 6 节模板持续沉淀。  
> Phase 1 实机调试过程中遇到的 Verifier 拒绝日志、CO-RE 兼容问题与 uprobe 异常均按时间追加于此。

---

### [PIT-000] 前置设计规避：`vmlinux.h` 缺失用户态地址族与错误码宏
- **环境**：设计预研阶段（Ubuntu 24.04 / Linux 6.8+ / `bpftool btf dump`）
- **潜在报错**：`error: use of undeclared identifier 'AF_INET'` / `'AF_INET6'` / `'EINPROGRESS'`
- **根因分析**：由 BTF 导出的 `vmlinux.h` 仅包含内核类型定义（structs/enums/typedefs），不包含 `#define` 预处理宏（如 `<sys/socket.h>` 中的 `AF_INET`、`errno.h` 中的 `EINPROGRESS`）。同时在 eBPF C 中直接 `#include <sys/socket.h>` 易与 `vmlinux.h` 发生类型重定义冲突。
- **修复方式**：在 `bpf/headers/common.h` 中对 `AF_INET (2)`、`AF_INET6 (10)`、`EINPROGRESS (115)` 做 `#ifndef` 兜底宏定义，不引入用户态系统头文件。
- **验证结果**：待 Ubuntu 24.04 VM 运行 `make generate` 实机验证。

---

### [PIT-001] 前置设计规避：非阻塞 `connect()` 返回 `-EINPROGRESS` 导致漏抓建联
- **环境**：设计预研阶段（Nginx / Go / Async I/O 常见模式）
- **潜在问题**：仅在 `sys_exit_connect` 判断 `ret == 0` 时，会漏掉绝大多数高并发框架的非阻塞 TCP 连接建立。
- **根因分析**：Nginx、Go netpoller、Netty 等将 socket 设为 `O_NONBLOCK`，调用 `connect()` 发起三次握手后立即返回 `-115`（`-EINPROGRESS`）。
- **修复方式**：在 `tp_sys_exit_connect` 中同时放行 `ret == 0 || ret == -EINPROGRESS`，且确保此前已通过 `kp_tcp_v4_connect` / `kp_tcp_v6_connect` 成功捕获 `struct sock *` 并完成 `extract_sock_tuple`。
- **验证结果**：待 Ubuntu 24.04 VM 实机验证 `curl` / Go 客户端连接捕获。

---

### [PIT-002] 前置设计规避：Go / Java 在 Linux 默认使用双栈 `AF_INET6` Socket
- **环境**：设计预研阶段（Ubuntu 24.04）
- **潜在问题**：仅挂载 `kprobe/tcp_v4_connect` 会漏掉 Go/Java 访问 IPv4 地址时的出向连接。
- **根因分析**：Go/Java 运行时在启用 IPv6 的 Linux 主机上默认创建 `AF_INET6` 双栈 Socket，IPv4 目标会被映射为 `::ffff:x.x.x.x` 并走 `tcp_v6_connect`。
- **修复方式**：内核态同时挂载 `kprobe/tcp_v4_connect` 与 `kprobe/tcp_v6_connect`，事件结构统一使用 16 字节 IP 数组；用户态 `internal/ebpf/abi.go` 通过 `netip.Addr.Unmap()` 将 IPv4-mapped IPv6 自动规范化为标准 IPv4。
- **验证结果**：已编写跨平台单元测试 `TestDecodeEvent_IPv6AndMappedIPv4` 覆盖解码逻辑；内核钩子待 Ubuntu 24.04 VM 实机验证。

---

### [PIT-003] 前置设计规避：Verifier 非关系型区间追踪导致 `iovec` 变长拷贝越界误报
- **环境**：Phase 2 设计与编码阶段（Linux 6.8+ / Clang 18+）
- **潜在报错**：`R2 min value is negative` 或 `invalid access to map value, value_size=1128 off=1127 size=1024`
- **根因分析**：eBPF Verifier 不保留 `dst_off` 与 `remaining = MAX_PAYLOAD_SIZE - dst_off` 之间的算术关系约束；调用 `bpf_probe_read_user(evt->payload + dst_off, chunk, ...)` 或 `bpf_ringbuf_output(..., total_size, 0)` 时容易被拒绝。
- **修复方式**：
  1. 在 `struct scratch_buf_t` 尾部增加 `verifier_pad[MAX_PAYLOAD_SIZE]` 保护区，并将 `dst_off = copied & (MAX_PAYLOAD_SIZE - 1)`；
  2. 对 `to_copy` / `chunk` / `total_size` 使用 `barrier_var()` 阻断 Clang 激进重优化，并做无符号双边边界裁剪。
- **验证结果**：待 Ubuntu 24.04 VM 执行 `make build` 与 `sudo ./bin/probe` 验证。

---

### [PIT-004] 前置设计规避：非阻塞 socket `write()`/`sendto()` 触发 `-EAGAIN` 造成重复 TX
- **环境**：Phase 2 设计与编码阶段（Nginx / Go netpoller 高并发场景）
- **潜在问题**：若在 `sys_enter_write` 直接拷贝并上报出向数据，非阻塞 socket 缓冲区满时返回 `-EAGAIN` 后业务会重试同一载荷，导致用户态重复计数与 FIFO 错位。
- **根因分析**：`sys_enter_*` 无法预知内核实际接收字节数，只有 `sys_exit_*` 的 `ctx->ret` 才是真实成功写入长度。
- **修复方式**：`sys_enter_*` 仅经 `conn_info_map` O(1) 过滤后暂存参数到 `active_rw_args_map`；统一在 `sys_exit_*` 仅当 `ctx->ret > 0` 时按实际字节数上报并立即删除临时表项。
- **验证结果**：待 Ubuntu 24.04 VM 实机联调验证。

---

### [PIT-005] 前置设计规避：OpenSSL 3.x `_ex` API 漏抓与密文重复上报
- **环境**：Phase 3 设计与编码阶段（Ubuntu 24.04 `libssl3t64` OpenSSL 3.0.13）
- **潜在问题**：
  1. 仅挂载 `SSL_write` / `SSL_read` 会完全漏抓 `curl` 等调用 `SSL_write_ex` / `SSL_read_ex` 的客户端；
  2. 硬编码 `ssl_st -> bio_st -> num` 偏移在 OpenSSL 1.1.1 / 3.0 / 3.2 之间必然失效；
  3. 同时启用 syscall tracepoint 与 OpenSSL uprobe 时，密文与明文会同时送入用户态导致解析错乱。
- **根因分析**：`_ex` 系列返回 `1` 表示成功，真实读写长度写入第 4 参数指针 `size_t *`；且 TLS 加解密发生在用户态调用下层 socket syscall 之前/之后。
- **修复方式**：
  1. 通过 `internal/discovery` 动态检测 ELF 符号表并同时挂载标准与 `_ex` 四个符号（共 8 个 uprobe/uretprobe）；
  2. 在 `handle_rw_enter` 检测 `active_ssl_args_map[pid_tgid]`，绑定 `SSL* -> fd` 写入 `ssl_fd_map` 并立即抑制本次 syscall 密文上报（累计 `tls_suppressed`）。
- **验证结果**：待 Ubuntu 24.04 VM 实机验证 `curl -k https://localhost:8443/fast`。
