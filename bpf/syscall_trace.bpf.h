#ifndef __MINI_PIXIE_SYSCALL_TRACE_BPF_H__
#define __MINI_PIXIE_SYSCALL_TRACE_BPF_H__

/*
 * Phase 2 syscall payload capture.
 *
 * Strategy: enter tracepoints perform an O(1) lookup against conn_info_map to
 * skip non-socket FDs (files, pipes, stdout). Exit tracepoints emit payload
 * bytes only when ctx->ret > 0, preventing duplicate TX events caused by
 * non-blocking socket retries (-EAGAIN).
 */

static __always_inline int handle_rw_enter(
	__s32 fd,
	__u64 buf_ptr,
	__u32 is_iov,
	__u32 iovcnt)
{
	if (fd < 0 || buf_ptr == 0)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);

	struct conn_key_t ckey = {
		.tgid = tgid,
		.fd = fd,
	};
	struct conn_info_t *info = bpf_map_lookup_elem(&conn_info_map, &ckey);
	if (!info)
		return 0;

	if (!should_trace(tgid, bpf_get_current_cgroup_id()))
		return 0;

	/*
	 * Pixie-style syscall-stack correlation: if this thread is inside an active
	 * OpenSSL SSL_read/write[_ex] or handshake call, bind SSL* -> fd and suppress
	 * ciphertext emission at the syscall layer to avoid duplicate encrypted events.
	 */
	struct ssl_args_t *ssl = bpf_map_lookup_elem(&active_ssl_args_map, &pid_tgid);
	if (ssl) {
		ssl->fd = fd;
		info->is_tls = 1;
		struct ssl_fd_key_t skey = {
			.tgid = tgid,
			.pad = 0,
			.ssl_ptr = ssl->ssl_ptr,
		};
		bpf_map_update_elem(&ssl_fd_map, &skey, &fd, BPF_ANY);
		stat_inc_tls_suppressed();
		return 0;
	}

	/* Also suppress post-handshake TLS control records (e.g., NewSessionTicket / close_notify). */
	if (info->is_tls) {
		stat_inc_tls_suppressed();
		return 0;
	}

	struct rw_args_t args = {
		.fd = fd,
		.is_iov = is_iov,
		.buf_ptr = buf_ptr,
		.iovcnt = iovcnt,
		.pad = 0,
	};
	if (bpf_map_update_elem(&active_rw_args_map, &pid_tgid, &args, BPF_ANY) < 0)
		stat_inc_map_drop();

	return 0;
}

static __always_inline int handle_rw_exit(
	struct trace_event_raw_sys_exit *ctx,
	__u8 event_type)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct rw_args_t *args_p = bpf_map_lookup_elem(&active_rw_args_map, &pid_tgid);
	if (!args_p)
		return 0;

	struct rw_args_t args = *args_p;
	bpf_map_delete_elem(&active_rw_args_map, &pid_tgid);

	if (ctx->ret <= 0)
		return 0;

	__u32 tgid = (__u32)(pid_tgid >> 32);
	struct conn_key_t ckey = {
		.tgid = tgid,
		.fd = args.fd,
	};
	struct conn_info_t *info = bpf_map_lookup_elem(&conn_info_map, &ckey);
	if (!info || info->is_tls)
		return 0;

	info->last_ts = bpf_ktime_get_ns();
	emit_data_event(
		event_type,
		pid_tgid,
		bpf_get_current_cgroup_id(),
		args.fd,
		info,
		&args,
		(__u64)ctx->ret);
	return 0;
}

/* ---------------- TX Path (write / sendto / writev) ---------------- */

SEC("tracepoint/syscalls/sys_enter_write")
int tp_sys_enter_write(struct trace_event_raw_sys_enter *ctx)
{
	return handle_rw_enter((__s32)ctx->args[0], (__u64)ctx->args[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_exit_write")
int tp_sys_exit_write(struct trace_event_raw_sys_exit *ctx)
{
	return handle_rw_exit(ctx, EVENT_DATA_TX);
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int tp_sys_enter_sendto(struct trace_event_raw_sys_enter *ctx)
{
	return handle_rw_enter((__s32)ctx->args[0], (__u64)ctx->args[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_exit_sendto")
int tp_sys_exit_sendto(struct trace_event_raw_sys_exit *ctx)
{
	return handle_rw_exit(ctx, EVENT_DATA_TX);
}

SEC("tracepoint/syscalls/sys_enter_writev")
int tp_sys_enter_writev(struct trace_event_raw_sys_enter *ctx)
{
	return handle_rw_enter((__s32)ctx->args[0], (__u64)ctx->args[1], 1, (__u32)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_exit_writev")
int tp_sys_exit_writev(struct trace_event_raw_sys_exit *ctx)
{
	return handle_rw_exit(ctx, EVENT_DATA_TX);
}

/* ---------------- RX Path (read / recvfrom / readv) ---------------- */

SEC("tracepoint/syscalls/sys_enter_read")
int tp_sys_enter_read(struct trace_event_raw_sys_enter *ctx)
{
	return handle_rw_enter((__s32)ctx->args[0], (__u64)ctx->args[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_exit_read")
int tp_sys_exit_read(struct trace_event_raw_sys_exit *ctx)
{
	return handle_rw_exit(ctx, EVENT_DATA_RX);
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int tp_sys_enter_recvfrom(struct trace_event_raw_sys_enter *ctx)
{
	return handle_rw_enter((__s32)ctx->args[0], (__u64)ctx->args[1], 0, 0);
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int tp_sys_exit_recvfrom(struct trace_event_raw_sys_exit *ctx)
{
	return handle_rw_exit(ctx, EVENT_DATA_RX);
}

SEC("tracepoint/syscalls/sys_enter_readv")
int tp_sys_enter_readv(struct trace_event_raw_sys_enter *ctx)
{
	return handle_rw_enter((__s32)ctx->args[0], (__u64)ctx->args[1], 1, (__u32)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_exit_readv")
int tp_sys_exit_readv(struct trace_event_raw_sys_exit *ctx)
{
	return handle_rw_exit(ctx, EVENT_DATA_RX);
}

#endif /* __MINI_PIXIE_SYSCALL_TRACE_BPF_H__ */
