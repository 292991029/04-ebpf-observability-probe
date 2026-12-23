#ifndef __MINI_PIXIE_OPENSSL_UPROBE_BPF_H__
#define __MINI_PIXIE_OPENSSL_UPROBE_BPF_H__

/*
 * Phase 3 OpenSSL TLS plaintext capture (1.1.1 / 3.0 / 3.2 compatible).
 *
 * Uses zero hardcoded OpenSSL struct offsets:
 *  - Hooks legacy (SSL_write/SSL_read), OpenSSL 3 _ex APIs, handshake APIs
 *    (SSL_do_handshake/SSL_accept/SSL_connect), and SSL_free cleanup.
 *  - Correlates SSL* -> socket FD via active_ssl_args_map observed during
 *    nested socket syscalls, caching the binding in ssl_fd_map.
 */

#define SSL_OP_HANDSHAKE 2

static __always_inline int handle_ssl_enter(
	void *ssl,
	const void *buf,
	__u32 req_len,
	void *out_len_ptr,
	__u8 is_write,
	__u8 is_ex)
{
	if (!is_tls_enabled() || !ssl || !buf)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u64 cgroup_id = bpf_get_current_cgroup_id();

	if (!should_trace(tgid, cgroup_id))
		return 0;

	struct ssl_args_t args = {
		.ssl_ptr = (__u64)ssl,
		.buf_ptr = (__u64)buf,
		.out_len_ptr = (__u64)out_len_ptr,
		.req_len = req_len,
		.fd = -1,
		.is_write = is_write,
		.is_ex = is_ex,
	};
	if (bpf_map_update_elem(&active_ssl_args_map, &pid_tgid, &args, BPF_ANY) < 0)
		stat_inc_map_drop();

	return 0;
}

static __always_inline int handle_ssl_handshake_enter(void *ssl)
{
	if (!is_tls_enabled() || !ssl)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u64 cgroup_id = bpf_get_current_cgroup_id();

	if (!should_trace(tgid, cgroup_id))
		return 0;

	struct ssl_args_t args = {
		.ssl_ptr = (__u64)ssl,
		.buf_ptr = 0,
		.out_len_ptr = 0,
		.req_len = 0,
		.fd = -1,
		.is_write = 0,
		.is_ex = SSL_OP_HANDSHAKE,
	};
	/* Keep an outer SSL_read/write/accept entry intact if handshake nests. */
	bpf_map_update_elem(&active_ssl_args_map, &pid_tgid, &args, BPF_NOEXIST);
	return 0;
}

static __always_inline int handle_ssl_handshake_exit(void)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct ssl_args_t *args_p = bpf_map_lookup_elem(&active_ssl_args_map, &pid_tgid);
	if (!args_p)
		return 0;

	struct ssl_args_t args = *args_p;
	if (args.is_ex == SSL_OP_HANDSHAKE)
		bpf_map_delete_elem(&active_ssl_args_map, &pid_tgid);

	__u32 tgid = (__u32)(pid_tgid >> 32);
	__s32 fd = args.fd;
	if (fd < 0) {
		struct ssl_fd_key_t skey = {
			.tgid = tgid,
			.pad = 0,
			.ssl_ptr = args.ssl_ptr,
		};
		__s32 *cached_fd = bpf_map_lookup_elem(&ssl_fd_map, &skey);
		if (cached_fd)
			fd = *cached_fd;
	}
	if (fd >= 0) {
		struct conn_key_t ckey = {
			.tgid = tgid,
			.fd = fd,
		};
		struct conn_info_t *info = bpf_map_lookup_elem(&conn_info_map, &ckey);
		if (info) {
			info->is_tls = 1;
			info->last_ts = bpf_ktime_get_ns();
		}
	}
	return 0;
}

static __always_inline int handle_ssl_exit(int ret, __u8 event_type)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct ssl_args_t *args_p = bpf_map_lookup_elem(&active_ssl_args_map, &pid_tgid);
	if (!args_p)
		return 0;

	struct ssl_args_t args = *args_p;
	if (args.is_ex == SSL_OP_HANDSHAKE)
		return 0;
	bpf_map_delete_elem(&active_ssl_args_map, &pid_tgid);

	__u64 actual_len = 0;
	if (!args.is_ex) {
		if (ret <= 0)
			return 0;
		actual_len = (__u64)ret;
	} else {
		/* OpenSSL 3 _ex APIs return 1 on success and optionally write byte count to *out_len_ptr. */
		if (ret != 1)
			return 0;
		if (args.out_len_ptr == 0) {
			/* SSL_write_ex guarantees req_len bytes on success; SSL_read_ex does not. */
			if (!args.is_write)
				return 0;
			actual_len = (__u64)args.req_len;
		} else if (bpf_probe_read_user(&actual_len, sizeof(actual_len), (const void *)args.out_len_ptr) < 0) {
			return 0;
		}
		if (actual_len == 0)
			return 0;
	}

	__u32 tgid = (__u32)(pid_tgid >> 32);
	__s32 fd = args.fd;
	if (fd < 0) {
		struct ssl_fd_key_t skey = {
			.tgid = tgid,
			.pad = 0,
			.ssl_ptr = args.ssl_ptr,
		};
		__s32 *cached_fd = bpf_map_lookup_elem(&ssl_fd_map, &skey);
		if (cached_fd)
			fd = *cached_fd;
	}

	struct conn_info_t *info = NULL;
	if (fd >= 0) {
		struct conn_key_t ckey = {
			.tgid = tgid,
			.fd = fd,
		};
		info = bpf_map_lookup_elem(&conn_info_map, &ckey);
		if (info) {
			info->is_tls = 1;
			info->last_ts = bpf_ktime_get_ns();
		}
	}

	/*
	 * Isolate concurrent unknown-fd TLS streams by encoding ssl_ptr into a
	 * disjoint conn_seq range (bit 63 set; kernel starts at 1, seeded at 1<<62).
	 */
	__u64 fallback_seq = (1ULL << 63) | (args.ssl_ptr & 0x3fffffffffffffffULL);
	emit_tls_event(
		event_type,
		pid_tgid,
		bpf_get_current_cgroup_id(),
		fd,
		fallback_seq,
		info,
		args.buf_ptr,
		actual_len);
	return 0;
}

/* ---------------- OpenSSL Write Probes ---------------- */

SEC("uprobe/SSL_write")
int BPF_UPROBE(up_ssl_write, void *ssl, const void *buf, int num)
{
	if (num <= 0)
		return 0;
	return handle_ssl_enter(ssl, buf, (__u32)num, NULL, 1, 0);
}

SEC("uretprobe/SSL_write")
int BPF_URETPROBE(urp_ssl_write, int ret)
{
	return handle_ssl_exit(ret, EVENT_TLS_TX);
}

SEC("uprobe/SSL_write_ex")
int BPF_UPROBE(up_ssl_write_ex, void *ssl, const void *buf, __u64 num, void *written)
{
	if (num == 0)
		return 0;
	return handle_ssl_enter(ssl, buf, (__u32)num, written, 1, 1);
}

SEC("uretprobe/SSL_write_ex")
int BPF_URETPROBE(urp_ssl_write_ex, int ret)
{
	return handle_ssl_exit(ret, EVENT_TLS_TX);
}

/* ---------------- OpenSSL Read Probes ---------------- */

SEC("uprobe/SSL_read")
int BPF_UPROBE(up_ssl_read, void *ssl, void *buf, int num)
{
	if (num <= 0)
		return 0;
	return handle_ssl_enter(ssl, buf, (__u32)num, NULL, 0, 0);
}

SEC("uretprobe/SSL_read")
int BPF_URETPROBE(urp_ssl_read, int ret)
{
	return handle_ssl_exit(ret, EVENT_TLS_RX);
}

SEC("uprobe/SSL_read_ex")
int BPF_UPROBE(up_ssl_read_ex, void *ssl, void *buf, __u64 num, void *readbytes)
{
	if (num == 0)
		return 0;
	return handle_ssl_enter(ssl, buf, (__u32)num, readbytes, 0, 1);
}

SEC("uretprobe/SSL_read_ex")
int BPF_URETPROBE(urp_ssl_read_ex, int ret)
{
	return handle_ssl_exit(ret, EVENT_TLS_RX);
}

/* ---------------- OpenSSL Handshake & Lifecycle Probes ---------------- */

SEC("uprobe/SSL_do_handshake")
int BPF_UPROBE(up_ssl_do_handshake, void *ssl)
{
	return handle_ssl_handshake_enter(ssl);
}

SEC("uretprobe/SSL_do_handshake")
int BPF_URETPROBE(urp_ssl_do_handshake, int ret)
{
	return handle_ssl_handshake_exit();
}

SEC("uprobe/SSL_accept")
int BPF_UPROBE(up_ssl_accept, void *ssl)
{
	return handle_ssl_handshake_enter(ssl);
}

SEC("uretprobe/SSL_accept")
int BPF_URETPROBE(urp_ssl_accept, int ret)
{
	return handle_ssl_handshake_exit();
}

SEC("uprobe/SSL_connect")
int BPF_UPROBE(up_ssl_connect, void *ssl)
{
	return handle_ssl_handshake_enter(ssl);
}

SEC("uretprobe/SSL_connect")
int BPF_URETPROBE(urp_ssl_connect, int ret)
{
	return handle_ssl_handshake_exit();
}

SEC("uprobe/SSL_free")
int BPF_UPROBE(up_ssl_free, void *ssl)
{
	if (!ssl)
		return 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct ssl_fd_key_t skey = {
		.tgid = (__u32)(pid_tgid >> 32),
		.pad = 0,
		.ssl_ptr = (__u64)ssl,
	};
	bpf_map_delete_elem(&ssl_fd_map, &skey);
	return 0;
}

#endif /* __MINI_PIXIE_OPENSSL_UPROBE_BPF_H__ */
