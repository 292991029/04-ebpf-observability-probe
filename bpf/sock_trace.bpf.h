#ifndef __MINI_PIXIE_SOCK_TRACE_BPF_H__
#define __MINI_PIXIE_SOCK_TRACE_BPF_H__

static __always_inline int extract_sock_tuple(
	struct sock *sk,
	__u8 role,
	struct sock_tuple_t *tuple)
{
	__u16 family = 0;
	__u16 lport = 0;
	__be16 dport = 0;

	if (!sk || !tuple)
		return -1;

	__builtin_memset(tuple, 0, sizeof(*tuple));
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	dport = BPF_CORE_READ(sk, __sk_common.skc_dport);

	tuple->src_port = lport;
	tuple->dst_port = bpf_ntohs(dport);
	tuple->role = role;

	if (family == AF_INET) {
		__be32 saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		tuple->family = ADDR_IPV4;
		__builtin_memcpy(tuple->src_ip, &saddr, sizeof(saddr));
		__builtin_memcpy(tuple->dst_ip, &daddr, sizeof(daddr));
		return 0;
	}

	if (family == AF_INET6) {
		tuple->family = ADDR_IPV6;
		BPF_CORE_READ_INTO(&tuple->src_ip, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&tuple->dst_ip, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
		return 0;
	}

	return -1;
}

static __always_inline void register_conn(
	__u64 pid_tgid,
	__u64 cgroup_id,
	__s32 fd,
	struct sock *sk,
	__u8 role)
{
	__u32 tgid = (__u32)(pid_tgid >> 32);
	struct conn_key_t ckey = {
		.tgid = tgid,
		.fd = fd,
	};
	struct conn_info_t info = {};
	__u64 sock_ptr = (__u64)sk;

	if (fd < 0 || !sk)
		return;

	if (extract_sock_tuple(sk, role, &info.tuple) < 0)
		return;

	info.conn_seq = next_conn_seq();
	info.sock_ptr = sock_ptr;
	info.last_ts = bpf_ktime_get_ns();
	info.is_tls = 0;

	if (bpf_map_update_elem(&conn_info_map, &ckey, &info, BPF_ANY) < 0) {
		stat_inc_map_drop();
		return;
	}

	if (bpf_map_update_elem(&sock_to_conn_map, &sock_ptr, &ckey, BPF_ANY) < 0)
		stat_inc_map_drop();

	emit_conn_event(EVENT_CONN_OPEN, pid_tgid, cgroup_id, fd, info.conn_seq, 0, &info.tuple);
}

static __always_inline void close_conn_by_key(__u64 pid_tgid, __u64 cgroup_id, const struct conn_key_t *ckey)
{
	struct conn_info_t *info = bpf_map_lookup_elem(&conn_info_map, ckey);
	if (!info)
		return;

	__u64 sock_ptr = info->sock_ptr;
	__u64 conn_seq = info->conn_seq;
	__u8 is_tls = info->is_tls;
	struct sock_tuple_t tuple = info->tuple;

	bpf_map_delete_elem(&conn_info_map, ckey);
	if (sock_ptr != 0)
		bpf_map_delete_elem(&sock_to_conn_map, &sock_ptr);

	/* Preserve owning connection TGID when tcp_close runs in another thread/process. */
	__u64 owner_pid_tgid = ((__u64)ckey->tgid << 32) | (__u32)pid_tgid;
	emit_conn_event(EVENT_CONN_CLOSE, owner_pid_tgid, cgroup_id, ckey->fd, conn_seq, is_tls, &tuple);
}

/* ---------------- Client Connect Path ---------------- */

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_sys_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u64 cgroup_id = bpf_get_current_cgroup_id();

	if (!should_trace(tgid, cgroup_id))
		return 0;

	struct connect_args_t args = {
		.fd = (__s32)ctx->args[0],
		.pad = 0,
		.sock_ptr = 0,
	};
	if (args.fd < 0)
		return 0;

	if (bpf_map_update_elem(&active_connect_map, &pid_tgid, &args, BPF_ANY) < 0)
		stat_inc_map_drop();

	return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(kp_tcp_v4_connect, struct sock *sk)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct connect_args_t *args = bpf_map_lookup_elem(&active_connect_map, &pid_tgid);
	if (!args || !sk)
		return 0;

	args->sock_ptr = (__u64)sk;
	return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(kp_tcp_v6_connect, struct sock *sk)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct connect_args_t *args = bpf_map_lookup_elem(&active_connect_map, &pid_tgid);
	if (!args || !sk)
		return 0;

	args->sock_ptr = (__u64)sk;
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int tp_sys_exit_connect(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct connect_args_t *args = bpf_map_lookup_elem(&active_connect_map, &pid_tgid);
	if (!args)
		return 0;

	__s32 fd = args->fd;
	struct sock *sk = (struct sock *)args->sock_ptr;
	bpf_map_delete_elem(&active_connect_map, &pid_tgid);

	if (ctx->ret != 0 && ctx->ret != -EINPROGRESS)
		return 0;
	if (!sk)
		return 0;

	register_conn(pid_tgid, bpf_get_current_cgroup_id(), fd, sk, ROLE_CLIENT);
	return 0;
}

/* ---------------- Server Accept Path ---------------- */

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(krp_inet_csk_accept, struct sock *new_sk)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u64 cgroup_id = bpf_get_current_cgroup_id();

	if (!new_sk || !should_trace(tgid, cgroup_id))
		return 0;

	__u64 sock_ptr = (__u64)new_sk;
	if (bpf_map_update_elem(&active_accept_map, &pid_tgid, &sock_ptr, BPF_ANY) < 0)
		stat_inc_map_drop();

	return 0;
}

static __always_inline int handle_accept_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 *sock_ptr_p = bpf_map_lookup_elem(&active_accept_map, &pid_tgid);
	if (!sock_ptr_p)
		return 0;

	struct sock *sk = (struct sock *)(*sock_ptr_p);
	bpf_map_delete_elem(&active_accept_map, &pid_tgid);

	__s32 new_fd = (__s32)ctx->ret;
	if (new_fd < 0 || !sk)
		return 0;

	register_conn(pid_tgid, bpf_get_current_cgroup_id(), new_fd, sk, ROLE_SERVER);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept")
int tp_sys_exit_accept(struct trace_event_raw_sys_exit *ctx)
{
	return handle_accept_exit(ctx);
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int tp_sys_exit_accept4(struct trace_event_raw_sys_exit *ctx)
{
	return handle_accept_exit(ctx);
}

/* ---------------- Connection Close Path ---------------- */

SEC("tracepoint/syscalls/sys_enter_close")
int tp_sys_enter_close(struct trace_event_raw_sys_enter *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__s32 fd = (__s32)ctx->args[0];
	if (fd < 0)
		return 0;

	struct conn_key_t ckey = {
		.tgid = (__u32)(pid_tgid >> 32),
		.fd = fd,
	};
	close_conn_by_key(pid_tgid, bpf_get_current_cgroup_id(), &ckey);
	return 0;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(kp_tcp_close, struct sock *sk)
{
	if (!sk)
		return 0;

	__u64 sock_ptr = (__u64)sk;
	struct conn_key_t *ckey = bpf_map_lookup_elem(&sock_to_conn_map, &sock_ptr);
	if (!ckey)
		return 0;

	struct conn_key_t key_copy = *ckey;
	close_conn_by_key(bpf_get_current_pid_tgid(), bpf_get_current_cgroup_id(), &key_copy);
	return 0;
}

#endif /* __MINI_PIXIE_SOCK_TRACE_BPF_H__ */
