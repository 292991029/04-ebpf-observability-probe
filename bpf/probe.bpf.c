//go:build ignore

/* bpftool may emit nested forward declarations in the generated kernel header. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "common.h"

/* ---------------- BPF Maps ---------------- */

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct conn_key_t);
	__type(value, struct conn_info_t);
} conn_info_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64); /* struct sock * cast to u64 */
	__type(value, struct conn_key_t);
} sock_to_conn_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct connect_args_t);
} active_connect_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64); /* pid_tgid */
	__type(value, __u64); /* new struct sock * */
} active_accept_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct rw_args_t);
} active_rw_args_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct ssl_args_t);
} active_ssl_args_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct ssl_fd_key_t);
	__type(value, __s32); /* socket fd */
} ssl_fd_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} conn_seq_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch_buf_t);
} scratch_heap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024); /* 8 MiB */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct probe_stats_t);
} probe_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct probe_config_t);
} probe_config SEC(".maps");

/* ---------------- Shared Helpers ---------------- */

static __always_inline void stat_inc_emitted(void)
{
	__u32 key = 0;
	struct probe_stats_t *st = bpf_map_lookup_elem(&probe_stats, &key);
	if (st)
		st->events_emitted++;
}

static __always_inline void stat_inc_ringbuf_drop(void)
{
	__u32 key = 0;
	struct probe_stats_t *st = bpf_map_lookup_elem(&probe_stats, &key);
	if (st)
		st->ringbuf_drops++;
}

static __always_inline void stat_inc_map_drop(void)
{
	__u32 key = 0;
	struct probe_stats_t *st = bpf_map_lookup_elem(&probe_stats, &key);
	if (st)
		st->map_full_drops++;
}

static __always_inline void stat_inc_truncated(void)
{
	__u32 key = 0;
	struct probe_stats_t *st = bpf_map_lookup_elem(&probe_stats, &key);
	if (st)
		st->truncated_events++;
}

static __always_inline void stat_inc_tls_suppressed(void)
{
	__u32 key = 0;
	struct probe_stats_t *st = bpf_map_lookup_elem(&probe_stats, &key);
	if (st)
		st->tls_suppressed++;
}

static __always_inline int is_tls_enabled(void)
{
	__u32 key = 0;
	struct probe_config_t *cfg = bpf_map_lookup_elem(&probe_config, &key);
	if (!cfg)
		return 1;
	return cfg->enable_tls != 0;
}

static __always_inline __u32 read_max_payload(void)
{
	__u32 key = 0;
	struct probe_config_t *cfg = bpf_map_lookup_elem(&probe_config, &key);
	if (!cfg || cfg->max_payload == 0 || cfg->max_payload > MAX_PAYLOAD_SIZE)
		return MAX_PAYLOAD_SIZE;

	return cfg->max_payload;
}

static __always_inline int should_trace(__u32 tgid, __u64 cgroup_id)
{
	__u32 key = 0;
	struct probe_config_t *cfg = bpf_map_lookup_elem(&probe_config, &key);
	if (!cfg)
		return 1;

	if (cfg->self_tgid != 0 && tgid == cfg->self_tgid)
		return 0;
	if (cfg->filter_tgid != 0 && tgid != cfg->filter_tgid)
		return 0;
	if (cfg->filter_cgroup_id != 0 && cgroup_id != cfg->filter_cgroup_id)
		return 0;

	return 1;
}

static __always_inline __u64 next_conn_seq(void)
{
	__u32 key = 0;
	__u64 *seq = bpf_map_lookup_elem(&conn_seq_map, &key);
	if (!seq)
		return 0;

	return __sync_fetch_and_add(seq, 1) + 1;
}

static __always_inline void emit_conn_event(
	__u8 event_type,
	__u64 pid_tgid,
	__u64 cgroup_id,
	__s32 fd,
	__u64 conn_seq,
	__u8 is_tls,
	const struct sock_tuple_t *tuple)
{
	__u32 key = 0;
	struct scratch_buf_t *buf = bpf_map_lookup_elem(&scratch_heap, &key);
	if (!buf)
		return;

	struct probe_event_t *evt = &buf->evt;
	evt->ts_ns = bpf_ktime_get_ns();
	evt->cgroup_id = cgroup_id;
	evt->conn_seq = conn_seq;
	evt->tgid = (__u32)(pid_tgid >> 32);
	evt->pid = (__u32)pid_tgid;
	evt->fd = fd;
	evt->orig_len = 0;
	evt->payload_len = 0;
	evt->event_type = event_type;
	evt->is_tls = is_tls;
	__builtin_memset(evt->comm, 0, sizeof(evt->comm));
	bpf_get_current_comm(evt->comm, sizeof(evt->comm));
	if (tuple)
		evt->tuple = *tuple;
	else
		__builtin_memset(&evt->tuple, 0, sizeof(evt->tuple));
	__builtin_memset(evt->pad, 0, sizeof(evt->pad));

	if (bpf_ringbuf_output(&events, evt, PROBE_EVENT_HEADER_SIZE, 0) < 0) {
		stat_inc_ringbuf_drop();
		return;
	}

	stat_inc_emitted();
}

static __always_inline void emit_data_event(
	__u8 event_type,
	__u64 pid_tgid,
	__u64 cgroup_id,
	__s32 fd,
	const struct conn_info_t *info,
	const struct rw_args_t *args,
	__u64 actual_len)
{
	__u32 key = 0;
	struct scratch_buf_t *buf = bpf_map_lookup_elem(&scratch_heap, &key);
	if (!buf || !info || !args)
		return;

	struct probe_event_t *evt = &buf->evt;
	evt->ts_ns = bpf_ktime_get_ns();
	evt->cgroup_id = cgroup_id;
	evt->conn_seq = info->conn_seq;
	evt->tgid = (__u32)(pid_tgid >> 32);
	evt->pid = (__u32)pid_tgid;
	evt->fd = fd;
	evt->orig_len = (__u32)actual_len;
	evt->event_type = event_type;
	evt->is_tls = info->is_tls;
	__builtin_memset(evt->comm, 0, sizeof(evt->comm));
	bpf_get_current_comm(evt->comm, sizeof(evt->comm));
	evt->tuple = info->tuple;
	__builtin_memset(evt->pad, 0, sizeof(evt->pad));

	__u32 cap = read_max_payload();
	__u64 to_copy = actual_len;
	int truncated = 0;
	if (actual_len > cap) {
		stat_inc_truncated();
		truncated = 1;
		to_copy = cap;
	}
	if (to_copy > MAX_PAYLOAD_SIZE)
		to_copy = MAX_PAYLOAD_SIZE;

	__u32 copied = 0;
	if (!args->is_iov) {
		/* Keep the upper bound on the helper's actual length register.
		 * A combined 0 < n <= MAX can compile to a check on n - 1. */
		barrier_var(to_copy);
		if (to_copy > MAX_PAYLOAD_SIZE)
			return;
		barrier_var(to_copy);
		if (to_copy > 0 && args->buf_ptr != 0) {
			if (bpf_probe_read_user(evt->payload, to_copy, (const void *)args->buf_ptr) == 0)
				copied = to_copy;
		}
	} else {
		const struct iovec *iov_base = (const struct iovec *)args->buf_ptr;
		if (iov_base != 0) {
#pragma unroll
			for (int i = 0; i < MAX_IOVEC_COUNT; i++) {
				if ((__u32)i >= args->iovcnt || copied >= to_copy)
					break;

				struct iovec iov = {};
				if (bpf_probe_read_user(&iov, sizeof(iov), iov_base + i) < 0)
					break;
				if (iov.iov_len == 0 || !iov.iov_base)
					continue;

				__u32 remaining = to_copy - copied;
				__u64 chunk = remaining;
				if (iov.iov_len < (__u64)remaining)
					chunk = (__u32)iov.iov_len;

				__u32 dst_off = copied & (MAX_PAYLOAD_SIZE - 1);
				barrier_var(chunk);
				if (chunk > MAX_PAYLOAD_SIZE)
					break;
				barrier_var(chunk);
				if (chunk == 0)
					break;

				if (bpf_probe_read_user(evt->payload + dst_off, chunk, iov.iov_base) < 0)
					break;

				copied += chunk;
			}
			if (!truncated && args->iovcnt > MAX_IOVEC_COUNT && copied < to_copy)
				stat_inc_truncated();
		}
	}

	if (copied > MAX_PAYLOAD_SIZE)
		copied = MAX_PAYLOAD_SIZE;
	evt->payload_len = (__u16)copied;

	__u64 total_size = PROBE_EVENT_HEADER_SIZE + (__u64)copied;
	barrier_var(total_size);
	if (total_size < PROBE_EVENT_HEADER_SIZE)
		total_size = PROBE_EVENT_HEADER_SIZE;
	if (total_size > sizeof(struct probe_event_t))
		total_size = sizeof(struct probe_event_t);
	barrier_var(total_size);

	if (bpf_ringbuf_output(&events, evt, total_size, 0) < 0) {
		stat_inc_ringbuf_drop();
		return;
	}

	stat_inc_emitted();
}

static __always_inline void emit_tls_event(
	__u8 event_type,
	__u64 pid_tgid,
	__u64 cgroup_id,
	__s32 fd,
	__u64 fallback_conn_seq,
	const struct conn_info_t *info,
	__u64 buf_ptr,
	__u64 actual_len)
{
	__u32 key = 0;
	struct scratch_buf_t *buf = bpf_map_lookup_elem(&scratch_heap, &key);
	if (!buf || buf_ptr == 0 || actual_len == 0)
		return;

	struct probe_event_t *evt = &buf->evt;
	evt->ts_ns = bpf_ktime_get_ns();
	evt->cgroup_id = cgroup_id;
	evt->conn_seq = info ? info->conn_seq : fallback_conn_seq;
	evt->tgid = (__u32)(pid_tgid >> 32);
	evt->pid = (__u32)pid_tgid;
	evt->fd = fd;
	evt->orig_len = (__u32)actual_len;
	evt->event_type = event_type;
	evt->is_tls = 1;
	__builtin_memset(evt->comm, 0, sizeof(evt->comm));
	bpf_get_current_comm(evt->comm, sizeof(evt->comm));
	if (info)
		evt->tuple = info->tuple;
	else
		__builtin_memset(&evt->tuple, 0, sizeof(evt->tuple));
	__builtin_memset(evt->pad, 0, sizeof(evt->pad));

	__u32 cap = read_max_payload();
	__u64 to_copy = actual_len;
	if (actual_len > cap) {
		stat_inc_truncated();
		to_copy = cap;
	}
	if (to_copy > MAX_PAYLOAD_SIZE)
		to_copy = MAX_PAYLOAD_SIZE;

	__u32 copied = 0;
	barrier_var(to_copy);
	if (to_copy > MAX_PAYLOAD_SIZE)
		return;
	barrier_var(to_copy);
	if (to_copy > 0) {
		if (bpf_probe_read_user(evt->payload, to_copy, (const void *)buf_ptr) == 0)
			copied = to_copy;
	}

	if (copied == 0)
		return;

	evt->payload_len = (__u16)copied;
	__u64 total_size = PROBE_EVENT_HEADER_SIZE + (__u64)copied;
	barrier_var(total_size);
	if (total_size < PROBE_EVENT_HEADER_SIZE)
		total_size = PROBE_EVENT_HEADER_SIZE;
	if (total_size > sizeof(struct probe_event_t))
		total_size = sizeof(struct probe_event_t);
	barrier_var(total_size);

	if (bpf_ringbuf_output(&events, evt, total_size, 0) < 0) {
		stat_inc_ringbuf_drop();
		return;
	}

	stat_inc_emitted();
}

/* ---------------- Submodules ---------------- */

#include "sock_trace.bpf.h"
#include "syscall_trace.bpf.h"
#include "openssl_uprobe.bpf.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";
