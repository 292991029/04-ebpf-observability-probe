//go:build ignore

#include "vmlinux.h"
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
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64); /* pid_tgid */
	__type(value, struct connect_args_t);
} active_connect_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64); /* pid_tgid */
	__type(value, __u64); /* new struct sock * */
} active_accept_map SEC(".maps");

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
	__type(value, struct probe_event_t);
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
	struct probe_event_t *evt = bpf_map_lookup_elem(&scratch_heap, &key);
	if (!evt)
		return;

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

/* ---------------- Submodules ---------------- */

#include "sock_trace.bpf.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";
