#ifndef __MINI_PIXIE_COMMON_H__
#define __MINI_PIXIE_COMMON_H__

/* Fallback macro definitions not emitted by bpftool btf dump (vmlinux.h). */
#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

#ifndef EINPROGRESS
#define EINPROGRESS 115
#endif

#define MAX_PAYLOAD_SIZE        1024
#define MAX_IOVEC_COUNT         4
#define TASK_COMM_LEN           16
#define PROBE_EVENT_HEADER_SIZE 104

enum mini_pixie_event_type {
	EVENT_CONN_OPEN  = 1,
	EVENT_CONN_CLOSE = 2,
	EVENT_DATA_TX    = 3,
	EVENT_DATA_RX    = 4,
	EVENT_TLS_TX     = 5,
	EVENT_TLS_RX     = 6,
};

enum conn_role_t {
	ROLE_UNKNOWN = 0,
	ROLE_CLIENT  = 1,
	ROLE_SERVER  = 2,
};

enum addr_family_t {
	ADDR_UNKNOWN = 0,
	ADDR_IPV4    = AF_INET,
	ADDR_IPV6    = AF_INET6,
};

struct conn_key_t {
	__u32 tgid;
	__s32 fd;
};

struct sock_tuple_t {
	__u8  src_ip[16]; /* IPv4 stored in bytes 0..3 (network order); IPv6 in 0..15 */
	__u8  dst_ip[16];
	__u16 src_port;   /* Host byte order */
	__u16 dst_port;   /* Host byte order */
	__u8  family;     /* enum addr_family_t */
	__u8  role;       /* enum conn_role_t */
	__u8  pad[2];
};

struct conn_info_t {
	__u64 conn_seq;
	__u64 sock_ptr;
	__u64 last_ts;
	struct sock_tuple_t tuple;
	__u8  is_tls;
	__u8  pad[7];
};

struct connect_args_t {
	__s32 fd;
	__u32 pad;
	__u64 sock_ptr;
};

struct rw_args_t {
	__s32 fd;
	__u32 is_iov;   /* 0 = single buf, 1 = iovec array */
	__u64 buf_ptr;  /* const void *buf or const struct iovec *iov */
	__u32 iovcnt;
	__u32 pad;
};

struct ssl_fd_key_t {
	__u32 tgid;
	__u32 pad;
	__u64 ssl_ptr;
};

struct ssl_args_t {
	__u64 ssl_ptr;
	__u64 buf_ptr;
	__u64 out_len_ptr; /* size_t *written / *readbytes for _ex APIs */
	__u32 req_len;
	__s32 fd;          /* -1 until correlated via socket syscall or ssl_fd_map */
	__u8  is_write;
	__u8  is_ex;
	__u8  pad[6];
};

/*
 * Shared RingBuffer event ABI (little-endian, explicit padding, no implicit holes).
 * Kernel emits PROBE_EVENT_HEADER_SIZE + payload_len bytes.
 */
struct probe_event_t {
	__u64 ts_ns;                     /*   0..7   bpf_ktime_get_ns() */
	__u64 cgroup_id;                 /*   8..15  bpf_get_current_cgroup_id() */
	__u64 conn_seq;                  /*  16..23  Monotonic per-connection ID */
	__u32 tgid;                      /*  24..27  Userspace PID */
	__u32 pid;                       /*  28..31  Kernel thread ID */
	__s32 fd;                        /*  32..35  Socket FD (-1 if unknown) */
	__u32 orig_len;                  /*  36..39  Original syscall byte count */
	__u16 payload_len;               /*  40..41  Copied payload bytes (0..1024) */
	__u8  event_type;                /*  42      enum mini_pixie_event_type */
	__u8  is_tls;                    /*  43      0=plain, 1=OpenSSL TLS */
	__u8  comm[TASK_COMM_LEN];       /*  44..59  Process short name */
	struct sock_tuple_t tuple;       /*  60..99  4-tuple (40 bytes) */
	__u8  pad[4];                    /* 100..103 Align header to 8 bytes */
	__u8  payload[MAX_PAYLOAD_SIZE]; /* 104..1127 Truncated payload */
};

/*
 * Per-CPU scratch buffer with trailing guard space so non-relational eBPF
 * verifier range checks on payload[dst_off] + chunk (dst_off < MAX, chunk <= MAX)
 * are always proven in-bounds.
 */
struct scratch_buf_t {
	struct probe_event_t evt;
	__u8 verifier_pad[MAX_PAYLOAD_SIZE];
};

struct probe_stats_t {
	__u64 events_emitted;
	__u64 ringbuf_drops;
	__u64 map_full_drops;
	__u64 truncated_events;
	__u64 tls_suppressed;
};

struct probe_config_t {
	__u32 self_tgid;        /*  0..3   Skip events from probe process itself */
	__u32 filter_tgid;      /*  4..7   0 = trace all processes */
	__u64 filter_cgroup_id; /*  8..15  0 = trace all cgroups */
	__u32 max_payload;      /* 16..19  Truncate cap (<= MAX_PAYLOAD_SIZE) */
	__u8  enable_tls;       /* 20      0 = plain only, 1 = enable OpenSSL */
	__u8  pad[3];           /* 21..23  Align struct to 8 bytes (total 24B) */
};

_Static_assert(sizeof(struct sock_tuple_t) == 40, "sock_tuple_t must be 40 bytes");
_Static_assert(sizeof(struct probe_event_t) == 1128, "probe_event_t must be 1128 bytes");
_Static_assert(__builtin_offsetof(struct probe_event_t, tuple) == 60, "tuple offset must be 60");
_Static_assert(__builtin_offsetof(struct probe_event_t, payload) == PROBE_EVENT_HEADER_SIZE, "payload offset must be 104");
_Static_assert(sizeof(struct probe_stats_t) == 40, "probe_stats_t must be 40 bytes");
_Static_assert(sizeof(struct probe_config_t) == 24, "probe_config_t must be 24 bytes");
_Static_assert(sizeof(struct rw_args_t) == 24, "rw_args_t must be 24 bytes");
_Static_assert(sizeof(struct scratch_buf_t) == 1128 + MAX_PAYLOAD_SIZE, "scratch_buf_t size mismatch");
_Static_assert(sizeof(struct ssl_fd_key_t) == 16, "ssl_fd_key_t must be 16 bytes");
_Static_assert(sizeof(struct ssl_args_t) == 40, "ssl_args_t must be 40 bytes");

#endif /* __MINI_PIXIE_COMMON_H__ */
