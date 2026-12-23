package discovery

import (
	"net/netip"
	"testing"
)

func TestParseContainerIDFromCgroup(t *testing.T) {
	v2 := "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n"
	if got := ParseContainerIDFromCgroup(v2); got != "0123456789ab" {
		t.Fatalf("cgroup v2 = %q, want 0123456789ab", got)
	}

	v1 := "12:memory:/docker/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n"
	if got := ParseContainerIDFromCgroup(v1); got != "fedcba987654" {
		t.Fatalf("cgroup v1 = %q, want fedcba987654", got)
	}

	cri := "0::/kubepods.slice/cri-containerd-abcdef0123456789abcdef0123456789.scope\n"
	if got := ParseContainerIDFromCgroup(cri); got != "abcdef012345" {
		t.Fatalf("cri-containerd = %q, want abcdef012345", got)
	}

	host := "0::/user.slice/user-1000.slice/session-1.scope\n"
	if got := ParseContainerIDFromCgroup(host); got != "" {
		t.Fatalf("expected empty container ID for host cgroup, got %q", got)
	}
}

func TestServiceResolver_EndpointsAndFallback(t *testing.T) {
	r := NewServiceResolver()
	r.RegisterEndpoint(":3306", "mysql")
	r.RegisterEndpoint("127.0.0.1:6379", "redis")

	if got := r.ResolvePeer(netip.MustParseAddr("10.0.0.5"), 3306); got != "mysql" {
		t.Fatalf("port fallback = %q, want mysql", got)
	}
	if got := r.ResolvePeer(netip.MustParseAddr("127.0.0.1"), 6379); got != "redis" {
		t.Fatalf("exact match = %q, want redis", got)
	}
	if got := r.ResolvePeer(netip.MustParseAddr("10.0.0.9"), 9999); got != "10.0.0.9:9999" {
		t.Fatalf("ip:port fallback = %q, want 10.0.0.9:9999", got)
	}
	if got := r.ResolveProcess(42, 1001, "nginx"); got != "nginx" {
		t.Fatalf("comm fallback = %q, want nginx", got)
	}
}

func TestServiceResolver_CacheBounds(t *testing.T) {
	r := NewServiceResolver()
	for i := 0; i < maxTgidCache+50; i++ {
		_ = r.ResolveProcess(uint64(i+1), uint32(i+1), "short-lived")
	}
	if len(r.byTgid) > maxTgidCache {
		t.Fatalf("byTgid exceeded bound: %d > %d", len(r.byTgid), maxTgidCache)
	}
	if len(r.byCgroup) > maxCgroupCache {
		t.Fatalf("byCgroup exceeded bound: %d > %d", len(r.byCgroup), maxCgroupCache)
	}
}

func TestServiceResolver_SharedCgroupDistinctCommAndClientPeer(t *testing.T) {
	r := NewServiceResolver()
	a := r.ResolveProcess(99, 1001, "nginx")
	b := r.ResolveProcess(99, 1002, "python3")
	if a == b || a != "nginx" || b != "python3" {
		t.Fatalf("shared cgroup mislabeled sibling processes: a=%q b=%q", a, b)
	}

	r.RegisterEndpoint("10.0.0.8", "gateway")
	if got := r.ResolveClientPeer(netip.MustParseAddr("10.0.0.8")); got != "gateway" {
		t.Fatalf("registered client IP = %q, want gateway", got)
	}
	if got := r.ResolveClientPeer(netip.MustParseAddr("10.0.0.42")); got != "10.0.0.42" {
		t.Fatalf("unregistered client IP = %q, want bare IP 10.0.0.42", got)
	}
	if got := r.ResolveClientPeer(netip.Addr{}); got != "unknown" {
		t.Fatalf("invalid client IP = %q, want unknown", got)
	}
}
