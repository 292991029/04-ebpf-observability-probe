package discovery

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
)

var (
	reContainerScope = regexp.MustCompile(`(?:docker|cri-containerd|containerd|libpod)-([0-9a-fA-F]{12,64})\.scope`)
	reContainerPath  = regexp.MustCompile(`/(?:docker|containerd|kubepods)/([0-9a-fA-F]{12,64})(?:/|$)`)
)

const (
	maxCgroupCache   = 4096
	maxTgidCache     = 8192
	maxEndpointCache = 2048
)

// ParseContainerIDFromCgroup extracts a 12-char container short ID from /proc/<pid>/cgroup content.
func ParseContainerIDFromCgroup(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := reContainerScope.FindStringSubmatch(line); len(m) == 2 {
			id := strings.ToLower(m[1])
			if len(id) > 12 {
				return id[:12]
			}
			return id
		}
		if m := reContainerPath.FindStringSubmatch(line); len(m) == 2 {
			id := strings.ToLower(m[1])
			if len(id) > 12 {
				return id[:12]
			}
			return id
		}
	}
	return ""
}

// ServiceResolver resolves human-friendly service names for local processes/containers
// and remote IP:port peers with thread-safe caching.
type ServiceResolver struct {
	mu          sync.RWMutex
	byCgroup    map[uint64]string
	byTgid      map[uint32]string
	byEndpoint  map[string]string
}

func NewServiceResolver() *ServiceResolver {
	return &ServiceResolver{
		byCgroup:   make(map[uint64]string),
		byTgid:     make(map[uint32]string),
		byEndpoint: make(map[string]string),
	}
}

// RegisterEndpoint binds a known ip:port (or :port) address to a friendly service name.
func (r *ServiceResolver) RegisterEndpoint(addrPort string, name string) {
	if addrPort == "" || name == "" {
		return
	}
	r.mu.Lock()
	if _, exists := r.byEndpoint[addrPort]; !exists && len(r.byEndpoint) >= maxEndpointCache {
		clear(r.byEndpoint)
	}
	r.byEndpoint[addrPort] = name
	r.mu.Unlock()
}

// ResolveProcess returns a service name for a local process, caching by cgroup_id and tgid.
func (r *ServiceResolver) ResolveProcess(cgroupID uint64, tgid uint32, comm string) string {
	if cgroupID != 0 {
		r.mu.RLock()
		if name, ok := r.byCgroup[cgroupID]; ok {
			r.mu.RUnlock()
			return name
		}
		r.mu.RUnlock()
	}
	if tgid != 0 {
		r.mu.RLock()
		if name, ok := r.byTgid[tgid]; ok {
			r.mu.RUnlock()
			return name
		}
		r.mu.RUnlock()
	}

	resolved := strings.TrimSpace(comm)
	if resolved == "" {
		resolved = fmt.Sprintf("pid-%d", tgid)
	}
	if cid := readContainerID(tgid); cid != "" {
		if comm != "" {
			resolved = comm + "@" + cid[:8]
		} else {
			resolved = cid
		}
	}

	r.mu.Lock()
	if cgroupID != 0 {
		if _, exists := r.byCgroup[cgroupID]; !exists && len(r.byCgroup) >= maxCgroupCache {
			clear(r.byCgroup)
		}
		r.byCgroup[cgroupID] = resolved
	}
	if tgid != 0 {
		if _, exists := r.byTgid[tgid]; !exists && len(r.byTgid) >= maxTgidCache {
			clear(r.byTgid)
		}
		r.byTgid[tgid] = resolved
	}
	r.mu.Unlock()

	return resolved
}

// ResolvePeer returns a registered service name for an IP:port peer, falling back to formatted ip:port.
func (r *ServiceResolver) ResolvePeer(ip netip.Addr, port uint16) string {
	var exact string
	if ip.IsValid() {
		if ip.Is6() {
			exact = fmt.Sprintf("[%s]:%d", ip, port)
		} else {
			exact = fmt.Sprintf("%s:%d", ip, port)
		}
	}
	portOnly := fmt.Sprintf(":%d", port)

	r.mu.RLock()
	defer r.mu.RUnlock()

	if exact != "" {
		if name, ok := r.byEndpoint[exact]; ok {
			return name
		}
	}
	if name, ok := r.byEndpoint[portOnly]; ok {
		return name
	}
	if exact != "" {
		return exact
	}
	return fmt.Sprintf("unknown:%d", port)
}
