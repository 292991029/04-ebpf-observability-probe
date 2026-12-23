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

type cgroupCommKey struct {
	cgroupID uint64
	comm     string
}

// ServiceResolver resolves human-friendly service names for local processes/containers
// and remote IP:port peers with thread-safe caching.
type ServiceResolver struct {
	mu         sync.RWMutex
	byCgroup   map[cgroupCommKey]string
	byTgid     map[uint32]string
	byEndpoint map[string]string
}

func NewServiceResolver() *ServiceResolver {
	return &ServiceResolver{
		byCgroup:   make(map[cgroupCommKey]string),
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

// ResolveProcess returns a service name for a local process, preferring byTgid and
// keying shared-cgroup caches by (cgroup_id, comm) to avoid mislabeling sibling processes.
func (r *ServiceResolver) ResolveProcess(cgroupID uint64, tgid uint32, comm string) string {
	cleanComm := strings.TrimSpace(comm)
	if tgid != 0 {
		r.mu.RLock()
		if name, ok := r.byTgid[tgid]; ok {
			r.mu.RUnlock()
			return name
		}
		r.mu.RUnlock()
	}
	cgKey := cgroupCommKey{cgroupID: cgroupID, comm: cleanComm}
	if cgroupID != 0 {
		r.mu.RLock()
		if name, ok := r.byCgroup[cgKey]; ok {
			r.mu.RUnlock()
			return name
		}
		r.mu.RUnlock()
	}

	resolved := cleanComm
	if resolved == "" {
		resolved = fmt.Sprintf("pid-%d", tgid)
	}
	if cid := readContainerID(tgid); cid != "" {
		if cleanComm != "" {
			resolved = cleanComm + "@" + cid[:8]
		} else {
			resolved = cid
		}
	}

	r.mu.Lock()
	if cgroupID != 0 {
		if _, exists := r.byCgroup[cgKey]; !exists && len(r.byCgroup) >= maxCgroupCache {
			clear(r.byCgroup)
		}
		r.byCgroup[cgKey] = resolved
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

// ResolveClientPeer resolves a remote client source on RoleServer connections
// without embedding ephemeral client source ports into EdgeKey.SrcService.
func (r *ServiceResolver) ResolveClientPeer(ip netip.Addr) string {
	if !ip.IsValid() {
		return "unknown"
	}
	ipStr := ip.String()
	r.mu.RLock()
	name, ok := r.byEndpoint[ipStr]
	r.mu.RUnlock()
	if ok {
		return name
	}
	return ipStr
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
