package devices

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

type DeviceInfo struct {
	IP     string `json:"ip"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

func NormalizeIP(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 0 {
			s = s[1:end]
		}
	} else if strings.Count(s, ":") == 1 {
		host, port, ok := strings.Cut(s, ":")
		if ok && isDigits(port) {
			s = host
		}
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return strings.ToLower(ip.Unmap().String())
	}
	return strings.ToLower(s)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ParseDHCPLeases parses dnsmasq format: <expiry> <mac> <ip> <hostname> <client-id>.
func ParseDHCPLeases(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ip := NormalizeIP(fields[2])
		host := strings.TrimSpace(fields[3])
		if ip == "" || host == "" || host == "*" {
			continue
		}
		if len(host) > 64 {
			host = host[:64]
		}
		out[ip] = host
	}
	return out
}

type Resolver struct {
	mu          sync.RWMutex
	yamlAliases map[string]string
	uiAliases   map[string]string
	dhcp        map[string]string
	dhcpCmd     []string
	ttl         time.Duration
	lastRefresh time.Time
	refreshing  bool
}

func NewResolver(yamlAliases, uiAliases map[string]string, dhcpCmd []string, ttlSeconds int) *Resolver {
	if ttlSeconds < 10 {
		ttlSeconds = 60
	}
	r := &Resolver{
		yamlAliases: normalizeMap(yamlAliases),
		uiAliases:   normalizeMap(uiAliases),
		dhcp:        map[string]string{},
		dhcpCmd:     append([]string(nil), dhcpCmd...),
		ttl:         time.Duration(ttlSeconds) * time.Second,
	}
	return r
}

func normalizeMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		ip := NormalizeIP(k)
		name := strings.TrimSpace(v)
		if ip != "" && name != "" {
			out[ip] = name
		}
	}
	return out
}

func (r *Resolver) SetUIAliases(aliases map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.uiAliases = normalizeMap(aliases)
}

func (r *Resolver) MergedAliases() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := maps.Clone(r.yamlAliases)
	if out == nil {
		out = map[string]string{}
	}
	for k, v := range r.uiAliases {
		out[k] = v
	}
	return out
}

func (r *Resolver) MaybeRefresh() {
	r.mu.Lock()
	if r.refreshing || (!r.lastRefresh.IsZero() && time.Since(r.lastRefresh) < r.ttl) {
		r.mu.Unlock()
		return
	}
	r.refreshing = true
	cmdArgs := append([]string(nil), r.dhcpCmd...)
	r.mu.Unlock()

	leases := map[string]string{}
	if len(cmdArgs) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
		if out, err := cmd.Output(); err == nil {
			leases = ParseDHCPLeases(string(out))
		}
	} else if out, err := os.ReadFile("/tmp/dhcp.leases"); err == nil {
		leases = ParseDHCPLeases(string(out))
	}

	r.mu.Lock()
	if len(leases) > 0 {
		r.dhcp = leases
	}
	r.lastRefresh = time.Now()
	r.refreshing = false
	r.mu.Unlock()
}

func (r *Resolver) Resolve(addr string) (ip, name string) {
	ip = NormalizeIP(addr)
	if ip == "" {
		return "", "Unknown"
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if v, ok := r.uiAliases[ip]; ok {
		return ip, v
	}
	if v, ok := r.yamlAliases[ip]; ok {
		return ip, v
	}
	if v, ok := r.dhcp[ip]; ok {
		return ip, v
	}
	return ip, ip
}

func (r *Resolver) KnownDevices() []DeviceInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	merged := map[string]DeviceInfo{}
	for ip, name := range r.dhcp {
		merged[ip] = DeviceInfo{IP: ip, Name: name, Source: "dhcp"}
	}
	for ip, name := range r.yamlAliases {
		merged[ip] = DeviceInfo{IP: ip, Name: name, Source: "alias"}
	}
	for ip, name := range r.uiAliases {
		merged[ip] = DeviceInfo{IP: ip, Name: name, Source: "ui"}
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]DeviceInfo, 0, len(keys))
	for _, k := range keys {
		out = append(out, merged[k])
	}
	return out
}
