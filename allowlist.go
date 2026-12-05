// Package traefik_ddns_allowlist implements a fail-closed dynamic source IP allowlist.
package traefik_ddns_allowlist

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Config is the Traefik middleware configuration.
type Config struct {
	SourceRangeHosts       []string `json:"sourceRangeHosts,omitempty"`
	SourceRangeIPs         []string `json:"sourceRangeIPs,omitempty"`
	RefreshIntervalSeconds int      `json:"refreshIntervalSeconds,omitempty"`
	LookupTimeoutSeconds   int      `json:"lookupTimeoutSeconds,omitempty"`
	StaleGraceSeconds      int      `json:"staleGraceSeconds,omitempty"`
	XForwardedForDepth     int      `json:"xForwardedForDepth,omitempty"`
	TrustedProxyCIDRs      []string `json:"trustedProxyCIDRs,omitempty"`
}

// CreateConfig supplies defaults. An empty allowlist denies every request.
func CreateConfig() *Config {
	return &Config{RefreshIntervalSeconds: 60, LookupTimeoutSeconds: 6, StaleGraceSeconds: 3600}
}

type hostState struct {
	ips     []net.IP
	success time.Time
}
type middleware struct {
	next     http.Handler
	static   []*net.IPNet
	trusted  []*net.IPNet
	depth    int
	hosts    []string
	timeout  time.Duration
	grace    time.Duration
	interval time.Duration
	lookup   func(context.Context, string) ([]net.IPAddr, error)
	now      func() time.Time
	mu       sync.RWMutex
	entries  map[string]hostState
}

// Conservative exclusions beyond net.IP.IsGlobalUnicast (which includes private
// and documentation space). These are policy, not an automatically updated IANA registry.
var excluded = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/3", "2001::/23", "2001:db8::/32",
	"2002::/16", "3fff::/20",
}

func publicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.To4() == nil {
		_, global, _ := net.ParseCIDR("2000::/3")
		if !global.Contains(ip) {
			return false
		}
	}
	for _, s := range excluded {
		_, n, _ := net.ParseCIDR(s)
		if n.Contains(ip) {
			return false
		}
	}
	return true
}
func publicNetwork(n *net.IPNet) bool {
	last := append(net.IP(nil), n.IP...)
	for i := range last {
		last[i] |= ^n.Mask[i]
	}
	if !publicIP(n.IP) || !publicIP(last) {
		return false
	}
	for _, s := range excluded {
		_, bad, _ := net.ParseCIDR(s)
		if n.Contains(bad.IP) || bad.Contains(n.IP) {
			return false
		}
	}
	return true
}
func validHost(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// New constructs the middleware. DNS failure is not a configuration error.
func New(ctx context.Context, next http.Handler, c *Config, name string) (http.Handler, error) {
	m, err := newMiddleware(ctx, next, c, name, net.DefaultResolver.LookupIPAddr, time.Now)
	if err != nil {
		return nil, err
	}
	if len(m.hosts) > 0 {
		ticker := time.NewTicker(m.interval)
		go func() { defer ticker.Stop(); m.run(ctx, ticker.C) }()
	}
	return m, nil
}

// newMiddleware exposes dependency seams only within this package's tests.
func newMiddleware(ctx context.Context, next http.Handler, c *Config, name string, lookup func(context.Context, string) ([]net.IPAddr, error), now func() time.Time) (*middleware, error) {
	if c == nil {
		return nil, fmt.Errorf("config is required")
	}
	for _, v := range []int{c.RefreshIntervalSeconds, c.LookupTimeoutSeconds, c.StaleGraceSeconds} {
		if v < 0 || int64(v) > int64((1<<63-1)/time.Second) {
			return nil, fmt.Errorf("invalid duration seconds")
		}
	}
	if c.XForwardedForDepth < 0 || c.XForwardedForDepth > 0 && len(c.TrustedProxyCIDRs) == 0 {
		return nil, fmt.Errorf("header depth requires trusted proxy CIDRs")
	}
	for _, s := range c.SourceRangeHosts {
		if !validHost(s) {
			return nil, fmt.Errorf("invalid sourceRangeHosts entry")
		}
	}
	timeout := c.LookupTimeoutSeconds
	if timeout == 0 {
		timeout = 6
	}
	grace := c.StaleGraceSeconds
	if grace == 0 {
		grace = 3600
	}
	interval := c.RefreshIntervalSeconds
	if interval == 0 {
		interval = 60
	}
	m := &middleware{
		next:     next,
		depth:    c.XForwardedForDepth,
		interval: time.Duration(interval) * time.Second,
		hosts:    append([]string(nil), c.SourceRangeHosts...),
		timeout:  time.Duration(timeout) * time.Second,
		grace:    time.Duration(grace) * time.Second,
		lookup:   lookup,
		now:      now,
		entries:  make(map[string]hostState),
	}
	for _, s := range c.TrustedProxyCIDRs {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid trustedProxyCIDRs entry")
		}
		m.trusted = append(m.trusted, n)
	}
	for _, s := range c.SourceRangeIPs {
		ip := net.ParseIP(s)
		if ip != nil {
			if !publicIP(ip) {
				return nil, fmt.Errorf("sourceRangeIPs must be public unicast")
			}
			bits := 128
			if ip.To4() != nil {
				ip = ip.To4()
				bits = 32
			}
			m.static = append(m.static, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid sourceRangeIPs entry")
		}
		if !publicNetwork(n) {
			return nil, fmt.Errorf("sourceRangeIPs CIDR includes non-public space")
		}
		m.static = append(m.static, n)
	}
	m.refresh(ctx)
	return m, nil
}

func (m *middleware) run(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}
			m.refresh(ctx)
		}
	}
}

func (m *middleware) refresh(ctx context.Context) {
	// Each host has its own deadline; an error never skips the remaining hosts.
	for _, host := range m.hosts {
		if ctx.Err() != nil {
			return
		}
		lookupCtx, cancel := context.WithTimeout(ctx, m.timeout)
		addresses, err := m.lookup(lookupCtx, host)
		contextErr := lookupCtx.Err()
		cancel()
		if err != nil || contextErr != nil {
			log.Print("ddnsallowlist: DNS lookup failed")
			continue
		}
		ips := make([]net.IP, 0, len(addresses))
		for _, address := range addresses {
			if publicIP(address.IP) && address.Zone == "" {
				ips = append(ips, append(net.IP(nil), address.IP...))
			}
		}
		if len(ips) == 0 {
			log.Print("ddnsallowlist: DNS lookup returned no public addresses")
			continue
		}
		m.mu.Lock()
		previous := m.entries[host]
		m.entries[host] = hostState{ips: ips, success: m.now()}
		m.mu.Unlock()
		if !sameIPs(previous.ips, ips) {
			log.Print("ddnsallowlist: DNS snapshot changed")
		}
	}
}
func sameIPs(a, b []net.IP) bool {
	left := make(map[string]bool)
	right := make(map[string]bool)
	for _, ip := range a {
		left[ip.String()] = true
	}
	for _, ip := range b {
		right[ip.String()] = true
	}
	if len(left) != len(right) {
		return false
	}
	for ip := range left {
		if !right[ip] {
			return false
		}
	}
	return true
}

func (m *middleware) allowed(ip net.IP) bool {
	for _, n := range m.static {
		if n.Contains(ip) {
			return true
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()
	for _, entry := range m.entries {
		if now.Before(entry.success) || now.Sub(entry.success) >= m.grace {
			continue
		}
		for _, candidate := range entry.ips {
			if candidate.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// requestIP never performs DNS and never trusts a header from an untrusted peer.
func (m *middleware) requestIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return nil
	}
	if m.depth == 0 {
		return peer
	}
	trusted := false
	for _, n := range m.trusted {
		if n.Contains(peer) {
			trusted = true
			break
		}
	}
	if !trusted {
		return nil
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	if len(parts) < m.depth {
		return nil
	}
	// Reject malformed chains, including empty or host:port elements.
	var selected net.IP
	for i, s := range parts {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			return nil
		}
		if i == len(parts)-m.depth {
			selected = ip
		}
	}
	return selected
}
func (m *middleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := m.requestIP(r)
	if ip != nil && m.allowed(ip) {
		m.next.ServeHTTP(w, r)
		return
	}
	http.Error(w, "Forbidden", http.StatusForbidden)
}
