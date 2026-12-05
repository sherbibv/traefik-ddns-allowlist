package traefik_ddns_allowlist

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func status(h http.Handler, peer string) int {
	r := httptest.NewRequest("GET", "http://example.org/", nil)
	r.RemoteAddr = peer
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}
func next() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
}
func TestInvalidConfig(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"invalid IP", func(c *Config) { c.SourceRangeIPs = []string{"nope"} }},
		{"private static", func(c *Config) { c.SourceRangeIPs = []string{"10.0.0.1"} }},
		{"mixed public private CIDR", func(c *Config) { c.SourceRangeIPs = []string{"8.0.0.0/6"} }},
		{"documentation static", func(c *Config) { c.SourceRangeIPs = []string{"192.0.2.1"} }},
		{"wide CIDR", func(c *Config) { c.SourceRangeIPs = []string{"0.0.0.0/0"} }},
		{"negative interval", func(c *Config) { c.RefreshIntervalSeconds = -1 }},
		{"negative timeout", func(c *Config) { c.LookupTimeoutSeconds = -1 }},
		{"negative grace", func(c *Config) { c.StaleGraceSeconds = -1 }},
		{"overflow duration", func(c *Config) { c.StaleGraceSeconds = int(^uint(0) >> 1) }},
		{"negative depth", func(c *Config) { c.XForwardedForDepth = -1 }},
		{"untrusted header mode", func(c *Config) { c.XForwardedForDepth = 1 }},
		{"invalid proxy CIDR", func(c *Config) { c.TrustedProxyCIDRs = []string{"oops"} }},
		{"empty host", func(c *Config) { c.SourceRangeHosts = []string{""} }},
		{"URL host", func(c *Config) { c.SourceRangeHosts = []string{"https://example.org"} }},
		{"IP host", func(c *Config) { c.SourceRangeHosts = []string{"8.8.8.8"} }},
		{"long host", func(c *Config) { c.SourceRangeHosts = []string{strings.Repeat("a", 64) + ".org"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := CreateConfig()
			tc.edit(c)
			if _, err := New(context.Background(), next(), c, "test"); err == nil {
				t.Fatal("expected config rejection")
			}
		})
	}
	if _, err := New(context.Background(), next(), nil, "test"); err == nil {
		t.Fatal("nil config accepted")
	}
}

func TestDNSIndependentHostsAndNoRequestLookup(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"offline.example.org", "home.example.org"}
	var calls int32
	lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		atomic.AddInt32(&calls, 1)
		if _, ok := ctx.Deadline(); !ok {
			t.Error("lookup has no bounded context")
		}
		if host == "offline.example.org" {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("2606:4700:4700::1111")}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if got := status(m, "8.8.8.8:123"); got != 204 {
		t.Fatalf("healthy host denied: %d", got)
	}
	if got := status(m, "[2606:4700:4700::1111]:123"); got != 204 {
		t.Fatalf("IPv6 denied: %d", got)
	}
	if got := status(m, "[2606:4700:4700::1112]:123"); got != 403 {
		t.Fatalf("non-exact IPv6 allowed: %d", got)
	}
	for i := 0; i < 20; i++ {
		status(m, "1.1.1.1:123")
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("requests performed DNS: %d", got)
	}
}

func TestGraceExpiryAndRecovery(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	c.StaleGraceSeconds = 10
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fail := false
	current := "8.8.8.8"
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		if fail {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP(current)}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	fail = true
	clock = clock.Add(9 * time.Second)
	m.refresh(context.Background())
	if status(m, "8.8.8.8:123") != 204 {
		t.Fatal("last success lost before grace")
	}
	clock = clock.Add(time.Second) // exact boundary, with NO refresh: every request must expire.
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("expired address allowed")
	}
	fail = false
	current = "1.1.1.1"
	m.refresh(context.Background())
	if status(m, "8.8.8.8:123") != 403 || status(m, "1.1.1.1:123") != 204 {
		t.Fatal("recovery must replace old snapshot")
	}
}

func TestStartupFailureAndUnsafeDNSDeny(t *testing.T) {
	for _, ip := range []string{"error", "empty", "127.0.0.1", "10.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "192.0.2.1", "198.51.100.1", "203.0.113.1", "100.64.0.1", "::1", "::", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "3fff::1"} {
		t.Run(ip, func(t *testing.T) {
			c := CreateConfig()
			c.SourceRangeHosts = []string{"home.example.org"}
			lookup := func(context.Context, string) ([]net.IPAddr, error) {
				if ip == "error" {
					return nil, errors.New("offline")
				}
				if ip == "empty" {
					return nil, nil
				}
				return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
			}
			m, err := newMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
			if err != nil {
				t.Fatalf("DNS outage must initialize: %v", err)
			}
			if status(m, net.JoinHostPort(ip, "123")) != 403 || status(m, "8.8.8.8:123") != 403 {
				t.Fatal("unsafe DNS address allowed")
			}
		})
	}
}

func TestForwardedHeaderTrust(t *testing.T) {
	for _, tc := range []struct {
		name, peer, header string
		depth, want        int
	}{
		{"default ignores spoof", "1.1.1.1:123", "8.8.8.8", 0, 403},
		{"default ignores header", "8.8.8.8:123", "garbage", 0, 204},
		{"trusted rightmost", "10.0.0.1:123", "1.1.1.1, 8.8.8.8", 1, 204},
		{"right not left", "10.0.0.1:123", "8.8.8.8, 1.1.1.1", 1, 403},
		{"depth two", "10.0.0.1:123", "8.8.8.8, 1.1.1.1", 2, 204},
		{"untrusted spoof", "1.1.1.1:123", "8.8.8.8", 1, 403},
		{"untrusted allowed socket", "8.8.8.8:123", "8.8.8.8", 1, 403},
		{"missing", "10.0.0.1:123", "", 1, 403},
		{"too short", "10.0.0.1:123", "8.8.8.8", 2, 403},
		{"malformed selected", "10.0.0.1:123", "8.8.8.8, nope", 1, 403},
		{"malformed unselected", "10.0.0.1:123", "nope, 8.8.8.8", 1, 403},
		{"empty element", "10.0.0.1:123", ",8.8.8.8", 1, 403},
		{"port rejected", "10.0.0.1:123", "8.8.8.8:123", 1, 403},
		{"IPv6 header", "10.0.0.1:123", "2606:4700:4700::1111", 1, 204},
		{"bad peer", "not-an-ip:123", "8.8.8.8", 1, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := CreateConfig()
			c.SourceRangeIPs = []string{"8.8.8.8", "2606:4700:4700::1111"}
			c.XForwardedForDepth = tc.depth
			c.TrustedProxyCIDRs = []string{"10.0.0.0/8"}
			h, err := New(context.Background(), next(), c, "test")
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "http://example.org/", nil)
			r.RemoteAddr = tc.peer
			r.Header.Set("X-Forwarded-For", tc.header)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d want %d", w.Code, tc.want)
			}
		})
	}
}

func TestBackgroundRefreshCancellation(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls int32
	entered := make(chan struct{})
	lookupCanceled := make(chan struct{})
	lookup := func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return nil, errors.New("startup unavailable")
		}
		close(entered)
		<-ctx.Done()
		close(lookupCanceled)
		return nil, ctx.Err()
	}
	m, err := newMiddleware(ctx, next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() { m.run(ctx, ticks); close(done) }()
	ticks <- time.Now()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("tick did not trigger refresh")
	}
	cancel()
	select {
	case <-lookupCanceled:
	case <-time.After(time.Second):
		t.Fatal("lookup not canceled")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("background loop did not exit")
	}
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("failed startup allowed request")
	}
}

func TestLogOnlySnapshotChangesAndSafeErrors(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	fail := false
	ip := "8.8.8.8"
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		if fail {
			return nil, errors.New("secret-sensitive-error")
		}
		return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	m.refresh(context.Background())
	ip = "1.1.1.1"
	m.refresh(context.Background())
	fail = true
	m.refresh(context.Background())
	text := output.String()
	if strings.Count(text, "DNS snapshot changed") != 2 {
		t.Fatalf("expected two snapshot changes, got %q", text)
	}
	if !strings.Contains(text, "DNS lookup failed") {
		t.Fatal("missing error log")
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "secret-sensitive-error", "home.example.org"} {
		if strings.Contains(text, s) {
			t.Fatal("sensitive log content")
		}
	}
}

func TestCanceledRefreshSkipsRemainingHosts(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"a.example.org", "b.example.org"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	lookup := func(context.Context, string) ([]net.IPAddr, error) { calls++; cancel(); return nil, context.Canceled }
	_, err := newMiddleware(ctx, next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("canceled refresh started %d lookups", calls)
	}
}

func TestHungRefreshDoesNotBlockExpiry(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	c.StaleGraceSeconds = 10
	var seconds int64
	var calls int32
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	defer func() { close(release); <-done }()
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		if atomic.AddInt32(&calls, 1) > 1 {
			close(entered)
			<-release
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	clock := func() time.Time { return time.Unix(atomic.LoadInt64(&seconds), 0) }
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, clock)
	if err != nil {
		t.Fatal(err)
	}
	go func() { m.refresh(context.Background()); close(done) }()
	<-entered
	atomic.StoreInt64(&seconds, 10)
	result := make(chan int, 1)
	go func() { result <- status(m, "8.8.8.8:123") }()
	select {
	case got := <-result:
		if got != 403 {
			t.Fatalf("expired while DNS hung: %d", got)
		}
	case <-time.After(time.Second):
		t.Fatal("request blocked on DNS lock")
	}
	// release is deferred to unblock refresh even on a failed assertion.
}

func TestImmutableSnapshotsAndConcurrentRefresh(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	c.SourceRangeIPs = []string{"1.1.1.1"}
	c.TrustedProxyCIDRs = []string{"10.0.0.0/8"}
	answer := net.ParseIP("8.8.8.8")
	lookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host != "home.example.org" {
			t.Error("caller mutated host snapshot")
		}
		return []net.IPAddr{{IP: answer}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	c.SourceRangeHosts[0] = "changed.example.org"
	c.SourceRangeIPs[0] = "9.9.9.9"
	c.TrustedProxyCIDRs[0] = "0.0.0.0/0"
	c.XForwardedForDepth = 1
	answer[len(answer)-1] = 9
	if status(m, "8.8.8.8:123") != 204 || status(m, "1.1.1.1:123") != 204 || status(m, "9.9.9.9:123") != 403 {
		t.Fatal("caller or resolver mutated saved snapshot")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if j%10 == 0 {
					m.refresh(context.Background())
				}
				if status(m, "1.1.1.1:123") != 204 {
					t.Error("static allow lost")
				}
				if status(m, "4.4.4.4:123") != 403 {
					t.Error("unexpected allow")
				}
			}
		}()
	}
	wg.Wait()
}

func TestStaticAllowAndEmptyDeny(t *testing.T) {
	for _, tc := range []struct {
		ips  []string
		peer string
		want int
	}{
		{nil, "8.8.8.8:123", 403}, {[]string{"8.8.8.8"}, "8.8.8.8:123", 204},
		{[]string{"8.8.8.0/24"}, "8.8.8.9:123", 204}, {[]string{"8.8.8.8"}, "1.1.1.1:123", 403},
		{[]string{"2606:4700:4700::1111"}, "[2606:4700:4700::1111]:123", 204},
	} {
		c := CreateConfig()
		c.SourceRangeIPs = tc.ips
		ctx, cancel := context.WithCancel(context.Background())
		h, err := New(ctx, next(), c, "test")
		if err != nil {
			t.Fatal(err)
		}
		if got := status(h, tc.peer); got != tc.want {
			t.Errorf("peer %s: got %d want %d", tc.peer, got, tc.want)
		}
		cancel()
	}
}
