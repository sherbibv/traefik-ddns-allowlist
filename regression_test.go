package traefik_ddns_allowlist

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

// These regression tests cover interactions of the independently implemented slices.
func TestHostSuccessDoesNotRenewOtherHostGrace(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"a.example.org", "b.example.org"}
	c.StaleGraceSeconds = 10
	clock := time.Unix(100, 0)
	failA := false
	lookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == "a.example.org" {
			if failA {
				return nil, errors.New("offline")
			}
			return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	failA = true
	clock = clock.Add(9 * time.Second)
	m.refresh(context.Background())
	clock = clock.Add(time.Second)
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("another host renewed failed host's grace")
	}
	if status(m, "1.1.1.1:123") != 204 {
		t.Fatal("fresh host expired with failed host")
	}
}

func TestBackgroundRecoveryFromInitialFailure(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	calls := 0
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("initially offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("initial outage allowed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() { m.run(ctx, ticks); close(done) }()
	// Receipt of a second unbuffered tick proves processing the first has completed.
	ticks <- time.Now()
	ticks <- time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("loop did not stop")
	}
	if status(m, "8.8.8.8:123") != 204 {
		t.Fatal("ticker did not recover startup outage")
	}
}

func TestZeroValueConfigUsesDefaults(t *testing.T) {
	m, err := newMiddleware(context.Background(), next(), &Config{}, "test", nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if m.interval != 60*time.Second || m.timeout != 6*time.Second || m.grace != 3600*time.Second {
		t.Fatal("zero-value durations did not use defaults")
	}
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("empty default config allowed")
	}
}

func TestMultipleHeaderFieldsAndCopiedTrust(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeIPs = []string{"8.8.8.8"}
	c.XForwardedForDepth = 1
	c.TrustedProxyCIDRs = []string{"10.0.0.1/32"}
	h, err := New(context.Background(), next(), c, "test")
	if err != nil {
		t.Fatal(err)
	}
	c.TrustedProxyCIDRs[0] = "0.0.0.0/0"
	c.XForwardedForDepth = 0
	r := httptest.NewRequest("GET", "http://example.org/", nil)
	r.RemoteAddr = "10.0.0.1:123"
	r.Header.Add("X-Forwarded-For", "1.1.1.1")
	r.Header.Add("X-Forwarded-For", "8.8.8.8")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal("multiple fields not selected from right")
	}
	r.RemoteAddr = "1.1.1.1:123"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("caller widened proxy trust")
	}
	r.RemoteAddr = "bad-peer"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("malformed socket allowed")
	}
}

func TestCanceledPublicConstructorStillDenies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := CreateConfig()
	c.SourceRangeHosts = []string{"localhost"}
	h, err := New(ctx, next(), c, "test")
	if err != nil {
		t.Fatal(err)
	}
	if status(h, "127.0.0.1:123") != 403 {
		t.Fatal("canceled constructor allowed local peer")
	}
}

func TestMixedDNSAnswersFilterUnsafeAddresses(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("8.8.8.8")},
			{IP: net.ParseIP("2606:4700:4700::1111"), Zone: "unexpected-zone"},
			{IP: net.ParseIP("::ffff:10.0.0.1")},
		}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if status(m, "8.8.8.8:123") != 204 {
		t.Fatal("safe address in mixed answer denied")
	}
	for _, peer := range []string{"127.0.0.1:123", "10.0.0.1:123", "[2606:4700:4700::1111]:123"} {
		if status(m, peer) != 403 {
			t.Fatalf("unsafe address allowed: %s", peer)
		}
	}
}
