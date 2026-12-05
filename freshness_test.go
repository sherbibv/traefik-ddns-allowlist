package traefik_ddns_allowlist

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPersistentRestoreAndWriteFailureAreSafelyObservable(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"private.example.org"}
	now := time.Now()
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	original, err := newMiddleware(context.Background(), next(), c, "test", lookup, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	output.Reset()
	restored, err := constructMiddleware(context.Background(), next(), c, "test", lookup, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "to=stale reason=persisted snapshot restored") {
		t.Fatal("restored unverified state not observable")
	}
	_ = os.Chmod(original.statePath, 0660)
	restored.refresh(context.Background())
	restored.refresh(context.Background())
	_ = os.Chmod(original.statePath, 0600)
	restored.refresh(context.Background())
	text := output.String()
	if strings.Count(text, "snapshot persistence failed") != 1 || strings.Count(text, "snapshot persistence recovered") != 1 {
		t.Fatalf("missing/noisy persistence transitions: %q", text)
	}
	for _, s := range []string{c.StateDirectory, "private.example.org", "8.8.8.8"} {
		if strings.Contains(text, s) {
			t.Fatal("persistence log leaked private state")
		}
	}
}

func TestAgeWorkerObservesExpiryWithoutDNSOrRequests(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	c.StaleGraceSeconds = 10
	var seconds int64
	now := func() time.Time { return time.Unix(atomic.LoadInt64(&seconds), 0) }
	m, err := newMiddleware(context.Background(), next(), c, "test", func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.runAge(ctx, ticks); close(done) }()
	atomic.StoreInt64(&seconds, 10)
	ticks <- time.Now()
	ticks <- time.Now()
	cancel()
	<-done
	if strings.Count(output.String(), "from=healthy to=expired") != 1 {
		t.Fatalf("expiry was not independently observed: %q", output.String())
	}
}

func TestFreshnessTransitionsWithoutAddressChange(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	c := CreateConfig()
	c.SourceRangeHosts = []string{"private.example.org"}
	c.StaleGraceSeconds = 10
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fail := false
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		if fail {
			return nil, errors.New("secret-resolver-error")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	m, err := newMiddleware(context.Background(), next(), c, "route\nFORGED\r"+strings.Repeat("x", 300), lookup, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	m.refresh(context.Background()) // unchanged success is quiet
	fail = true
	m.refresh(context.Background())
	m.refresh(context.Background())
	clock = clock.Add(10 * time.Second)
	status(m, "1.1.1.1:123")
	status(m, "1.1.1.1:123") // no lookup needed to observe expiry
	fail = false
	m.refresh(context.Background()) // identical addresses must log recovery
	text := output.String()
	for _, transition := range []string{"from=healthy to=stale", "from=stale to=expired", "from=expired to=healthy"} {
		if strings.Count(text, transition) != 1 {
			t.Fatalf("missing/repeated %s in %q", transition, text)
		}
	}
	if strings.Count(text, "DNS snapshot changed") != 1 || strings.Count(text, "DNS lookup failed") != 1 {
		t.Fatalf("unchanged refresh/failure noise: %q", text)
	}
	if !strings.Contains(text, "middleware=route_FORGED_") || !strings.Contains(text, "host=") || !strings.Contains(text, "[WARN]") || !strings.Contains(text, "[INFO]") {
		t.Fatalf("missing safe context/severity: %q", text)
	}
	for _, s := range []string{"private.example.org", "8.8.8.8", "secret-resolver-error", "\nFORGED", "\r", strings.Repeat("x", 100)} {
		if strings.Contains(text, s) {
			t.Fatalf("unsafe logging %q", text)
		}
	}
}
