package traefik_ddns_allowlist

import (
	"context"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestAsyncConstructorImmediatelyRefreshesAndCancels(t *testing.T) {
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	entered := make(chan struct{})
	canceled := make(chan struct{})
	finished := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lookup := func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		close(entered)
		<-ctx.Done()
		close(canceled)
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	var h http.Handler
	var err error
	go func() { h, err = newAsyncMiddleware(ctx, next(), c, "test", lookup, time.Now); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("async constructor waited for hung DNS")
	}
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("background loop did not refresh immediately")
	}
	if status(h, "8.8.8.8:123") != 403 {
		t.Fatal("missing state did not deny")
	}
	cancel()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("background resolver not canceled")
	}
	// Join a second refresh on the publication mutex before checking no publication.
	stateIO.Lock()
	stateIO.Unlock()
	if status(h, "8.8.8.8:123") != 403 {
		t.Fatal("canceled worker published success")
	}
}

func TestConstructionDoesNotWaitForDNS(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	lookup := func(context.Context, string) ([]net.IPAddr, error) { close(entered); <-release; return nil, nil }
	c := CreateConfig()
	c.SourceRangeHosts = []string{"home.example.org"}
	done := make(chan struct{})
	go func() {
		_, _ = constructMiddleware(context.Background(), next(), c, "test", lookup, time.Now)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("construction blocked on DNS")
	}
	select {
	case <-entered:
		t.Fatal("constructor performed DNS")
	default:
	}
}

func TestCanceledSuccessCannotPublish(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"home.example.org"}
	ctx, cancel := context.WithCancel(context.Background())
	m, err := newMiddleware(ctx, next(), c, "test", func(context.Context, string) ([]net.IPAddr, error) {
		cancel()
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("canceled success published")
	}
	if _, err := os.Stat(m.statePath); !os.IsNotExist(err) {
		t.Fatal("canceled success persisted")
	}
}
