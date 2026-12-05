package traefik_ddns_allowlist

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func privateStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if safeStateDirectory(dir) == nil {
		return dir
	}
	// Hosted runners commonly use a world-writable /tmp. Do not weaken the
	// production permission checks to accommodate an unsafe test ancestor.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err = os.MkdirTemp(home, ".ddns-state-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := safeStateDirectory(dir); err != nil {
		t.Fatalf("no secure directory for persistence fixtures: %v", err)
	}
	return dir
}

func TestPrivateStateDirectoryAvoidsInsecureSystemTemp(t *testing.T) {
	insecure := t.TempDir()
	if err := os.Chmod(insecure, 0777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", insecure)
	t.Run("separate temporary root", func(t *testing.T) {
		dir := privateStateDir(t)
		if err := safeStateDirectory(dir); err != nil {
			t.Fatalf("test fixture inherited an insecure temporary ancestor: %v", err)
		}
		if strings.HasPrefix(dir, insecure+string(os.PathSeparator)) {
			t.Fatal("private state fixture remained below world-writable TMPDIR")
		}
	})
}

func TestPersistentSharedNamespaceWithDifferentGraceKeepsNewestSuccess(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"a.example.org", "b.example.org"}
	c.StaleGraceSeconds = 100
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := base
	good := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	long, err := newMiddleware(context.Background(), next(), c, "long", good, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	c.StaleGraceSeconds = 1
	short, err := constructMiddleware(context.Background(), next(), c, "short", nil, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Second)
	short.lookup = func(_ context.Context, h string) ([]net.IPAddr, error) {
		if h == "a.example.org" {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	short.refresh(context.Background())
	c.StaleGraceSeconds = 100
	restored, err := constructMiddleware(context.Background(), next(), c, "restore", nil, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if status(long, "1.1.1.1:123") != 204 || status(restored, "1.1.1.1:123") != 204 {
		t.Fatal("short-grace writer erased another route's valid success")
	}
	if status(short, "1.1.1.1:123") != 403 {
		t.Fatal("shared state bypassed local grace")
	}
}

func TestPersistentEqualTimestampsDoNotResurrectOldAnswers(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"a.example.org", "b.example.org"}
	now := time.Now()
	clock := func() time.Time { return now }
	a, err := constructMiddleware(context.Background(), next(), c, "a", nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	b, err := constructMiddleware(context.Background(), next(), c, "b", nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	a.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	b.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	a.refresh(context.Background())
	b.refresh(context.Background())
	a.lookup = func(_ context.Context, h string) ([]net.IPAddr, error) {
		if h == "a.example.org" {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	a.refresh(context.Background())
	restored, err := constructMiddleware(context.Background(), next(), c, "restored", nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	if status(restored, "8.8.8.8:123") != 403 {
		t.Fatal("equal timestamp stale instance resurrected replaced answer")
	}
}

func TestPersistenceWaitDoesNotRenewDNSSuccessAge(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"home.example.org"}
	c.StaleGraceSeconds = 10
	var seconds int64
	captured := make(chan struct{}, 1)
	now := func() time.Time {
		value := time.Unix(100+atomic.LoadInt64(&seconds), 0)
		select {
		case captured <- struct{}{}:
		default:
		}
		return value
	}
	m, err := constructMiddleware(context.Background(), next(), c, "test", func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-captured:
	default:
	}
	stateIO.Lock()
	done := make(chan struct{})
	go func() { m.refresh(context.Background()); close(done) }()
	select {
	case <-captured:
	case <-time.After(time.Second):
		stateIO.Unlock()
		<-done
		t.Fatal("DNS success time not captured before persistence wait")
	}
	atomic.StoreInt64(&seconds, 10)
	stateIO.Unlock()
	<-done
	if m.freshness["home.example.org"] != "expired" {
		t.Fatal("delayed expired publication reported healthy")
	}
	atomic.StoreInt64(&seconds, 10)
	if status(m, "8.8.8.8:123") != 403 {
		t.Fatal("persistence lock wait renewed DNS timestamp")
	}
}

func TestPersistentInstancesMergeNewestSuccess(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"a.example.org", "b.example.org"}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a, err := constructMiddleware(context.Background(), next(), c, "a", nil, func() time.Time { return base.Add(time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	b, err := constructMiddleware(context.Background(), next(), c, "b", nil, func() time.Time { return base.Add(2 * time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	a.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	b.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	a.refresh(context.Background())
	b.refresh(context.Background())
	a.now = func() time.Time { return base.Add(3 * time.Second) }
	a.lookup = func(_ context.Context, h string) ([]net.IPAddr, error) {
		if h == "a.example.org" {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}
	a.refresh(context.Background()) // stale a.example.org must not overwrite newer records.
	restored, err := constructMiddleware(context.Background(), next(), c, "restore", nil, func() time.Time { return base.Add(3 * time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	if status(restored, "1.1.1.1:123") != 204 || status(restored, "8.8.8.8:123") != 403 {
		t.Fatal("older instance overwrote newer successes")
	}
	// Concurrent partial successes must merge rather than erase the other host.
	a.now = func() time.Time { return base.Add(4 * time.Second) }
	b.now = a.now
	a.lookup = func(_ context.Context, h string) ([]net.IPAddr, error) {
		if h == "b.example.org" {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	b.lookup = func(_ context.Context, h string) ([]net.IPAddr, error) {
		if h == "a.example.org" {
			return nil, errors.New("offline")
		}
		return []net.IPAddr{{IP: net.ParseIP("9.9.9.9")}}, nil
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.refresh(context.Background()) }()
	go func() { defer wg.Done(); b.refresh(context.Background()) }()
	wg.Wait()
	restored, err = constructMiddleware(context.Background(), next(), c, "restore", nil, func() time.Time { return base.Add(5 * time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	if status(restored, "8.8.8.8:123") != 204 || status(restored, "9.9.9.9:123") != 204 || status(restored, "1.1.1.1:123") != 403 {
		t.Fatal("concurrent partial successes lost or resurrected")
	}
	info, err := os.Stat(restored.statePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("snapshot not private")
	}
	files, _ := os.ReadDir(c.StateDirectory)
	if len(files) != 1 {
		t.Fatal("temporary files left behind")
	}
}

func TestPersistentNamespaceNormalizedHostsAndStaticSeparation(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"B.EXAMPLE.ORG.", "a.example.org", "a.example.org"}
	c.SourceRangeIPs = []string{"1.1.1.1"}
	now := time.Now()
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	original, err := newMiddleware(context.Background(), next(), c, "test", lookup, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	c.SourceRangeHosts = []string{"a.example.org", "b.example.org."}
	c.SourceRangeIPs = nil
	restored, err := constructMiddleware(context.Background(), next(), c, "test", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if original.statePath != restored.statePath || status(restored, "8.8.8.8:123") != 204 {
		t.Fatal("equivalent host set did not restore")
	}
	if status(restored, "1.1.1.1:123") != 403 {
		t.Fatal("static entry persisted")
	}
	c.SourceRangeHosts = []string{"different.example.org"}
	changed, err := constructMiddleware(context.Background(), next(), c, "test", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if changed.statePath == original.statePath || status(changed, "8.8.8.8:123") != 403 {
		t.Fatal("changed hostname set reused permission")
	}
}

func TestPersistentUnsafePathsAndBoundedReads(t *testing.T) {
	insecureTemp := t.TempDir()
	if err := os.Chmod(insecureTemp, 0777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", insecureTemp)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, kind := range []string{"directory writable", "directory symlink", "ancestor writable", "file writable", "file symlink", "oversized", "bad schema", "corrupt", "missing"} {
		t.Run(kind, func(t *testing.T) {
			root := privateStateDir(t)
			dir := filepath.Join(root, "state")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			c := CreateConfig()
			c.StateDirectory = dir
			c.SourceRangeHosts = []string{"home.example.org"}
			path := snapshotPath(dir, c.SourceRangeHosts)
			s := diskSnapshot{Version: snapshotVersion, Entries: map[string]diskEntry{"home.example.org": {Addresses: []string{"8.8.8.8"}, Success: now}}}
			if kind == "bad schema" {
				s.Version = "unknown"
			}
			data, _ := json.Marshal(s)
			if kind == "oversized" {
				data = append(data, []byte(strings.Repeat(" ", 2<<20))...)
			}
			if kind == "corrupt" {
				data = []byte("{broken")
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "directory writable":
				_ = os.Chmod(dir, 0770)
			case "directory symlink":
				link := filepath.Join(root, "link")
				_ = os.Symlink(dir, link)
				c.StateDirectory = link
			case "ancestor writable":
				_ = os.Chmod(root, 0770)
			case "file writable":
				_ = os.Chmod(path, 0660)
			case "file symlink":
				target := filepath.Join(root, "target")
				_ = os.Rename(path, target)
				_ = os.Symlink(target, path)
			case "missing":
				_ = os.Remove(path)
			}
			m, err := constructMiddleware(context.Background(), next(), c, "test", nil, func() time.Time { return now })
			if strings.HasPrefix(kind, "directory") || kind == "ancestor writable" {
				if err == nil {
					t.Fatal("unsafe directory accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if status(m, "8.8.8.8:123") != 403 {
				t.Fatal("unsafe/missing snapshot trusted")
			}
			if kind == "file symlink" || kind == "file writable" {
				m.lookup = func(context.Context, string) ([]net.IPAddr, error) {
					return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
				}
				m.refresh(context.Background())
				info, _ := os.Lstat(path)
				if kind == "file symlink" && info.Mode()&os.ModeSymlink == 0 {
					t.Fatal("unsafe symlink replaced")
				}
				target := path
				if kind == "file symlink" {
					target = filepath.Join(root, "target")
				}
				after, _ := os.ReadFile(target)
				if string(after) != string(data) {
					t.Fatal("unsafe file overwritten")
				}
			}
		})
	}
}

func TestPersistentSnapshotValidation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		edit func(*diskSnapshot)
	}{
		{"unknown host", func(s *diskSnapshot) {
			s.Entries["intruder.example.org"] = diskEntry{Addresses: []string{"1.1.1.1"}, Success: now}
		}},
		{"private address", func(s *diskSnapshot) {
			s.Entries["bad.example.org"] = diskEntry{Addresses: []string{"8.8.4.4", "10.0.0.1"}, Success: now}
		}},
		{"malformed address", func(s *diskSnapshot) {
			s.Entries["bad.example.org"] = diskEntry{Addresses: []string{"8.8.4.4", "invalid"}, Success: now}
		}},
		{"future", func(s *diskSnapshot) {
			s.Entries["bad.example.org"] = diskEntry{Addresses: []string{"8.8.4.4"}, Success: now.Add(time.Nanosecond)}
		}},
		{"expired", func(s *diskSnapshot) {
			s.Entries["bad.example.org"] = diskEntry{Addresses: []string{"8.8.4.4"}, Success: now.Add(-time.Hour)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := CreateConfig()
			c.StateDirectory = privateStateDir(t)
			c.SourceRangeHosts = []string{"good.example.org", "bad.example.org"}
			s := diskSnapshot{Version: snapshotVersion, Entries: map[string]diskEntry{"good.example.org": {Addresses: []string{"8.8.8.8"}, Success: now}}}
			tc.edit(&s)
			data, _ := json.Marshal(s)
			if err := os.WriteFile(snapshotPath(c.StateDirectory, c.SourceRangeHosts), data, 0600); err != nil {
				t.Fatal(err)
			}
			m, err := constructMiddleware(context.Background(), next(), c, "test", nil, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			if status(m, "8.8.8.8:123") != 204 {
				t.Fatal("valid independent entry lost")
			}
			for _, ip := range []string{"1.1.1.1:123", "8.8.4.4:123", "10.0.0.1:123"} {
				if status(m, ip) != 403 {
					t.Fatalf("invalid entry allowed %s", ip)
				}
			}
		})
	}
}

func TestPersistentReloadPreservesOriginalSuccess(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"home.example.org"}
	c.StaleGraceSeconds = 10
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	good := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	bad := func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("offline") }
	m, err := newMiddleware(context.Background(), next(), c, "first", good, now)
	if err != nil {
		t.Fatal(err)
	}
	if status(m, "8.8.8.8:123") != 204 {
		t.Fatal("initial success denied")
	}
	clock = clock.Add(9 * time.Second)
	restored, err := newMiddleware(context.Background(), next(), c, "second", bad, now)
	if err != nil {
		t.Fatal(err)
	}
	if status(restored, "8.8.8.8:123") != 204 {
		t.Fatal("fresh persisted state lost on outage")
	}
	clock = clock.Add(time.Second)
	if status(restored, "8.8.8.8:123") != 403 {
		t.Fatal("restoration renewed timestamp")
	}
	restarted, err := newMiddleware(context.Background(), next(), c, "third", bad, now)
	if err != nil {
		t.Fatal(err)
	}
	if status(restarted, "8.8.8.8:123") != 403 {
		t.Fatal("restart resurrected expired state")
	}
}
