package traefik_ddns_allowlist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSLookupPreservesAbsoluteIdentity(t *testing.T) {
	for _, tc := range []struct{ configured, expected string }{
		{"HoMe.Example.Org.", "home.example.org."},
		{"HoMe.Example.Org", "home.example.org"},
	} {
		t.Run(tc.configured, func(t *testing.T) {
			c := CreateConfig()
			c.SourceRangeHosts = []string{tc.configured}
			got := ""
			_, err := newMiddleware(context.Background(), next(), c, "identity", func(_ context.Context, host string) ([]net.IPAddr, error) {
				got = host
				return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
			}, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.expected {
				t.Fatalf("lookup identity changed: got %q want %q", got, tc.expected)
			}
		})
	}
}

func TestRelativeSnapshotCannotAuthorizeAbsoluteName(t *testing.T) {
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"home.example.org"}
	now := time.Now()
	clock := func() time.Time { return now }
	relative, err := newMiddleware(context.Background(), next(), c, "relative", func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	if status(relative, "1.1.1.1:123") != 204 {
		t.Fatal("relative fixture did not warm")
	}
	c.SourceRangeHosts = []string{"home.example.org."}
	absolute, err := newMiddleware(context.Background(), next(), c, "absolute", func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("offline") }, clock)
	if err != nil {
		t.Fatal(err)
	}
	if relative.statePath == absolute.statePath {
		t.Fatal("absolute and search-relative lookup identities share a snapshot namespace")
	}
	if status(absolute, "1.1.1.1:123") != 403 {
		t.Fatal("relative DNS result authorized a distinct absolute name during outage")
	}
}

func TestLegacySnapshotIdentitySchemaIsInvalidated(t *testing.T) {
	const legacy = "ddns-v1-public-v1"
	c := CreateConfig()
	c.StateDirectory = privateStateDir(t)
	c.SourceRangeHosts = []string{"home.example.org"}
	now := time.Now()
	sum := sha256.Sum256([]byte(legacy + "\n" + "home.example.org"))
	oldPath := filepath.Join(c.StateDirectory, hex.EncodeToString(sum[:])+".json")
	data, err := json.Marshal(diskSnapshot{Version: legacy, Entries: map[string]diskEntry{"home.example.org": {Addresses: []string{"1.1.1.1"}, Success: now}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(oldPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := constructMiddleware(context.Background(), next(), c, "new-schema", nil, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if m.statePath == oldPath {
		t.Fatal("legacy lookup-identity namespace was reused")
	}
	if status(m, "1.1.1.1:123") != 403 {
		t.Fatal("legacy ambiguous lookup identity restored permission")
	}
}
