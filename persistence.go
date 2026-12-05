package traefik_ddns_allowlist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Bump whenever the schema or public-address policy changes.
const snapshotVersion = "ddns-v2-lookup-identity-public-v1"
const maxSnapshotBytes = 1 << 20

// Serializes read/merge/atomic replacement across all middleware instances in
// this process, including old and new configuration generations. Never share
// a state directory with another process/container: there is no cross-process lock.
var stateIO sync.Mutex

// No syscall locks: the directory and all ancestors must be protected from
// other users. Same-UID malicious writers are outside this trust boundary.
func safeStateDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("unsafe directory")
	}
	for path := dir; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe directory")
		}
		if path == dir && info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("directory not private")
		}
		if path == filepath.Dir(path) {
			break
		}
	}
	return nil
}
func safeSnapshotFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxSnapshotBytes {
		return fmt.Errorf("unsafe snapshot")
	}
	return nil
}

type diskEntry struct {
	Addresses []string  `json:"addresses"`
	Success   time.Time `json:"success"`
}
type diskSnapshot struct {
	Version string               `json:"version"`
	Entries map[string]diskEntry `json:"entries"`
}

func normalizedHosts(hosts []string) []string {
	set := make(map[string]bool)
	for _, host := range hosts {
		// Case is DNS-insensitive, but a trailing dot selects an absolute name
		// rather than a search-relative lookup. Preserve it in both the resolver
		// argument and persistence namespace.
		set[strings.ToLower(host)] = true
	}
	result := make([]string, 0, len(set))
	for host := range set {
		result = append(result, host)
	}
	sort.Strings(result)
	return result
}

func snapshotPath(dir string, hosts []string) string {
	normalized := normalizedHosts(hosts)
	sum := sha256.Sum256([]byte(snapshotVersion + "\n" + strings.Join(normalized, "\n")))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".json")
}
func (m *middleware) readSnapshot(retainExpired bool) map[string]hostState {
	entries := make(map[string]hostState)
	if safeStateDirectory(filepath.Dir(m.statePath)) != nil || safeSnapshotFile(m.statePath) != nil {
		return entries
	}
	file, err := os.Open(m.statePath)
	if err != nil {
		return entries
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
	if err != nil || len(data) > maxSnapshotBytes {
		return entries
	}
	var snapshot diskSnapshot
	if json.Unmarshal(data, &snapshot) != nil || snapshot.Version != snapshotVersion {
		return entries
	}
	now := m.now()
	for host, entry := range snapshot.Entries {
		member := false
		for _, configured := range m.hosts {
			if host == configured {
				member = true
				break
			}
		}
		if !member || entry.Success.IsZero() || len(entry.Addresses) == 0 {
			continue
		}
		if now.Before(entry.Success) || !retainExpired && now.Sub(entry.Success) >= m.grace {
			continue
		}
		ips := []net.IP{}
		valid := true
		for _, s := range entry.Addresses {
			ip := net.ParseIP(s)
			if !publicIP(ip) {
				valid = false
				break
			}
			ips = append(ips, ip)
		}
		if !valid {
			continue
		}
		entries[host] = hostState{ips: ips, success: entry.Success}
	}
	return entries
}

// publish serializes read/merge/write across instances. Entries are immutable;
// neither DNS nor filesystem I/O holds the request-state mutex.
func (m *middleware) publish(ctx context.Context, host string, current hostState) {
	stateIO.Lock()
	defer stateIO.Unlock()
	if ctx.Err() != nil {
		return
	}
	entries := make(map[string]hostState)
	if m.statePath != "" {
		entries = m.readSnapshot(true)
	}
	m.mu.RLock()
	for key, entry := range m.entries {
		if entry.success.After(entries[key].success) {
			entries[key] = entry
		}
	}
	m.mu.RUnlock()
	if !current.success.Before(entries[host].success) {
		entries[host] = current
	}
	persistErr := m.writeSnapshot(ctx, entries)
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	previous := m.entries[host]
	if persistErr != nil && !m.persistenceFailed {
		m.event("WARN", host, "snapshot persistence failed")
	}
	if persistErr == nil && m.persistenceFailed {
		m.event("INFO", host, "snapshot persistence recovered")
	}
	m.persistenceFailed = persistErr != nil
	m.entries = entries
	delete(m.failures, host)
	state := "healthy"
	reason := "DNS lookup recovered"
	now := m.now()
	published := entries[host]
	if now.Before(published.success) || now.Sub(published.success) >= m.grace {
		state = "expired"
		reason = "maximum age reached before publication"
	}
	m.transitionLocked(host, state, reason)
	if !sameIPs(previous.ips, entries[host].ips) {
		m.event("INFO", host, "DNS snapshot changed")
	}
}

// Caller holds stateIO; no request-state lock is held during filesystem I/O.
func (m *middleware) writeSnapshot(ctx context.Context, entries map[string]hostState) error {
	if m.statePath == "" {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	snapshot := diskSnapshot{Version: snapshotVersion, Entries: make(map[string]diskEntry)}
	now := m.now()
	for host, entry := range entries {
		if now.Before(entry.success) {
			continue
		}
		addresses := make([]string, 0, len(entry.ips))
		for _, ip := range entry.ips {
			addresses = append(addresses, ip.String())
		}
		snapshot.Entries[host] = diskEntry{Addresses: addresses, Success: entry.success}
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if len(data) > maxSnapshotBytes {
		return fmt.Errorf("snapshot too large")
	}
	dir := filepath.Dir(m.statePath)
	if err = safeStateDirectory(dir); err != nil {
		return err
	}
	if err = safeSnapshotFile(m.statePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(dir, ".ddns-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = safeStateDirectory(dir); err != nil {
		return err
	}
	if err = safeSnapshotFile(m.statePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err = os.Rename(temp, m.statePath); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	closeErr := d.Close()
	if err != nil {
		return err
	}
	return closeErr
}
