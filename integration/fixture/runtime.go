package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

func startTraefik() *exec.Cmd {
	cmd := exec.Command("/usr/local/bin/traefik", "--configFile=/fixture-config/traefik.yml")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	return cmd
}
func stopTraefik(cmd *exec.Cmd) {
	if cmd == nil || cmd.ProcessState != nil {
		return
	}
	_ = cmd.Process.Signal(os.Interrupt)
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}
func writeConfig(generation int, blackhole bool) error {
	data, err := os.ReadFile("/fixture-config/dynamic.yml")
	if err != nil {
		return err
	}
	text := strings.ReplaceAll(string(data), "X-Fixture-Generation: '0'", fmt.Sprintf("X-Fixture-Generation: '%d'", generation))
	if blackhole {
		text = strings.ReplaceAll(text, "lookupTimeoutSeconds: 1", "lookupTimeoutSeconds: 3")
	}
	temporary := "/tmp/fixture-config/update.tmp"
	if err := os.WriteFile(temporary, []byte(text), 0600); err != nil {
		return err
	}
	return os.Rename(temporary, "/tmp/fixture-config/dynamic.yml")
}
func await(timeout time.Duration, condition func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}
func countQueries() int { mu.RLock(); defer mu.RUnlock(); return queries }
func queryWindow(duration time.Duration) int {
	before := countQueries()
	// This is a bounded observation window of real DNS packets, not a readiness sleep.
	<-time.After(duration)
	return countQueries() - before
}
func reload(generation int, blackhole bool) (bool, time.Duration) {
	start := time.Now()
	if err := writeConfig(generation, blackhole); err != nil {
		return false, time.Since(start)
	}
	ok := await(2500*time.Millisecond, func() bool {
		_, marker := response("/direct", "")
		return marker == fmt.Sprint(generation)
	})
	return ok && time.Since(start) < 2500*time.Millisecond, time.Since(start)
}
func runtimeChecks(cmd **exec.Cmd) {
	// Preserve a separate hostname's timestamp across config reload and process restart.
	mu.Lock()
	failures = map[string]bool{}
	addresses["persist.example.org"] = "4.2.2.2"
	mu.Unlock()
	warm := waitStatus("/persistent", "4.2.2.2", 200)
	check("persistent snapshot warms", warm, "dedicated tmpfs state directory, DNS answers enabled")
	outageAt := time.Now()
	mu.Lock()
	failures["persist.example.org"] = true
	mu.Unlock()
	ok, elapsed := reload(1, false)
	check("watched file semantic reload", ok, fmt.Sprintf("generation header 1 observed after %s", elapsed))
	check("persistent snapshot survives reload outage", status("/persistent", "4.2.2.2") == 200, "reload must restore last good DNS state")
	// Restart partway through grace: resetting the timestamp on restart would grant ~8 more seconds.
	await(4*time.Second, func() bool { return time.Since(outageAt) >= 4*time.Second })
	stopTraefik(*cmd)
	*cmd = startTraefik()
	ready := waitStatus("/ping", "", 200)
	retained := ready && await(1500*time.Millisecond, func() bool { return status("/persistent", "4.2.2.2") == 200 })
	check("real process restart retains snapshot", retained, "same container and tmpfs; DNS still failing")
	remaining := time.Until(outageAt.Add(9 * time.Second))
	expired := remaining > 0 && await(remaining, func() bool { return status("/persistent", "4.2.2.2") == 403 })
	check("restored snapshot expires at original timestamp", retained && expired && time.Since(outageAt) >= 6*time.Second, fmt.Sprintf("outage age %s, grace 8s; no reset on reload/restart", time.Since(outageAt)))

	// Count queries, not interpreter goroutines. First establish this exact route set's steady rate.
	before := countQueries()
	active := await(3*time.Second, func() bool { return countQueries() >= before+12 })
	baseline := queryWindow(2200 * time.Millisecond)
	check("DNS packet baseline observable", active && baseline > 0, fmt.Sprintf("baseline=%d packets/2.2s", baseline))
	reloadsOK := true
	for generation := 2; generation <= 6; generation++ {
		ok, latency := reload(generation, false)
		fmt.Printf("RELOAD generation=%d observed=%v latency=%s\n", generation, ok, latency)
		reloadsOK = reloadsOK && ok
	}
	check("repeated watched reloads take effect", reloadsOK, "five distinct semantic response-header generations")
	after := queryWindow(2200 * time.Millisecond)
	check("old reload workers stop DNS queries", after <= baseline+20, fmt.Sprintf("baseline=%d after=%d packets/2.2s (bounded jitter 20, not linear growth)", baseline, after))

	mu.Lock()
	stalled = true
	mu.Unlock()
	before = countQueries()
	entered := await(2500*time.Millisecond, func() bool { return countQueries() > before })
	ok, elapsed = reload(7, true)
	check("blackholed DNS reload remains responsive", entered && ok && elapsed < 2500*time.Millisecond, fmt.Sprintf("marker latency=%s; two hosts each timeout 3s, DNS packets deliberately dropped", elapsed))
	check("blackholed DNS requests remain responsive", status("/direct", "8.8.8.8") == 403, "fail closed without blocking request on DNS")
	// Reload repeatedly while DNS is still pending. Superseded contexts must cancel.
	pendingOK := true
	for generation := 8; generation <= 11; generation++ {
		ok, _ := reload(generation, true)
		pendingOK = pendingOK && ok
	}
	check("pending DNS reloads remain responsive", pendingOK, "four reloads each observed within 2.5s, below sequential hostname timeout")
	// With seven route-local plugin workers and at most two attempts per query, the final generation is bounded.
	// Leaked workers from all five stalled generations exceed this envelope over 7s.
	packets := queryWindow(7 * time.Second)
	check("pending DNS workers do not accumulate", packets <= 70, fmt.Sprintf("%d packets/7s, bound 70 for final route-local plugin generation incl retries", packets))
	stopTraefik(*cmd)
	// The child is reaped before observation, so no worker can issue another DNS request.
	stopped := queryWindow(1500 * time.Millisecond)
	check("stopping Traefik stops all DNS workers", stopped == 0, fmt.Sprintf("%d packets after child process joined", stopped))
	start := time.Now()
	*cmd = startTraefik()
	startup := await(2500*time.Millisecond, func() bool { _, marker := response("/direct", ""); return marker == "11" })
	check("blackholed DNS startup remains responsive", startup && time.Since(start) < 2500*time.Millisecond, fmt.Sprintf("router latency=%s, below sequential 2x3s timeout", time.Since(start)))
	check("blackholed startup fails closed", status("/forwarded", "8.8.8.8") == 403, "no persisted state for this route")
}
