package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

var mu sync.RWMutex
var addresses = map[string]string{}
var failures = map[string]bool{"alpha.example.org": true, "beta.example.org": true}

type result struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

var results []result

func check(name string, ok bool, detail string) {
	results = append(results, result{name, ok, detail})
	fmt.Printf("CHECK %s: %v (%s)\n", name, ok, detail)
}
func dnsServe() error {
	conn, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		return err
	}
	go func() {
		defer conn.Close()
		for {
			buf := make([]byte, 1500)
			n, peer, e := conn.ReadFrom(buf)
			if e != nil {
				return
			}
			packet := append([]byte(nil), buf[:n]...)
			go func() {
				if len(packet) < 17 {
					return
				}
				pos := 12
				labels := []string{}
				for {
					if pos >= len(packet) {
						return
					}
					size := int(packet[pos])
					pos++
					if size == 0 {
						break
					}
					if size > 63 || pos+size > len(packet) {
						return
					}
					labels = append(labels, string(packet[pos:pos+size]))
					pos += size
				}
				if pos+4 > len(packet) {
					return
				}
				name := strings.TrimSuffix(strings.Join(labels, "."), ".")
				qtype := binary.BigEndian.Uint16(packet[pos : pos+2])
				end := pos + 4
				mu.RLock()
				fail := failures[name]
				ipstr := addresses[name]
				mu.RUnlock()
				response := append([]byte(nil), packet[:end]...)
				response[2] = 0x81
				response[3] = 0x80
				for i := 6; i < 12; i++ {
					response[i] = 0
				}
				if fail {
					response[3] = 0x82
				} else {
					ip := net.ParseIP(ipstr)
					var answer []byte
					if qtype == 1 && ip != nil {
						answer = ip.To4()
					}
					if qtype == 28 && ip != nil && ip.To4() == nil {
						answer = ip.To16()
					}
					if answer != nil {
						response[7] = 1
						record := []byte{0xc0, 0x0c, byte(qtype >> 8), byte(qtype), 0, 1, 0, 0, 0, 0, 0, byte(len(answer))}
						response = append(response, record...)
						response = append(response, answer...)
					}
				}
				_, _ = conn.WriteTo(response, peer)
			}()
		}
	}()
	return nil
}
func status(path, xff string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:18080"+path, nil)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}
func waitStatus(path, xff string, want int) bool {
	until := time.Now().Add(12 * time.Second)
	for time.Now().Before(until) {
		if status(path, xff) == want {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}
func main() {
	if err := dnsServe(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	backend := &http.Server{Addr: "127.0.0.1:18081", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); fmt.Fprint(w, "fixture-backend") })}
	go backend.ListenAndServe()
	defer backend.Close()
	cmd := exec.Command("/usr/local/bin/traefik", "--configFile=/fixture-config/traefik.yml")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	}()
	ready := waitStatus("/ping", "", 200)
	check("isolated Traefik starts", ready, "GET /ping must return 200")
	if ready {
		check("startup DNS outage denies", waitStatus("/forwarded", "8.8.8.8", 403), "no DNS state must not permit requests")
		mu.Lock()
		failures = map[string]bool{}
		addresses = map[string]string{"alpha.example.org": "8.8.8.8", "beta.example.org": "9.9.9.9"}
		mu.Unlock()
		check("DNS recovery allows alpha", waitStatus("/forwarded", "8.8.8.8", 200), "background resolver observes recovery")
		check("second hostname allowed", waitStatus("/forwarded", "9.9.9.9", 200), "second DDNS record independently permitted")
		check("unknown visitor denied", status("/forwarded", "8.8.4.4") == 403, "nonallowlisted address")
		check("missing header denied", status("/forwarded", "") == 403, "header mode requires a client address")
		check("malformed header denied", status("/forwarded", "not-an-ip") == 403, "invalid selected client address")
		check("untrusted proxy spoof denied", status("/untrusted", "8.8.8.8") == 403, "loopback not in this middleware trusted proxy list")
		check("default mode ignores spoofed header", status("/direct", "8.8.8.8") == 403, "socket peer is loopback, not dynamic public address")
		mu.Lock()
		failures["alpha.example.org"] = true
		addresses["beta.example.org"] = "1.1.1.1"
		mu.Unlock()
		check("first host failure does not skip second", waitStatus("/forwarded", "1.1.1.1", 200), "healthy second host updates after first host fails")
		check("failed host remains during grace", status("/forwarded", "8.8.8.8") == 200, "last-good address temporarily retained")
		check("failed hostname expires closed", waitStatus("/forwarded", "8.8.8.8", 403), "stale grace expires while other host remains healthy")
		check("healthy host survives other expiry", status("/forwarded", "1.1.1.1") == 200, "independent host state")
		mu.Lock()
		failures["beta.example.org"] = true
		mu.Unlock()
		check("complete DNS outage expires closed", waitStatus("/forwarded", "1.1.1.1", 403), "no retained addresses after expiry")
		mu.Lock()
		failures = map[string]bool{}
		addresses["alpha.example.org"] = "8.8.8.8"
		mu.Unlock()
		check("recovers after complete outage", waitStatus("/forwarded", "8.8.8.8", 200), "no Traefik restart needed")
	}
	data, _ := json.MarshalIndent(results, "", "  ")
	fmt.Println("INTEGRATION_RESULTS=" + string(data))
	bad := false
	for _, r := range results {
		bad = bad || !r.Passed
	}
	if bad {
		_ = cmd.Process.Kill()
		os.Exit(1)
	}
}