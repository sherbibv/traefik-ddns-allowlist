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
	"strings"
	"sync"
	"time"
)

var mu sync.RWMutex
var stalled bool
var queries int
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
				mu.Lock()
				queries++
				stall := stalled
				fail := failures[name]
				ipstr := addresses[name]
				mu.Unlock()
				if stall {
					return
				}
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
func response(path string, xffs ...string) (int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:18080"+path, nil)
	for _, xff := range xffs {
		if xff != "" {
			req.Header.Add("X-Forwarded-For", xff)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("X-Fixture-Generation")
}
func status(path, xff string) int { code, _ := response(path, xff); return code }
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
	if err := os.MkdirAll("/tmp/fixture-config", 0700); err != nil {
		panic(err)
	}
	if err := os.Chmod("/state", 0700); err != nil {
		panic(err)
	}
	if err := os.MkdirAll("/state/persistent", 0700); err != nil {
		panic(err)
	}
	if err := writeConfig(0, false); err != nil {
		panic(err)
	}
	cmd := startTraefik()
	defer func() { stopTraefik(cmd) }()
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
		check("synthetic Cloudflare-shaped peer chain allows visitor", status("/synthetic-cloudflare", "8.8.8.8") == 200, "synthetic loopback immediate proxy; not actual Cloudflare authentication")
		check("synthetic Cloudflare-shaped peer chain denies unknown visitor", status("/synthetic-cloudflare", "8.8.4.4") == 403, "peer filter precedes visitor plugin")
		check("peer filter denies before visitor allow", status("/denied-peer", "8.8.8.8") == 403, "real loopback peer excluded by 192.0.2.0/24 test filter")
		code, _ := response("/depth", "8.8.8.8", "8.8.4.4")
		check("multiple XFF fields select from right", code == 200, "Header.Add sends separate fields, depth two selects first")
		code, _ = response("/depth", "8.8.4.4", "8.8.8.8")
		check("multiple XFF fields deny wrong selected client", code == 403, "depth two must not choose the rightmost allowlisted IP")
		check("short XFF chain denies", status("/depth", "8.8.8.8") == 403, "depth two requires two values")
		mu.Lock()
		addresses["beta.example.org"] = "2606:4700:4700::1111"
		mu.Unlock()
		check("public IPv6 forwarded visitor exact match", waitStatus("/forwarded", "2606:4700:4700::1111", 200), "valid public IPv6 DNS AAAA")
		check("different public IPv6 visitor denied", status("/forwarded", "2606:4700:4700::1001") == 403, "IPv6 comparison is exact")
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
	runtimeChecks(&cmd)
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
