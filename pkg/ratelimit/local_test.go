package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"fence/internal/runtimebus"
)

// A continuous stream used to block on request 1201 even though at most
// 100 requests had arrived within any preceding minute.
func TestContinuousAgentDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := runtimebus.New()
		defer state.Close()
		cfg := Config{Enabled: true, RequestsPerWindow: 1200, WindowSec: 60, Scope: "ip_path"}
		for i := 1; i <= 3600; i++ {
			ok, detail := Check(context.Background(), state, cfg, "192.0.2.1", "siem.example", "/v1/agent/events", "siem")
			if !ok {
				t.Fatalf("request %d: %s", i, detail)
			}
			time.Sleep(600 * time.Millisecond)
		}
	})
}

func TestRollingBoundaryAndScope(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		state := runtimebus.New()
		defer state.Close()
		cfg := Config{Enabled: true, RequestsPerWindow: 2, WindowSec: 60, Scope: "ip_path"}
		check := func(ip, path string, want bool) {
			t.Helper()
			got, detail := Check(context.Background(), state, cfg, ip, "siem.example", path, "siem")
			if got != want {
				t.Fatalf("%s %s: allowed %t, %s", ip, path, got, detail)
			}
		}
		const ip = "192.0.2.1"
		const path = "/v1/agent/events"
		check(ip, path, true)
		time.Sleep(35 * time.Second)
		check(ip, path, true)
		time.Sleep(24 * time.Second)
		check(ip, path, false)
		check(ip, "/v1/agent/heartbeat", true)
		check("192.0.2.2", path, true)
		time.Sleep(time.Second)
		check(ip, path, true)
		check(ip, path, false)
		time.Sleep(35 * time.Second)
		check(ip, path, true)
		check(ip, path, false)
		ClearKeysForIP(context.Background(), state, ip)
		check(ip, path, true)
	})
}

func TestConcurrentLimit(t *testing.T) {
	state := runtimebus.New()
	defer state.Close()
	cfg := Config{Enabled: true, RequestsPerWindow: 20, WindowSec: 60, Scope: "ip_host"}
	var wg sync.WaitGroup
	var passed atomic.Int64
	for range 100 {
		wg.Go(func() {
			if allowed, _ := Check(context.Background(), state, cfg, "192.0.2.1", "siem.example", "/v1/agent/events", "siem"); allowed {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if passed.Load() != 20 {
		t.Fatalf("allowed %d", passed.Load())
	}
}
