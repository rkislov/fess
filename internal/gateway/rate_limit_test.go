package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"fence/internal/runtimebus"
	"fence/pkg/clientip"
	"fence/pkg/ratelimit"
	"fence/pkg/routing"
)

func TestRateLimitGateRecoversDuringTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := runtimebus.New()
		defer bus.Close()
		res := clientip.ParseTrustedProxies("")
		cfg := ratelimit.Config{Enabled: true, RequestsPerWindow: 1200, WindowSec: 60, Scope: "ip_path"}
		match := routing.MatchResult{PathRateOverride: ratelimit.Override{Set: true, Config: cfg}}
		req := httptest.NewRequest(http.MethodPost, "https://siem.example/v1/agent/events", nil)
		request := func(expected string) {
			t.Helper()
			w := httptest.NewRecorder()
			gate := applyRateLimitGate(w, req, nil, match, res, ratelimit.DefaultConfig(), bus)
			if gate.Responded != (expected != "") || w.Header().Get("Retry-After") != expected || gate.Responded && w.Code != 429 {
				t.Fatalf("responded=%v status=%d retry=%q expected=%q", gate.Responded, w.Code, w.Header().Get("Retry-After"), expected)
			}
		}
		for range 1200 {
			request("")
		}
		request("60")
		time.Sleep(59200 * time.Millisecond)
		request("1")
		time.Sleep(800 * time.Millisecond)
		request("")
	})
}
