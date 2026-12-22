package ratelimit

import (
	"context"
	"fmt"
	"strings"
	"time"

	"fence/internal/runtimebus"
)

// Check reports whether the request fits the configured sliding window.
func Check(ctx context.Context, state *runtimebus.Client, cfg Config, clientIP, host, path, backendName string) (allowed bool, detail string) {
	allowed, detail, _ = CheckWithRetry(ctx, state, cfg, clientIP, host, path, backendName)
	return allowed, detail
}

// CheckWithRetry returns the delay until a slot opens for this scope.
func CheckWithRetry(ctx context.Context, state *runtimebus.Client, cfg Config, clientIP, host, path, backendName string) (bool, string, time.Duration) {
	if !cfg.Enabled || state == nil {
		return true, "", 0
	}
	cfg = NormalizeConfig(cfg)
	key := CounterKey(cfg.Scope, clientIP, host, path, backendName)
	window := time.Duration(cfg.WindowSec) * time.Second
	limit := cfg.RequestsPerWindow
	n, retry, err := state.Admit(ctx, key, limit, window)
	if err != nil || retry == 0 {
		return true, "", 0
	}
	return false, fmt.Sprintf("rate limit %d/%d per %ds (%s)", n, limit, cfg.WindowSec, cfg.Scope), retry
}

// CounterKey builds the counter key for the given scope.
func CounterKey(scope, clientIP, host, path, backendName string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "ip":
		return "fence:rl:ip:" + clientIP
	case "ip_path":
		return "fence:rl:ipp:" + clientIP + ":" + host + ":" + path
	case "backend":
		return "fence:rl:be:" + clientIP + ":" + backendName + ":" + path
	default:
		return "fence:rl:iph:" + clientIP + ":" + host
	}
}

// ClearKeysForIP removes rate-limit counters for a client IP (e.g. on bypass unblock).
func ClearKeysForIP(ctx context.Context, state *runtimebus.Client, clientIP string) {
	if state == nil {
		return
	}
	clientIP = strings.TrimSpace(clientIP)
	if clientIP == "" {
		return
	}
	_ = state.Del(ctx, "fence:rl:ip:"+clientIP).Err()
	for _, prefix := range []string{
		"fence:rl:iph:" + clientIP + ":",
		"fence:rl:ipp:" + clientIP + ":",
		"fence:rl:be:" + clientIP + ":",
	} {
		iter := state.Scan(ctx, 0, prefix+"*", 128).Iterator()
		for iter.Next(ctx) {
			_ = state.Del(ctx, iter.Val()).Err()
		}
	}
}
