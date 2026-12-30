package api

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	fencedb "fence/db"
	"fence/pkg/prommetrics"
)

func TestPrometheusBlockOutcomes(t *testing.T) {
	ctx := context.Background()
	db, err := fencedb.Open(ctx, "sqlite", filepath.Join(t.TempDir(), "counts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := fencedb.ApplyMigrations(ctx, db); err != nil {
		t.Fatal(err)
	}
	blocked := []string{"waf_block", "rate_limit", "bot_score_block", "bot_cidr_block", "bot_asn_block", "bot_ja3_block", "geo_block", "threat_feed_block", "malware_block", "backend_ip_deny", "websocket_disabled"}
	other := []string{"proxied", "proxied_static", "websocket_proxied", "bot_score_log", "bot_challenge", "threat_feed_log", "splash", "redirect", "new_outcome"}
	for _, outcome := range append(blocked, other...) {
		if _, err := db.Exec("INSERT INTO proxy_access_logs(outcome) VALUES ($1)", outcome); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO proxy_access_logs(outcome,created_at) VALUES ('waf_block',$1)", time.Now().UTC().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	collectPrometheusDBStats(ctx, db)
	want := map[string]int{"waf_blocks": 1, "gateway_blocks": len(blocked), "proxy_access": len(blocked) + len(other)}
	families, err := prommetrics.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "fence_db_events_last_hour" {
			continue
		}
		for _, metric := range family.Metric {
			stream := metric.Label[0].GetValue()
			if n, ok := want[stream]; ok {
				if got := metric.GetGauge().GetValue(); got != float64(n) {
					t.Errorf("%s = %v, want %d", stream, got, n)
				}
				delete(want, stream)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("missing streams: %v", want)
	}
}
