package api

import (
	"context"
	"database/sql"
	"log"
	"time"

	fencedb "fence/db"
	"fence/pkg/prommetrics"
)

func runPrometheusDBCollector(ctx context.Context, db *sql.DB) {
	interval := 30 * time.Second
	if v := getenv("FENCE_METRICS_DB_INTERVAL", ""); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 5*time.Second {
			interval = d
		}
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	reconcile := time.NewTicker(24 * time.Hour)
	defer reconcile.Stop()
	collectPrometheusDBStats(ctx, db)
	for {
		select {
		case <-ctx.Done():
			return
		case <-reconcile.C:
			if fencedb.IsSQLite(db) {
				if err := reconcileLogTotals(ctx, db); err != nil {
					log.Printf("reconcile log totals: %v", err)
				}
			}
		case <-tick.C:
			collectPrometheusDBStats(ctx, db)
		}
	}
}

func collectPrometheusDBStats(ctx context.Context, db *sql.DB) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	tables := []string{"proxy_access_logs", "waf_logs", "malware_scan_logs", "audit_logs", "users"}
	for _, t := range tables {
		var n int64
		q := "SELECT COUNT(*)::bigint FROM " + t
		var args []any
		if t != "users" && fencedb.IsSQLite(db) {
			q = "SELECT n FROM fess_log_totals WHERE stream=$1"
			args = []any{t}
		}
		if err := db.QueryRowContext(cctx, q, args...).Scan(&n); err != nil {
			log.Printf("prometheus db stats %s: %v", t, err)
			continue
		}
		prommetrics.DBRowsTotal.WithLabelValues(t).Set(float64(n))
	}

	// Only the final gateway outcome records an actual refusal. Observations,
	// redirects, challenges, the splash page and successful upgrades also
	// have specific outcomes and must never inflate the block counters.
	var requests, wafBlocks, gatewayBlocks int64
	err := db.QueryRowContext(cctx, `SELECT COUNT(*),
		COUNT(*) FILTER (WHERE outcome = 'waf_block'),
		COUNT(*) FILTER (WHERE outcome IN (
			'waf_block', 'rate_limit', 'bot_score_block', 'bot_cidr_block',
			'bot_asn_block', 'bot_ja3_block', 'geo_block', 'threat_feed_block',
			'malware_block', 'backend_ip_deny', 'websocket_disabled'))
		FROM proxy_access_logs WHERE created_at >= NOW() - INTERVAL '1 hour'`).Scan(&requests, &wafBlocks, &gatewayBlocks)
	if err != nil {
		log.Printf("prometheus proxy streams: %v", err)
	} else {
		prommetrics.DBEventsLastHour.WithLabelValues("proxy_access").Set(float64(requests))
		prommetrics.DBEventsLastHour.WithLabelValues("waf_blocks").Set(float64(wafBlocks))
		prommetrics.DBEventsLastHour.WithLabelValues("gateway_blocks").Set(float64(gatewayBlocks))
	}

	for stream, query := range map[string]string{
		"waf_hits":      `SELECT COUNT(*) FROM waf_logs WHERE created_at >= NOW() - INTERVAL '1 hour'`,
		"malware_scans": `SELECT COUNT(*) FROM malware_scan_logs WHERE created_at >= NOW() - INTERVAL '1 hour' AND scan_result IS DISTINCT FROM 'skipped'`,
	} {
		var n int64
		if err := db.QueryRowContext(cctx, query).Scan(&n); err != nil {
			log.Printf("prometheus stream %s: %v", stream, err)
			continue
		}
		prommetrics.DBEventsLastHour.WithLabelValues(stream).Set(float64(n))
	}
}

// Check from a single read snapshot. Only repair under a write transaction on
// drift, recounting inside the statement to include concurrent log commits.
func reconcileLogTotals(ctx context.Context, d *sql.DB) error {
	for _, t := range []string{"proxy_access_logs", "waf_logs", "malware_scan_logs", "audit_logs"} {
		var ok bool
		if err := d.QueryRowContext(ctx, "SELECT COALESCE((SELECT n FROM fess_log_totals WHERE stream=$1),-1)=(SELECT COUNT(*) FROM "+t+")", t).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			if _, err := d.ExecContext(ctx, "INSERT OR REPLACE INTO fess_log_totals(stream,n) SELECT $1,COUNT(*) FROM "+t, t); err != nil {
				return err
			}
		}
	}
	return nil
}
