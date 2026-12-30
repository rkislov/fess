package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"testing"

	fencedb "fence/db"
)

func logTestDB(t testing.TB) *sql.DB {
	t.Helper()
	d, err := fencedb.Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err = fencedb.ApplyMigrations(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return d
}

func BenchmarkJournal(b *testing.B) {
	d := logTestDB(b)
	for _, q := range []string{
		"INSERT INTO waf_logs(request_id,action,source_ip,method,path,created_at) SELECT 'abc','allow','192.0.2.1','POST','/events',datetime('now','-'||n||' seconds') FROM seq",
		"INSERT INTO proxy_access_logs(host,method,created_at) SELECT 'bench.test','POST',datetime('now','-'||n||' seconds') FROM seq",
	} {
		if _, err := d.Exec("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<250000) " + q); err != nil {
			b.Fatal(err)
		}
	}
	for _, name := range []string{"metrics", "logs", "dashboard"} {
		b.Run(name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if name == "metrics" {
					collectPrometheusDBStats(context.Background(), d)
					continue
				}
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", fmt.Sprintf("/%s?cursor=", name), nil)
				if name == "logs" {
					logsHandler(w, r, d)
				} else {
					dashboardSummaryHandler(w, r, d)
				}
				if w.Code != 200 {
					b.Fatalf("%d: %s", w.Code, w.Body.String())
				}
			}
		})
	}
}
