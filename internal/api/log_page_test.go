package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLogCountersAndReconcile(t *testing.T) {
	d := logTestDB(t)
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int) {
		t.Helper()
		var n int
		if err := d.QueryRow("SELECT n FROM fess_log_totals WHERE stream='proxy_access_logs'").Scan(&n); err != nil || n != want {
			t.Fatalf("total=%d want %d err=%v", n, want, err)
		}
	}
	exec("INSERT INTO proxy_access_logs(host) VALUES('a'),('b'),('c')")
	check(3)
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec("DELETE FROM proxy_access_logs"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	check(3)
	exec("DELETE FROM proxy_access_logs WHERE host='a'")
	check(2)
	exec("DELETE FROM fess_log_totals WHERE stream='proxy_access_logs'")
	if err = reconcileLogTotals(ctx, d); err != nil {
		t.Fatal(err)
	}
	check(2)
	exec("DELETE FROM proxy_access_logs")
	check(0)
}

func TestLogCursorAndLegacyPagination(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request, *sql.DB)
	}{
		{"logs", logsHandler}, {"waf-log-events", wafLogEventsListHandler}, {"proxy-access-logs", proxyAccessLogsHandler},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := logTestDB(t)
			for i := 0; i < 5; i++ {
				stamp := "2026-03-01 02:00:00.123"
				if i == 4 {
					stamp += "000001"
				}
				q := "INSERT INTO waf_logs(request_id,action,source_ip,method,path,created_at) VALUES('id','allow','ip','POST','/a',$1)"
				if tc.name == "proxy-access-logs" {
					q = "INSERT INTO proxy_access_logs(method,created_at) VALUES('POST',$1)"
				}
				if _, err := d.Exec(q, stamp); err != nil {
					t.Fatal(err)
				}
			}
			type page struct {
				Items  []struct{ ID int }
				Total  *int
				Cursor string `json:"next_cursor"`
			}
			get := func(q string, status int) page {
				t.Helper()
				w := httptest.NewRecorder()
				tc.handler(w, httptest.NewRequest("GET", "/"+tc.name+"?hours=0&method=POST&limit=2&"+q, nil), d)
				if w.Code != status {
					t.Fatalf("status=%d %s", w.Code, w.Body.String())
				}
				var p page
				if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
					t.Fatal(err)
				}
				return p
			}
			a := get("cursor=", 200)
			if len(a.Items) != 2 || a.Items[0].ID != 5 || a.Items[1].ID != 4 || a.Total != nil || a.Cursor == "" {
				t.Fatal(a)
			}
			b := get("cursor="+a.Cursor+"&count=1", 200)
			if len(b.Items) != 2 || b.Items[0].ID != 3 || b.Items[1].ID != 2 || b.Total == nil || *b.Total != 5 || b.Cursor == "" {
				t.Fatal(b)
			}
			c := get("cursor="+b.Cursor, 200)
			if len(c.Items) != 1 || c.Items[0].ID != 1 || c.Cursor != "" {
				t.Fatal(c)
			}
			legacy := get("offset=2", 200)
			if legacy.Total == nil || *legacy.Total != 5 || len(legacy.Items) != 2 || legacy.Items[0].ID != 3 {
				t.Fatal(legacy)
			}
			get("cursor=invalid", 400)
			get("cursor="+a.Cursor+"&offset=1", 400)
		})
	}
}

func TestCombinedDashboardSeries(t *testing.T) {
	d := logTestDB(t)
	since := time.Now().UTC().Add(-1 * time.Hour)
	if _, err := d.Exec("INSERT INTO proxy_access_logs(outcome,created_at) VALUES('proxied',$1),('waf_block',$1),('waf_block',$1)", since.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	groups, all, _, _, err := queryRPSByOutcome(context.Background(), d, since, 1)
	if err != nil || len(groups) != 2 {
		t.Fatal(err, len(groups))
	}
	var total int64
	for i, p := range all {
		if groups[0].Points[i].Count+groups[1].Points[i].Count != p.Count {
			t.Fatal("mismatched buckets")
		}
		total += p.Count
	}
	if total != 3 {
		t.Fatal(total)
	}
}
