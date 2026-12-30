package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"fence/db"
	"fence/internal/logbatch"
	"fence/internal/runtimebus"
	"fence/pkg/engine"
	"fence/pkg/policy"
)

func BenchmarkLocalPerf(b *testing.B) {
	for _, v := range []struct {
		name  string
		size  int
		early bool
	}{
		{"First1k", 1024, true}, {"All1k", 1024, false}, {"First64k", 65536, true}, {"All64k", 65536, false},
	} {
		b.Run(v.name, func(b *testing.B) {
			out := log.Writer()
			defer log.SetOutput(out)
			log.SetOutput(io.Discard)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n, err := io.Copy(io.Discard, r.Body)
				if err != nil || n != int64(v.size) {
					w.WriteHeader(400)
					return
				}
				io.WriteString(w, "ok")
			}))
			defer up.Close()
			b.Setenv("UPSTREAM_URL", up.URL)
			b.Setenv("FESS_LOG_MODE", "batch")
			b.Setenv("FESS_XDP_BLOCK_SOCKET", "")
			d, err := db.Open(ctx, "sqlite", filepath.Join(b.TempDir(), "bench.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer d.Close()
			if err = db.ApplyMigrations(ctx, d); err != nil {
				b.Fatal(err)
			}
			seedBenchmark(b, d, up.URL)
			snap, e := policy.LoadActiveSnapshot(ctx, d)
			if e != nil || len(snap.Policies) != 1 || len(snap.Policies[0].Rules) != 82 {
				b.Fatal("snapshot", e)
			}
			bus := runtimebus.New()
			defer bus.Close()
			h, _, e := New(ctx, d, bus)
			if e != nil {
				b.Fatal(e)
			}
			defer Close()
			path := "http://bench.test/v1/agent/events"
			if !v.early {
				path = "http://bench.test/all"
			}
			body := bytes.Repeat([]byte("event sample 10 "), v.size/16)
			req := func() *http.Request {
				r := httptest.NewRequest("POST", path, bytes.NewReader(body))
				r.RemoteAddr = "192.0.2.123:12456"
				r.Header.Set("User-Agent", "Go-http-client/2.0")
				r.Header.Set("Content-Type", "application/json")
				return r
			}
			ev := engine.NewEvaluator()
			b.Run("Engine", func(b *testing.B) {
				r := req()
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					res := ev.EvaluateBody(r, snap, "p", "192.0.2.123", body)
					if res.Action != "allow" || (res.RuleID == "0") != v.early {
						b.Fatal("decision", res)
					}
				}
			})
			b.Run("Gateway", func(b *testing.B) {
				if _, err := d.Exec("DELETE FROM waf_logs"); err != nil {
					b.Fatal(err)
				}
				if _, err := d.Exec("DELETE FROM proxy_access_logs"); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						w := httptest.NewRecorder()
						h.ServeHTTP(w, req())
						if w.Code != 200 || w.Body.String() != "ok" {
							b.Errorf("invalid response %d", w.Code)
							return
						}
					}
				})
				if e := logbatch.Flush(ctx, d); e != nil {
					b.Fatal(e)
				}
				b.StopTimer()
				nExpect := b.N
				if v.early {
					nExpect *= 2
				}
				for tbl, n := range map[string]int{"proxy_access_logs": b.N, "waf_logs": nExpect} {
					var cnt int
					if e := d.QueryRow("SELECT COUNT(*) FROM " + tbl).Scan(&cnt); e != nil || cnt != n {
						b.Fatalf("%s wanted %d got %d err %v", tbl, n, cnt, e)
					}
				}
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			})
		})
	}
}

func seedBenchmark(b testing.TB, d *sql.DB, upstream string) {
	b.Helper()
	exec := func(query string, args ...any) {
		if _, e := d.Exec(query, args...); e != nil {
			b.Fatal(e)
		}
	}
	exec("UPDATE policies SET enabled=0")
	exec("INSERT INTO policies (id,name,mode) VALUES ('p','example','block')")
	exec("INSERT INTO sites(id,name,host_pattern,policy_id) VALUES('s','bench','bench.test','p')")
	exec("INSERT INTO backends(id,site_id,name,base_url) VALUES('b','s','up',$1)", upstream)
	exec("INSERT INTO backend_paths(id,backend_id) VALUES('k','b')")
	for i := 0; i < 82; i++ {
		var cond string
		action := "block"
		switch {
		case i == 0:
			cond = `{"path_exact":"/v1/agent/events","method":"POST","client_ip_in":["192.0.2.0/24","127.0.0.1/32"]}`
			action = "allow"
		case i == 1:
			cond = `{"path_exact":"/second","method":"POST","client_ip_in":["198.51.100.0/24"]}`
			action = "allow"
		case i < 12:
			cond = fmt.Sprintf(`{"header_contains":{"User-Agent":"test-%d"}}`, i)
		case i < 40:
			cond = fmt.Sprintf(`{"request_uri_contains":"missing%d"}`, i)
		case i < 78:
			cond = fmt.Sprintf(`{"body_contains":"field%d_abc"}`, i)
		case i < 81:
			cond = fmt.Sprintf(`{"path_contains":"missing%d"}`, i)
		default:
			cond = `{"method":"PUT"}`
		}
		exec("INSERT INTO rules(id,policy_id,name,priority,action,condition_json) VALUES ($1,'p','demo',$2,$3,$4)", fmt.Sprint(i), i, action, cond)
	}
	exec(`UPDATE bot_protection_settings SET config='{"enabled":true,"log_hits":true,"scoring":{"enabled":true,"block_threshold":100,"challenge_threshold":90}}'`)
	exec(`UPDATE rate_limit_settings SET config='{"enabled":true,"requests_per_window":100000000,"window_sec":60,"scope":"ip_host"}'`)

}
