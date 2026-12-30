package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fence/db"
	"fence/internal/logbatch"
	"fence/internal/runtimebus"
	"fence/pkg/certs"
	"fence/pkg/prommetrics"

	dto "github.com/prometheus/client_model/go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Only Linux reports OS resource usage. Other platforms emit zeros.
type benchUsage struct{ cpuMicros, maxRSSKiB int64 }

var loadUsage = func() benchUsage { return benchUsage{} }

// TestGatewayLoad only contacts the loopback interface. Each run gets a new DB.
func TestGatewayLoad(t *testing.T) {
	scenario := os.Getenv("FESS_BENCH")
	if scenario == "" {
		t.Skip("set FESS_BENCH=mixed, large or cerber")
	}
	if scenario != "mixed" && scenario != "large" && scenario != "cerber" {
		t.Fatal("invalid workload")
	}
	integer := func(k string, n int) int {
		if s := os.Getenv(k); s != "" {
			v, e := strconv.Atoi(s)
			if e != nil || v < 1 {
				t.Fatal(k)
			}
			return v
		}
		return n
	}
	n := integer("FESS_BENCH_N", 8000)
	workers := integer("FESS_BENCH_WORKERS", 12)
	proto := integer("FESS_BENCH_PROTO", 2)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	output := log.Writer()
	defer log.SetOutput(output)
	log.SetOutput(io.Discard)
	t.Setenv("FESS_XDP_BLOCK_SOCKET", "")
	t.Setenv("FESS_LOG_MODE", "batch")
	t.Setenv("WAF_TRUSTED_PROXIES", "")
	t.Setenv("UPSTREAM_URL", "")
	small := bytes.Repeat([]byte("event sample 10 "), 64)
	large := bytes.Repeat(small, 64)
	var forwarded atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size, e := io.Copy(io.Discard, r.Body)
		if e != nil || size != 1024 && size != 65536 {
			w.WriteHeader(400)
			return
		}
		forwarded.Add(1)
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	upstream := up.URL
	if scenario == "cerber" {
		upstream = "http://127.0.0.1:18790"
	}
	d, e := db.Open(ctx, "sqlite", filepath.Join(t.TempDir(), "bench.db"))
	must(e)
	defer d.Close()
	must(db.ApplyMigrations(ctx, d))
	seedBenchmark(t, d, upstream)
	cert, key, _, e := certs.GenerateSelfSigned([]string{"bench.test"}, 1)
	must(e)
	_, e = d.Exec("UPDATE sites SET tls_enabled=TRUE,http3_enabled=TRUE,tls_cert_pem=$1,tls_key_pem=$2 WHERE id='s'", cert, key)
	must(e)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(cert)) {
		t.Fatal("certificate")
	}
	bus := runtimebus.New()
	defer bus.Close()
	h, tcpTLS, h3, e := NewWithHTTP3(ctx, d, bus, 443)
	must(e)
	defer Close()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	must(e)
	tcp := &http.Server{Handler: h, TLSConfig: tcpTLS, ReadHeaderTimeout: 5 * time.Second}
	go tcp.Serve(tls.NewListener(ln, tcpTLS))
	defer tcp.Close()
	must(h3.Listen("127.0.0.1:0"))
	go h3.Serve()
	defer h3.Close()
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	client := &http.Client{Timeout: 12 * time.Second}
	switch proto {
	case 1, 2:
		tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: proto == 2, MaxIdleConnsPerHost: workers, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(c, "tcp", ln.Addr().String())
		}}
		client.Transport = tr
		defer tr.CloseIdleConnections()
	case 3:
		tr := &http3.Transport{TLSClientConfig: cfg, Dial: func(c context.Context, _ string, config *tls.Config, q *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(c, h3.Addr().String(), config, q)
		}}
		client.Transport = tr
		defer tr.Close()
	default:
		t.Fatal("invalid protocol")
	}
	epoch := time.Now().UnixNano()
	var allow, blocks atomic.Int64
	run := func(i int) error {
		path := "/v1/agent/events"
		body := small
		status := 200
		batchID := ""
		switch {
		case i%100 == 99:
			path = "/blocked"
			body = []byte("field41_abc")
			status = 403
			blocks.Add(1)
		case scenario == "cerber":
			batchID = fmt.Sprintf("%048x%016x", epoch, i)
			body = []byte(fmt.Sprintf(`{"schema_version":1,"id":"%s","agent_id":"0123456789abcdef0123456789abcdef","records":[{"id":"%s","source":"journald","cursor":"%s","observed_at":"%s","data":{"MESSAGE":"%s"}}]}`, batchID, batchID, batchID, time.Now().UTC().Format(time.RFC3339Nano), small))
			allow.Add(1)
		case scenario == "large":
			path = "/all"
			body = large
		case i%10 == 0:
			path = "/all"
			body = large
		default:
			allow.Add(1)
		}
		req, err := http.NewRequestWithContext(ctx, "POST", "https://bench.test"+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Go-http-client/2.0")
		if scenario == "cerber" {
			req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 64))
			req.Header.Set("X-Cerber-Agent", "0123456789abcdef0123456789abcdef")
		}
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return err
		}
		if res.ProtoMajor != proto || res.StatusCode != status || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
			return fmt.Errorf("unexpected response %s %d expected %d: %.100s", res.Proto, res.StatusCode, status, data)
		}
		if status == 200 {
			if scenario == "cerber" {
				var receipt struct {
					Batch string `json:"batch_id"`
					Count int    `json:"count"`
				}
				if json.Unmarshal(data, &receipt) != nil || receipt.Batch != batchID || receipt.Count != 1 {
					return fmt.Errorf("invalid receipt %.160s", data)
				}
			} else if string(data) != "ok" {
				return fmt.Errorf("bad response")
			}
		}
		return nil
	}
	for i := 0; i < 100; i++ {
		must(run(i))
	}
	must(logbatch.Flush(ctx, d))
	var wg sync.WaitGroup
	lat := make([]time.Duration, n)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	usage := loadUsage()
	var maxPending atomic.Int64
	stop := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				var sample dto.Metric
				if prommetrics.LogPending.Write(&sample) == nil {
					maxPending.Store(max(maxPending.Load(), int64(sample.GetGauge().GetValue())))
				}
			}
		}
	}()
	start := time.Now()
	for j := 0; j < workers; j++ {
		wg.Add(1)
		go func(j int) {
			defer wg.Done()
			for i := j; i < n; i += workers {
				st := time.Now()
				if e := run(i + 100); e != nil {
					t.Error(e)
					return
				}
				lat[i] = time.Since(st)
			}
		}(j)
	}
	wg.Wait()
	flush := time.Now()
	flushErr := logbatch.Flush(ctx, d)
	close(stop)
	<-drained
	must(flushErr)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	endUsage := loadUsage()
	drainMS := float64(start.Add(elapsed).Sub(flush)) / 1e6
	for _, counter := range []interface{ Write(*dto.Metric) error }{prommetrics.LogPending, prommetrics.LogWriteErrors, prommetrics.LogRejected} {
		var m dto.Metric
		must(counter.Write(&m))
		if m.GetGauge().GetValue() != 0 || m.GetCounter().GetValue() != 0 {
			t.Fatal("log queue errors", m.String())
		}
	}
	families, err := prommetrics.Registry().Gather()
	must(err)
	for _, f := range families {
		if f.GetName() != "fence_gateway_stage_seconds" {
			continue
		}
		for _, m := range f.Metric {
			for _, l := range m.Label {
				if l.GetName() == "stage" && l.GetValue() == "upstream_wait" && m.GetHistogram().GetSampleCount() > 0 {
					t.Logf("WAIT %.3f", 1000*m.GetHistogram().GetSampleSum()/float64(m.GetHistogram().GetSampleCount()))
				}
			}
		}
	}
	if t.Failed() {
		return
	}
	slices.Sort(lat)
	total := int64(n + 100)
	if scenario != "cerber" && forwarded.Load() != total-blocks.Load() {
		t.Fatal("incorrect upstream request count")
	}
	for q, expected := range map[string]int64{"proxy_access_logs": total, "proxy_access_logs WHERE outcome='waf_block'": blocks.Load(), "waf_logs WHERE action='allow'": allow.Load(), "waf_logs WHERE action='block'": blocks.Load(), "waf_logs WHERE action='bot_score_log'": total, "waf_logs": total + allow.Load() + blocks.Load()} {
		var got int64
		must(d.QueryRow("SELECT COUNT(*) FROM " + q).Scan(&got))
		if got != expected {
			t.Fatalf("%s got %d expected %d", q, got, expected)
		}
	}
	percentile := func(p int) float64 { return float64(lat[(n*p+99)/100-1]) / 1e6 }
	t.Logf("RESULT %s h%d %d %d %.2f %.3f %.3f %.3f %d %d %.3f %.3f %d %d", scenario, proto, workers, n, float64(n)/elapsed.Seconds(), percentile(50), percentile(95), percentile(99), (after.TotalAlloc-before.TotalAlloc)/uint64(n), blocks.Load()-1, float64(endUsage.cpuMicros-usage.cpuMicros)/float64(n), drainMS, maxPending.Load(), endUsage.maxRSSKiB)
}
