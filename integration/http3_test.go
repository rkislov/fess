package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fence/internal/api"
	"fence/internal/gateway"
	"fence/internal/runtimebus"
	"fence/pkg/certs"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Real UDP/TLS connections exercise the same API, database and gateway as the
// native service. All traffic and certificates are confined to loopback.
func TestHTTP3Gateway(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) { testHTTP3Gateway(t, backend) })
	}
}

func testHTTP3Gateway(t *testing.T, backend string) {
	t.Setenv("FENCE_AUTH_DISABLED", "1")
	t.Setenv("FENCE_GEOIP_DATA_DIR", t.TempDir())
	t.Setenv("FESS_XDP_BLOCK_SOCKET", "")
	t.Setenv("FESS_LOG_MODE", "sync")
	// This TCP proxy trust must not apply to direct HTTP/3 requests.
	t.Setenv("WAF_TRUSTED_PROXIES", "127.0.0.1/32")
	db := openBackend(t, backend)
	ctx, cancel := context.WithCancel(context.Background())
	bus := runtimebus.New()
	t.Cleanup(func() { cancel(); bus.Close(); gateway.Close() })
	management, err := api.New(ctx, db, bus)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path string, payload any, status int) map[string]any {
		t.Helper()
		var b bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&b).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		rr := httptest.NewRecorder()
		management.ServeHTTP(rr, httptest.NewRequest(method, "http://admin/api/v1"+path, &b))
		if rr.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, rr.Code, rr.Body.String())
		}
		var result map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	streamRelease := make(chan struct{})
	defer close(streamRelease)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Upstream advertisements must never override the site's setting.
		w.Header().Set("Alt-Svc", `h3="other.test:9443"; ma=86400`)
		switch r.URL.Path {
		case "/broken-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: incomplete\n\n")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-streamRelease:
			case <-r.Context().Done():
			}
		case "/echo":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.Write(body)
		default:
			fmt.Fprint(w, r.Host+"|"+r.Header.Get("X-Real-IP"))
		}
	}))
	t.Cleanup(origin.Close)
	policy := call("POST", "/policies", map[string]any{"name": "quic-policy", "mode": "block", "priority": 1}, 201)
	pid := policy["id"].(string)
	call("POST", "/policies/"+pid+"/rules", map[string]any{"name": "denied-path", "action": "block", "priority": 1, "condition_json": map[string]any{"path_prefix": "/denied"}}, 201)
	call("POST", "/policies/"+pid+"/publish", map[string]any{}, 202)
	roots := x509.NewCertPool()
	var sid string
	for _, host := range []string{"quic.test", "second.test", "disabled.test"} {
		site := call("POST", "/sites", map[string]any{"name": host, "host_pattern": host, "priority": 1, "policy_id": pid}, 201)
		id := site["id"].(string)
		if host == "quic.test" {
			sid = id
		}
		call("POST", "/sites/"+id+"/backends", map[string]any{"name": "origin", "base_url": origin.URL}, 201)
		cert, key, _, err := certs.GenerateSelfSigned([]string{host}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !roots.AppendCertsFromPEM([]byte(cert)) {
			t.Fatal("load certificate")
		}
		tlsPath := "/sites/" + id + "/tls"
		meta := call("GET", tlsPath, nil, 200)
		if meta["http3_enabled"] != false || meta["http3_advertise"] != false || meta["http3_max_age"] != float64(300) {
			t.Fatal(meta)
		}
		call("PUT", tlsPath, map[string]any{"http3_enabled": true}, 400)
		call("PUT", tlsPath, map[string]any{"tls_enabled": true, "tls_cert_pem": cert, "tls_key_pem": key, "http3_enabled": host != "disabled.test", "http3_advertise": true}, 200)
	}
	tlsPath := "/sites/" + sid + "/tls"
	for _, value := range []int{-1, 86401} {
		call("PUT", tlsPath, map[string]any{"http3_max_age": value}, 400)
	}
	// Old clients updating TLS must preserve the new settings.
	call("PUT", tlsPath, map[string]any{"tls_enabled": true}, 200)
	meta := call("GET", tlsPath, nil, 200)
	if meta["http3_enabled"] != true || meta["http3_advertise"] != true {
		t.Fatal(meta)
	}
	malware := call("GET", "/settings/malware", nil, 200)
	malware["clamd"].(map[string]any)["enabled"] = false
	malware["body_scan"].(map[string]any)["max_bytes"] = 65536
	call("PUT", "/settings/malware", malware, 200)
	call("PUT", "/settings/rate-limit", map[string]any{"config": map[string]any{"enabled": false}}, 200)
	gw, tcpTLS, h3, err := gateway.NewWithHTTP3(ctx, db, bus, 443)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h3.Close() })
	if err := h3.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	h3Done := make(chan error, 1)
	go func() { h3Done <- h3.Serve() }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp := &http.Server{Handler: gw, TLSConfig: tcpTLS, ReadHeaderTimeout: 5 * time.Second}
	go tcp.Serve(tls.NewListener(ln, tcpTLS))
	t.Cleanup(func() { tcp.Close() })
	newQUICClient := func() (*http.Client, *http3.Transport) {
		tr := &http3.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots},
			Dial: func(ctx context.Context, _ string, cfg *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				return quic.DialAddrEarly(ctx, h3.Addr().String(), cfg, qc)
			},
		}
		t.Cleanup(func() { tr.Close() })
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}, tr
	}
	h3Client, _ := newQUICClient()
	tcpClient := func(h2 bool) *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: h2, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	h2Client, h1Client := tcpClient(true), tcpClient(false)
	request := func(client *http.Client, method, host, path string, body io.Reader, want int) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequest(method, "https://"+host+path, body)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		if client == h3Client {
			r.Header.Set("X-Forwarded-For", "192.0.2.55")
			r.Header.Set("X-Forwarded-Host", "disabled.test")
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s: %d %q %v", path, resp.StatusCode, b, err)
		}
		return resp, b
	}
	for i, client := range []*http.Client{h1Client, h2Client, h3Client} {
		resp, body := request(client, "GET", "quic.test", "/ok", nil, 200)
		if resp.ProtoMajor != i+1 || string(body) != "quic.test|127.0.0.1" {
			t.Fatalf("protocol/route/peer: %s %s", resp.Proto, body)
		}
		if resp.Header.Get("Alt-Svc") != `h3=":443"; ma=300` {
			t.Fatal(resp.Header)
		}
		if i == 2 && (resp.TLS.Version != tls.VersionTLS13 || resp.TLS.NegotiatedProtocol != "h3") {
			t.Fatal(resp.TLS)
		}
		request(client, "GET", "quic.test", "/denied", nil, 403)
	}
	request(h3Client, "GET", "second.test", "/ok", nil, 200) // distinct certificate
	for _, host := range []string{"disabled.test", "unknown.test"} {
		client, _ := newQUICClient()
		if resp, err := client.Get("https://" + host + "/"); err == nil {
			resp.Body.Close()
			t.Fatalf("accepted SNI %s", host)
		}
	}
	// Binary upload with unknown length arrives unchanged after WAF inspection.
	payload := bytes.Repeat([]byte{0xff, 0, 'x', 0x80}, 8192)
	pr, pw := io.Pipe()
	go func() {
		_, err := pw.Write(payload[:8192])
		if err == nil {
			_, err = pw.Write(payload[8192:])
		}
		pw.CloseWithError(err)
	}()
	_, body := request(h3Client, "POST", "quic.test", "/echo", pr, 200)
	if !bytes.Equal(payload, body) {
		t.Fatal("upload changed")
	}
	request(h3Client, "POST", "quic.test", "/echo", bytes.NewReader(make([]byte, 65537)), 413)
	// Reading the first SSE event must succeed while the upstream is still open.
	streamCtx, stopStream := context.WithTimeout(ctx, 3*time.Second)
	streamReq, _ := http.NewRequestWithContext(streamCtx, "GET", "https://quic.test/stream", nil)
	stream, err := h3Client.Do(streamReq)
	if err != nil {
		stopStream()
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stream.Body).ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("SSE flush: %q %v", line, err)
	}
	stopStream()
	stream.Body.Close()
	broken, err := h3Client.Get("https://quic.test/broken-stream")
	if err == nil {
		_, err = io.ReadAll(broken.Body)
		broken.Body.Close()
		if err == nil {
			t.Fatal("broken upstream stream was reported as complete")
		}
	}
	// The authority cannot switch to another domain on a connection for quic.test.
	mismatch, _ := http.NewRequest("GET", "https://quic.test/ok", nil)
	mismatch.Host = "disabled.test"
	resp, err := h3Client.Do(mismatch)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 421 {
		t.Fatal(resp.StatusCode)
	}
	waitFor := func(check func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !check() {
			if time.Now().After(deadline) {
				t.Fatal("runtime update not applied")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	call("PUT", tlsPath, map[string]any{"http3_advertise": false}, 200)
	waitFor(func() bool {
		resp, _ := request(h2Client, "GET", "quic.test", "/ok", nil, 200)
		return resp.Header.Get("Alt-Svc") == "clear"
	})
	request(h3Client, "GET", "quic.test", "/ok", nil, 200)
	call("PUT", tlsPath, map[string]any{"http3_enabled": false}, 200)
	waitFor(func() bool {
		resp, err := h3Client.Get("https://quic.test/ok")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == 421
	})
	request(h2Client, "GET", "quic.test", "/ok", nil, 200)
	client, _ := newQUICClient()
	if resp, err := client.Get("https://quic.test/ok"); err == nil {
		resp.Body.Close()
		t.Fatal("disabled site accepted new QUIC connection")
	}
	call("PUT", tlsPath, map[string]any{"http3_enabled": true}, 200)
	waitFor(func() bool {
		resp, err := h3Client.Get("https://quic.test/ok")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == 200
	})
	call("PUT", "/settings/rate-limit", map[string]any{"config": map[string]any{"enabled": true, "requests_per_window": 1, "window_sec": 60, "scope": "ip_host"}}, 200)
	waitFor(func() bool {
		resp, err := h3Client.Get("https://quic.test/limit")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == 429
	})
	request(h2Client, "GET", "quic.test", "/limit", nil, 429)
	request(h1Client, "GET", "quic.test", "/limit", nil, 429)
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM waf_logs WHERE path='/denied' AND source_ip='127.0.0.1' AND details::text LIKE '%HTTP/3.0%'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("missing HTTP/3 WAF log")
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM proxy_access_logs WHERE path='/echo' AND client_ip='127.0.0.1' AND outcome='proxied'`).Scan(&count); err != nil || count == 0 {
		t.Fatalf("missing upload access log: %d %v", count, err)
	}
	// Disabling TLS atomically clears HTTP/3 and advertisement flags.
	call("PUT", tlsPath, map[string]any{"tls_enabled": false}, 200)
	meta = call("GET", tlsPath, nil, 200)
	if meta["http3_enabled"] != false || meta["http3_advertise"] != false {
		t.Fatal(meta)
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(ctx, 3*time.Second)
	defer cancelShutdown()
	if err := h3.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	if err := <-h3Done; !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprint(meta), "PRIVATE KEY") {
		t.Fatal("TLS API leaked key material")
	}
}
