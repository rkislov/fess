package gateway

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"fence/pkg/tlssites"
)

func TestHTTP3AdvertisementAndSiteGate(t *testing.T) {
	store := &tlssites.Store{}
	store.Swap(tlssites.Snapshot{Entries: []tlssites.Entry{
		{HostPattern: "disabled.example.test"},
		{HostPattern: "*.example.test", HTTP3Enabled: true, HTTP3Advertise: true, HTTP3MaxAge: 60},
	}})
	h3 := newHTTP3(store, 9443)
	for _, tc := range []struct {
		name, host, sni, wantAlt string
		tls, ready               bool
		proto, wantStatus        int
	}{
		{"plain-http", "app.example.test", "", "", false, true, 1, 200},
		{"listener-stopped", "app.example.test", "app.example.test", "clear", true, false, 2, 200},
		{"enabled", "app.example.test:443", "app.example.test", `h3=":9443"; ma=60`, true, true, 2, 200},
		{"disabled", "disabled.example.test", "disabled.example.test", "clear", true, true, 3, 421},
		{"unknown", "unknown.test", "unknown.test", "clear", true, true, 3, 421},
		{"different-authority", "app.example.test", "other.example.test", "clear", true, true, 3, 421},
		{"empty-sni", "app.example.test", "", "clear", true, true, 3, 421},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h3.ready.Store(tc.ready)
			handler := h3.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Add("Alt-Svc", `h3="bypass.test:443"`)
				w.Write([]byte("ok"))
			}), store)
			r := httptest.NewRequest("GET", "http://"+tc.host+"/", nil)
			r.ProtoMajor = tc.proto
			if tc.tls {
				r.TLS = &tls.ConnectionState{ServerName: tc.sni}
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.wantStatus || w.Header().Get("Alt-Svc") != tc.wantAlt {
				t.Fatalf("got %d %q", w.Code, w.Header().Get("Alt-Svc"))
			}
		})
	}
	for _, sni := range []string{"", "unknown.test", "disabled.example.test"} {
		if _, err := h3.server.TLSConfig.GetConfigForClient(&tls.ClientHelloInfo{ServerName: sni}); err == nil {
			t.Fatalf("resumed handshake admitted %q", sni)
		}
	}
	if h3.server.QUICConfig.Allow0RTT || h3.server.EnableDatagrams {
		t.Fatal("unexpected early data or datagram support")
	}
}
