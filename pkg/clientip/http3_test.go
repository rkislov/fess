package clientip

import (
	"net/http/httptest"
	"testing"
)

func TestHTTP3DoesNotInheritTCPProxyTrust(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.test/", nil)
	r.ProtoMajor = 3
	r.RemoteAddr = "192.0.2.1:40000"
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("X-Real-IP", "198.51.100.2")
	resolver := ParseTrustedProxies("192.0.2.0/24")
	if resolver.TrustsRequest(r) || resolver.ClientHost(r) != "192.0.2.1" {
		t.Fatal("QUIC used TCP proxy trust")
	}
	r.ProtoMajor = 2
	if !resolver.TrustsRequest(r) || resolver.ClientHost(r) != "198.51.100.1" {
		t.Fatal("TCP proxy trust changed")
	}
}
