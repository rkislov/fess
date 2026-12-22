package tlssites

import (
	"crypto/tls"
	"testing"
)

func TestHTTP3OptOutBeforeWildcardPreservesTCPCertificateSelection(t *testing.T) {
	s := &Store{}
	s.Swap(Snapshot{Entries: []Entry{
		{HostPattern: "disabled.example.test"},
		{HostPattern: "*.example.test", Cert: tls.Certificate{Certificate: [][]byte{[]byte("test certificate")}}, HTTP3Enabled: true},
	}})
	for _, name := range []string{"disabled.example.test", "", "unknown.test"} {
		if _, err := s.GetHTTP3Certificate(&tls.ClientHelloInfo{ServerName: name}); err == nil {
			t.Fatalf("HTTP/3 admitted %q", name)
		}
	}
	if _, err := s.GetHTTP3Certificate(&tls.ClientHelloInfo{ServerName: "enabled.example.test"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"disabled.example.test", "enabled.example.test", ""} {
		if _, err := s.GetCertificate(&tls.ClientHelloInfo{ServerName: name}); err != nil {
			t.Fatalf("TCP certificate selection changed: %q: %v", name, err)
		}
	}
}
