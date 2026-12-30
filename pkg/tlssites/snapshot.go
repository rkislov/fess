package tlssites

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"

	"fence/pkg/routing"
)

// Snapshot holds TLS keypairs keyed by site host_pattern order for SNI selection.
type Snapshot struct {
	// Entries in routing priority order (same ORDER BY as LoadSnapshot query).
	Entries []Entry
}

// Entry is one site with its host pattern for SNI matching. Disabled sites / TLS
// have no certificate, but remain as HTTP/3 opt-out entries before wildcards.
type Entry struct {
	HostPattern    string
	Cert           tls.Certificate
	HTTP3Enabled   bool
	HTTP3Advertise bool
	HTTP3MaxAge    int
}

// Lookup uses the same priority order as TLS certificate selection. A disabled
// HTTP/3 entry must not fall through to a later wildcard certificate.
func (s *Store) Lookup(host string) (Entry, bool) {
	if e := s.lookup(host); e != nil {
		return *e, true
	}
	return Entry{}, false
}

// HTTP3Settings returns metadata without copying the certificate chain.
func (s *Store) HTTP3Settings(host string) (enabled, advertise bool, age int) {
	if e := s.lookup(host); e != nil {
		return e.HTTP3Enabled, e.HTTP3Advertise, e.HTTP3MaxAge
	}
	return false, false, 0
}

func (s *Store) lookup(host string) *Entry {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return nil
	}
	entries := s.Current().Entries
	for i := range entries {
		e := &entries[i]
		if routing.HostMatch(e.HostPattern, host) {
			return e
		}
	}
	return nil
}

// GetHTTP3Certificate requires an explicitly enabled SNI, including on resumed
// connections (the HTTP/3 server also rechecks the site on every request).
func (s *Store) GetHTTP3Certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if e, ok := s.Lookup(hello.ServerName); ok && e.HTTP3Enabled && len(e.Cert.Certificate) != 0 {
		return &e.Cert, nil
	}
	return nil, fmt.Errorf("HTTP/3 is disabled for server name %q", hello.ServerName)
}

// Store is an atomic TLS credential snapshot for the gateway.
type Store struct{ snap atomic.Pointer[Snapshot] }

func (s *Store) Swap(next Snapshot) { s.snap.Store(&next) }
func (s *Store) Current() Snapshot {
	if p := s.snap.Load(); p != nil {
		return *p
	}
	return Snapshot{}
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *Store) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sni := strings.TrimSpace(strings.ToLower(hello.ServerName))
	snap := s.Current()
	if sni == "" {
		var only *tls.Certificate
		count := 0
		for i := range snap.Entries {
			if len(snap.Entries[i].Cert.Certificate) != 0 {
				only = &snap.Entries[i].Cert
				count++
			}
		}
		if count == 1 {
			return only, nil
		}
	}
	for _, e := range snap.Entries {
		if len(e.Cert.Certificate) != 0 && routing.HostMatch(e.HostPattern, sni) {
			c := e.Cert
			return &c, nil
		}
	}
	return nil, fmt.Errorf("no tls certificate for server name %q", sni)
}

// LoadSnapshot reads TLS certificates and all site HTTP/3 enable flags.
func LoadSnapshot(ctx context.Context, db *sql.DB) (Snapshot, error) {
	var out Snapshot
	rows, err := db.QueryContext(ctx, `
SELECT s.host_pattern, s.enabled, s.tls_enabled,
  COALESCE(NULLIF(trim(c.cert_pem), ''), COALESCE(s.tls_cert_pem, '')),
  COALESCE(NULLIF(trim(c.key_pem), ''), COALESCE(s.tls_key_pem, '')),
  s.http3_enabled, s.http3_advertise, s.http3_max_age
FROM sites s
LEFT JOIN certificates c ON c.id = s.certificate_id
ORDER BY s.priority ASC, s.created_at ASC`)
	if err != nil {
		return out, fmt.Errorf("tls sites query: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var pat, certPEM, keyPEM string
		var enabled, tlsEnabled bool
		var entry Entry
		if err := rows.Scan(&pat, &enabled, &tlsEnabled, &certPEM, &keyPEM, &entry.HTTP3Enabled, &entry.HTTP3Advertise, &entry.HTTP3MaxAge); err != nil {
			return out, err
		}
		entry.HostPattern = strings.TrimSpace(pat)
		if !enabled || !tlsEnabled || strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
			entry.HTTP3Enabled, entry.HTTP3Advertise = false, false
			out.Entries = append(out.Entries, entry)
			continue
		}
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return out, fmt.Errorf("tls X509KeyPair for pattern %q: %w", pat, err)
		}
		entry.Cert = cert
		out.Entries = append(out.Entries, entry)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}
