package gateway

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// Opt-in per virtual host. This exception affects behavioral scoring only.
func searchHost() string {
	// FESS_CONFIG is loaded after package initialization.
	return strings.TrimSpace(os.Getenv("FESS_SEARCH_CRAWLER_HOST"))
}

type crawlerDNS interface {
	LookupAddr(context.Context, string) ([]string, error)
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type crawlerEntry struct {
	verified bool
	until    time.Time
}

type crawlerVerifier struct {
	dns   crawlerDNS
	slots chan struct{}
	mu    sync.Mutex
	cache map[netip.Addr]crawlerEntry
}

var searchVerifier = crawlerVerifier{dns: net.DefaultResolver, slots: make(chan struct{}, 8), cache: make(map[netip.Addr]crawlerEntry)}

func searchRequest(r *http.Request, host, configured string) bool {
	if configured == "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.ContentLength != 0 || r.Header.Get("Upgrade") != "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.EqualFold(host, configured) || r.URL.RawPath != "" {
		return false
	}
	switch r.URL.Path {
	case "/", "/updates/", "/robots.txt", "/sitemap.xml", "/rss.xml",
		"/assets/site.css", "/assets/catalog.css", "/assets/site.js", "/assets/favicon.svg", "/assets/share.png":
		return true
	}
	slug, ok := strings.CutPrefix(r.URL.Path, "/projects/")
	if !ok || !strings.HasSuffix(slug, "/") || len(slug) < 2 || len(slug) > 65 {
		return false
	}
	for _, c := range strings.TrimSuffix(slug, "/") {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Require forward-confirmed reverse DNS. Never grant trust from a User-Agent.
func verifiedSearchDNS(ctx context.Context, dns crawlerDNS, addr netip.Addr) bool {
	names, err := dns.LookupAddr(ctx, addr.String())
	if err != nil {
		return false
	}
	for _, name := range names {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if !strings.HasSuffix(name, ".googlebot.com") && !strings.HasSuffix(name, ".spider.yandex.com") && !strings.HasSuffix(name, ".spider.yandex.ru") {
			continue
		}
		ips, err := dns.LookupNetIP(ctx, "ip", name+".")
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if ip.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

func (v *crawlerVerifier) verified(ctx context.Context, client string) bool {
	addr, err := netip.ParseAddr(client)
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	v.mu.Lock()
	entry, ok := v.cache[addr]
	v.mu.Unlock()
	if ok && time.Now().Before(entry.until) {
		return entry.verified
	}
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	good := verifiedSearchDNS(ctx, v.dns, addr)
	if ctx.Err() != nil {
		return false
	}
	ttl := time.Minute
	if good {
		ttl = 15 * time.Minute
	}
	v.mu.Lock()
	if len(v.cache) >= 2048 {
		clear(v.cache)
	}
	v.cache[addr] = crawlerEntry{good, time.Now().Add(ttl)}
	v.mu.Unlock()
	return good
}
