package gateway

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"fence/pkg/botprotection"
	"fence/pkg/clientip"
	"fence/pkg/routing"
)

type testSearchDNS struct{ name, ip string }

func (d testSearchDNS) LookupAddr(context.Context, string) ([]string, error) {
	return []string{d.name}, nil
}

func (d testSearchDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(d.ip)}, nil
}

func TestCrawlerScope(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/", true},
		{"HEAD", "/updates/", true},
		{"GET", "/projects/goprint/", true},
		{"GET", "/robots.txt", true},
		{"GET", "/assets/site.css?v=1", true},
		{"GET", "/sitemap.xml", true},
		{"GET", "/projects/../", false},
		{"GET", "/projects/admin/api/", false},
		{"GET", "/healthz", false},
		{"POST", "/", false},
		{"GET", "/api/", false},
	} {
		r := httptest.NewRequest(c.method, "https://www.example.org"+c.path, nil)
		if searchRequest(r, r.Host, "www.example.org") != c.want || searchRequest(r, r.Host, "") || searchRequest(r, "other.example", "www.example.org") {
			t.Error(c)
		}
	}
}

func TestCrawlerConfirmation(t *testing.T) {
	ip := "66.249.68.3"
	for _, c := range []struct {
		name, forward string
		want          bool
	}{
		{"crawl-66-249-68-3.googlebot.com.", ip, true},
		{"one.spider.yandex.com.", ip, true},
		{"one.spider.yandex.ru.", ip, true},
		{"notgooglebot.com.", ip, false},
		{"crawl.googlebot.com.example.org.", ip, false},
		{"crawl.googlebot.com.", "66.249.68.4", false},
		{"example.org.", ip, false},
	} {
		if verifiedSearchDNS(t.Context(), testSearchDNS{c.name, c.forward}, netip.MustParseAddr(ip)) != c.want {
			t.Error(c)
		}
	}
}

func TestConfirmedCrawlerScoreGate(t *testing.T) {
	oldDNS := searchVerifier.dns
	t.Cleanup(func() { searchVerifier.dns = oldDNS; clear(searchVerifier.cache) })
	t.Setenv("FESS_SEARCH_CRAWLER_HOST", "www.example.org")
	for _, c := range []struct{ ip, ptr, ua string }{
		{"5.45.207.41", "5-45-207-41.spider.yandex.com.", "Mozilla/5.0 Chrome/120 YandexBot/3.0"},
		{"66.249.68.3", "crawl-66-249-68-3.googlebot.com.", "Mozilla/5.0 Chrome/120 Googlebot/2.1"},
	} {
		r := httptest.NewRequest("GET", "https://www.example.org/", nil)
		r.RemoteAddr = c.ip + ":1234"
		r.Header.Set("User-Agent", c.ua)
		cfg := botprotection.Config{Enabled: true}
		cfg.Scoring.Enabled = true
		cfg.Scoring.BlockThreshold = 70
		if botprotection.ComputeScore(cfg, botprotection.CollectScoreInput(r, -time.Second)).Score < 70 {
			t.Fatal("fixture below block threshold")
		}
		store := newBotProtectionStore()
		store.Swap(botProtectionSnap{Cfg: cfg})
		searchVerifier.dns = testSearchDNS{c.ptr, c.ip}
		if applyBotProtectionGate(httptest.NewRecorder(), r, nil, routing.MatchResult{}, clientip.ParseTrustedProxies(""), store, nil).Responded {
			t.Fatal("confirmed request blocked")
		}
	}
}

func TestCrawlerFailsClosed(t *testing.T) {
	v := crawlerVerifier{dns: testSearchDNS{"crawl.googlebot.com.", "66.249.68.3"}, slots: make(chan struct{}, 1), cache: make(map[netip.Addr]crawlerEntry)}
	for _, client := range []string{"", "127.0.0.1", "10.0.0.1", "::1", "66.249.68.4"} {
		if v.verified(t.Context(), client) {
			t.Errorf("unexpected trust for %q", client)
		}
	}
	v.slots <- struct{}{}
	if v.verified(t.Context(), "66.249.68.3") {
		t.Fatal("busy verifier granted trust")
	}
	<-v.slots
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if v.verified(ctx, "66.249.68.3") {
		t.Fatal("canceled lookup granted trust")
	}
	if !v.verified(t.Context(), "66.249.68.3") {
		t.Fatal("canceled result cached")
	}
}
