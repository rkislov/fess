package ui

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPrecompressedAssets(t *testing.T) {
	root := fstest.MapFS{
		"index.html":           {Data: []byte("<html>FESS</html>")},
		"index.html.br":        {Data: []byte("br-html")},
		"_nuxt/app.hash.js":    {Data: []byte("console.log('FESS')")},
		"_nuxt/app.hash.js.br": {Data: []byte("br-script")},
		"_nuxt/app.hash.js.gz": {Data: []byte("gzip-script")},
	}
	for _, tc := range []struct {
		accept, encoding, body string
		status                 int
	}{
		{"br, gzip", "br", "br-script", 200},
		{"gzip;q=1, br;q=0.5", "gzip", "gzip-script", 200},
		{"br;q=0, *;q=1", "gzip", "gzip-script", 200},
		{"BR", "br", "br-script", 200},
		{"", "", "console.log('FESS')", 200},
		{"br;q=0, gzip;q=0", "", "console.log('FESS')", 200},
		{"br;q=NaN", "", "console.log('FESS')", 200},
		{"br;q=0.5, identity;q=1", "", "console.log('FESS')", 200},
		{"br;q=0, gzip;q=0, identity;q=0", "", "no acceptable content encoding\n", 406},
	} {
		t.Run(tc.accept, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://fess/_nuxt/app.hash.js", nil)
			r.Header.Set("Accept-Encoding", tc.accept)
			w := httptest.NewRecorder()
			assetHandler(root).ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Content-Encoding") != tc.encoding || w.Body.String() != tc.body {
				t.Fatalf("got %d %v %q", w.Code, w.Header(), w.Body.String())
			}
			if w.Header().Get("Vary") != "Accept-Encoding" {
				t.Fatal(w.Header())
			}
			if tc.status == 200 && !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
				t.Fatal(w.Header())
			}
		})
	}
	for _, tc := range []struct {
		method, path string
		code         int
		body         string
	}{
		{"GET", "/sites", 200, "br-html"},
		{"HEAD", "/_nuxt/app.hash.js", 200, ""},
		{"GET", "/_nuxt/app.hash.js.br", 404, "404 page not found\n"},
		{"GET", "/missing.js", 404, "404 page not found\n"},
		{"POST", "/", 405, ""},
	} {
		r := httptest.NewRequest(tc.method, "http://fess"+tc.path, nil)
		r.Header.Set("Accept-Encoding", "br")
		w := httptest.NewRecorder()
		assetHandler(root).ServeHTTP(w, r)
		if w.Code != tc.code || w.Body.String() != tc.body {
			t.Fatalf("%s %s: %d %q", tc.method, tc.path, w.Code, w.Body.String())
		}
		if tc.method == "HEAD" && w.Header().Get("Content-Length") != "9" {
			t.Fatal(w.Header())
		}
	}
}
