package ui

import (
	"embed"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// Build with scripts/build.sh to refresh the embedded Nuxt application.
//
//go:embed all:dist
var assets embed.FS

func Handler() http.Handler {
	root, _ := fs.Sub(assets, "dist")
	return assetHandler(root)
}

func assetHandler(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		// Sidecars are representations, not independently downloadable assets.
		if strings.HasSuffix(name, ".br") || strings.HasSuffix(name, ".gz") {
			http.NotFound(w, r)
			return
		}
		info, err := fs.Stat(root, name)
		if err != nil || info.IsDir() {
			if path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
			name = "index.html"
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Add("Vary", "Accept-Encoding")
		accept := strings.Join(r.Header.Values("Accept-Encoding"), ",")
		selected, encoding, best := name, "", 0.0
		for _, coding := range []struct{ name, suffix string }{{"br", ".br"}, {"gzip", ".gz"}} {
			q := encodingQuality(accept, coding.name)
			if q > best {
				if stat, err := fs.Stat(root, name+coding.suffix); err == nil && !stat.IsDir() {
					selected, encoding, best = name+coding.suffix, coding.name, q
				}
			}
		}
		// Honor an explicitly preferred identity representation as well.
		for _, entry := range strings.Split(accept, ",") {
			coding, _, _ := strings.Cut(strings.TrimSpace(entry), ";")
			if strings.EqualFold(strings.TrimSpace(coding), "identity") && encodingQuality(accept, "identity") > best {
				selected, encoding = name, ""
			}
		}
		if encoding == "" && encodingQuality(accept, "identity") == 0 {
			http.Error(w, "no acceptable content encoding", http.StatusNotAcceptable)
			return
		}
		file, err := root.Open(selected)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		stat, err := file.Stat()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		reader, ok := file.(io.ReadSeeker)
		if !ok {
			http.Error(w, "asset is not seekable", http.StatusInternalServerError)
			return
		}
		if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		w.Header().Set("Content-Length", strconv.FormatInt(stat.Size(), 10))
		if strings.HasPrefix(name, "_nuxt/") && (path.Ext(name) == ".js" || path.Ext(name) == ".css") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, name, stat.ModTime(), reader)
	})
}

func encodingQuality(header, coding string) float64 {
	explicit, wildcard := -1.0, -1.0
	for _, entry := range strings.Split(header, ",") {
		parts := strings.Split(strings.TrimSpace(entry), ";")
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		q := 1.0
		for _, param := range parts[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(key, "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || !(parsed >= 0 && parsed <= 1) {
					q = 0
				} else {
					q = parsed
				}
			}
		}
		if name == coding {
			explicit = q
		}
		if name == "*" {
			wildcard = q
		}
	}
	if explicit >= 0 {
		return explicit
	}
	if coding == "identity" {
		if wildcard == 0 {
			return 0
		}
		return 1
	}
	if wildcard >= 0 {
		return wildcard
	}
	return 0
}
