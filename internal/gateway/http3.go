package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"fence/pkg/clientip"
	"fence/pkg/tlssites"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// HTTP3 owns the optional UDP listener. Listen is synchronous: TCP responses
// advertise HTTP/3 only after a QUIC listener was successfully created.
type HTTP3 struct {
	server   *http3.Server
	listener *quic.EarlyListener
	port     int
	ready    atomic.Bool
}

type quicPeerKey struct{}

func newHTTP3(store *tlssites.Store, port int) *HTTP3 {
	h := &HTTP3{port: port}
	h.server = &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: store.GetHTTP3Certificate,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				// Also gate resumed handshakes, which may not request a certificate.
				_, err := store.GetHTTP3Certificate(hello)
				return nil, err
			},
		}),
		QUICConfig: &quic.Config{
			Allow0RTT:             false,
			HandshakeIdleTimeout:  5 * time.Second,
			MaxIdleTimeout:        90 * time.Second,
			MaxIncomingStreams:    100,
			MaxIncomingUniStreams: 10,
		},
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    http.DefaultMaxHeaderBytes,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			return context.WithValue(ctx, quicPeerKey{}, conn)
		},
	}
	return h
}

func (h *HTTP3) Listen(addr string) error {
	if h.port < 1 || h.port > 65535 {
		return fmt.Errorf("HTTP/3 advertised port must be between 1 and 65535")
	}
	ln, err := quic.ListenAddrEarly(addr, h.server.TLSConfig, h.server.QUICConfig)
	if err != nil {
		return fmt.Errorf("listen HTTP/3 UDP %s: %w", addr, err)
	}
	h.listener = ln
	h.ready.Store(true)
	return nil
}

func (h *HTTP3) Addr() net.Addr { return h.listener.Addr() }

func (h *HTTP3) Serve() error {
	defer h.ready.Store(false)
	return h.server.ServeListener(h.listener)
}

func (h *HTTP3) Shutdown(ctx context.Context) error {
	h.ready.Store(false)
	// Close the listener only after in-flight streams have drained.
	err := h.server.Shutdown(ctx)
	if err != nil {
		h.server.Close()
	}
	if h.listener != nil {
		h.listener.Close()
	}
	return err
}

func (h *HTTP3) Close() error {
	h.ready.Store(false)
	err := h.server.Close()
	if h.listener != nil {
		h.listener.Close()
	}
	return err
}

func http3Host(authority string) string {
	if strings.Contains(authority, ":") {
		if host, _, err := net.SplitHostPort(authority); err == nil {
			authority = host
		}
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(authority)), ".")
}

func (h *HTTP3) wrap(next http.Handler, store *tlssites.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := http3Host(r.Host)
		enabled, advertise, age := store.HTTP3Settings(host)
		var sameHost bool
		altSvc := ""
		if r.TLS != nil {
			// Explicitly evict previous advertisements when disabled. Overwrite
			// upstream Alt-Svc at commit time, so it cannot bypass this gateway.
			altSvc = "clear"
			sameHost = host == http3Host(r.TLS.ServerName)
			if h.ready.Load() && enabled && advertise && sameHost {
				altSvc = fmt.Sprintf(`h3=":%d"; ma=%d`, h.port, age)
			}
		}
		w = &altSvcWriter{ResponseWriter: w, value: altSvc}
		if r.ProtoMajor == 3 {
			// Do not permit a disabled/unknown authority on an existing QUIC
			// connection, including after a hot reload or certificate coalescing.
			if r.TLS == nil || !enabled || !sameHost {
				http.Error(w, "HTTP/3 is disabled for this authority", http.StatusMisdirectedRequest)
				return
			}
			if r.Method == http.MethodConnect {
				http.Error(w, "CONNECT over HTTP/3 is not supported", http.StatusNotImplemented)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// installHandler preserves the actual UDP peer, including validated QUIC path
// migration. TCP PROXY protocol headers are never applied to this listener.
func (h *HTTP3) installHandler(handler http.Handler) {
	// ReverseProxy checks the standard server context before aborting a broken
	// streamed response. quic-go supplies its own key; provide the net/http
	// compatibility context too, so partial responses are reset, not completed.
	serverContext := &http.Server{Handler: handler}
	h.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), http.ServerContextKey, serverContext)
		if conn, ok := r.Context().Value(quicPeerKey{}).(*quic.Conn); ok {
			peer := conn.RemoteAddr().String()
			r = r.WithContext(clientip.WithNetworkPeer(ctx, peer))
			r.RemoteAddr = peer
		} else {
			r = r.WithContext(ctx)
		}
		handler.ServeHTTP(w, r)
	})
}

type altSvcWriter struct {
	http.ResponseWriter
	value string
	wrote bool
}

func (w *altSvcWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *altSvcWriter) applyHeader() {
	w.Header().Del("Alt-Svc")
	if w.value != "" {
		w.Header().Set("Alt-Svc", w.value)
	}
}

func (w *altSvcWriter) WriteHeader(code int) {
	if !w.wrote {
		w.applyHeader()
		w.wrote = code >= 200 || code == http.StatusSwitchingProtocols
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *altSvcWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.applyHeader()
		w.wrote = true
	}
	return w.ResponseWriter.Write(b)
}

func (w *altSvcWriter) FlushError() error {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *altSvcWriter) Flush() { _ = w.FlushError() }
