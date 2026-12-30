package gateway

import (
	"context"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	"fence/pkg/prommetrics"
)

// Labels are taken only from configured routes and constant protocol names,
// never the incoming Host, path or request headers.
type timingKey struct{}

type timings struct {
	site, proto               string
	started                   time.Time
	connected, written, first atomic.Int64
}

func (m *timings) observe(stage string, elapsed time.Duration) {
	if elapsed >= 0 {
		prommetrics.GatewayStage.WithLabelValues(m.site, m.proto, stage).Observe(elapsed.Seconds())
	}
}

func traceRequest(ctx context.Context, site string, major int) (context.Context, *timings) {
	if site == "" {
		site = "_unmatched"
	}
	proto := "http1"
	switch major {
	case 2:
		proto = "http2"
	case 3:
		proto = "http3"
	}
	m := &timings{site: site, proto: proto}
	return context.WithValue(ctx, timingKey{}, m), m
}

func (m *timings) upstream(r *http.Request) *http.Request {
	m.started = time.Now()
	hooks := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			ns := time.Since(m.started)
			m.connected.Store(int64(ns))
			stage := "upstream_connect"
			if info.Reused {
				stage = "upstream_reuse"
			}
			m.observe(stage, ns)
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err != nil {
				return
			}
			ns := time.Since(m.started)
			m.written.Store(int64(ns))
			if t := m.connected.Load(); t > 0 {
				m.observe("upstream_send", ns-time.Duration(t))
			}
		},
		GotFirstResponseByte: func() {
			ns := time.Since(m.started)
			m.first.Store(int64(ns))
			if t := m.written.Load(); t > 0 {
				m.observe("upstream_wait", ns-time.Duration(t))
			}
		},
	}
	return r.WithContext(httptrace.WithClientTrace(r.Context(), hooks))
}

func (m *timings) finish() {
	if t := m.first.Load(); t > 0 {
		m.observe("response_transfer", time.Since(m.started)-time.Duration(t))
	}
}
