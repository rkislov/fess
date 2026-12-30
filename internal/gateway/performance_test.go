package gateway

import (
	"context"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"

	"fence/pkg/prommetrics"
)

func TestUpstreamTimings(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		ctx, m := traceRequest(context.Background(), "*.fixture.test", 3)
		req := m.upstream(httptest.NewRequestWithContext(ctx, "GET", "https://unused.test/private", nil))
		trace := httptrace.ContextClientTrace(req.Context())
		trace.GotConn(httptrace.GotConnInfo{Reused: reuse})
		trace.WroteRequest(httptrace.WroteRequestInfo{})
		trace.GotFirstResponseByte()
		m.finish()
	}
	families, err := prommetrics.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range families {
		if f.GetName() != "fence_gateway_stage_seconds" {
			continue
		}
		for _, m := range f.Metric {
			labels := map[string]string{}
			for _, label := range m.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["site"] != "*.fixture.test" {
				continue
			}
			if len(labels) != 3 || labels["protocol"] != "http3" || m.GetHistogram().GetSampleCount() == 0 {
				t.Fatal(labels)
			}
			found[labels["stage"]] = true
		}
	}
	for _, stage := range []string{"upstream_connect", "upstream_reuse", "upstream_send", "upstream_wait", "response_transfer"} {
		if !found[stage] {
			t.Errorf("missing %s", stage)
		}
	}
}
