package engine

import (
	"net/http/httptest"
	"net/netip"
	"testing"

	"fence/pkg/policy"
)

func TestLateConditionsAndPriority(t *testing.T) {
	rules := []policy.CompiledRule{
		{ID: "skip", Method: "GET", Action: "allow", ClientIPNotIn: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		{ID: "allow", Action: "allow", ClientIPIn: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, PathExact: "/test", QueryEquals: map[string]string{"q": "yes"}},
		{ID: "skip2", Action: "allow", RequestURIContains: "?q=no", ClientIPIn: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}},
		{ID: "block", Action: "block", RequestURIContains: "?q=", BodyContains: "example", HeaderContain: map[string]string{"X-Demo": "OK"}},
	}
	snap := policy.Snapshot{Policies: []policy.CompiledPolicy{{ID: "p", Rules: rules}}}
	ev := NewEvaluator()
	for _, tc := range []struct{ addr, query, id string }{
		{"192.0.2.17", "yes", "allow"}, {"::ffff:192.0.2.17", "yes", "allow"}, {"192.0.2.17", "no", "block"},
		{"2001:db8::1", "no", "skip2"}, {"invalid", "yes", "block"}, {"", "no", "block"}, {"203.0.113.1", "yes", "block"},
	} {
		r := httptest.NewRequest("POST", "/test?q="+tc.query, nil)
		r.Header.Set("X-Demo", "ok")
		got := ev.EvaluateBody(r, snap, "p", tc.addr, []byte("example"))
		if got.RuleID != tc.id {
			t.Errorf("%+v got %+v", tc, got)
		}
	}
}
