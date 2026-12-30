package policy

import (
	"bytes"
	"fmt"
	"testing"
)

func TestCandidateCompleteness(t *testing.T) {
	for minLen := 5; minLen <= 9; minLen++ {
		p := CompiledPolicy{}
		for i := 0; i < 80; i++ {
			p.Rules = append(p.Rules, CompiledRule{BodyContains: fmt.Sprintf("%02d", i) + string(bytes.Repeat([]byte{byte(i)}, minLen-2))})
		}
		p.indexBody()
		if p.bodyIndex == nil || p.Rules[64].BodyMask != 0 {
			t.Fatal("index bounds")
		}
		for _, r := range p.Rules {
			if r.BodyMask == 0 {
				continue
			}
			for at := 0; at < 12; at++ {
				body := bytes.Repeat([]byte{0xff}, 527+at)
				copy(body[len(body)-len(r.BodyContains):], r.BodyContains)
				if p.BodyCandidates(body)&r.BodyMask == 0 {
					t.Fatalf("missed %q offset %d", r.BodyContains, at)
				}
				if p.BodyCandidates([]byte(r.BodyContains))&r.BodyMask == 0 {
					t.Fatal("short body")
				}
			}
		}
	}
}
