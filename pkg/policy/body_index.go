package policy

// A conservative filter for policies with many literal body checks. Sample
// one three-byte window per stride in the body. Every occurrence spans such
// a window because stride <= literal length - 2. Hash collisions only cause
// extra exact checks. Rule order and final decisions stay with the evaluator.
type bodyIndex struct {
	masks  [4096]uint64
	all    uint64
	stride int
}

func gram(b0, b1, b2 byte) int {
	return (int(b0)*251*251 + int(b1)*251 + int(b2)) & 4095
}

func (p *CompiledPolicy) indexBody() {
	var n int
	stride := 6
	for i := range p.Rules {
		if len(p.Rules[i].BodyContains) >= 5 {
			n++
		}
	}
	if n < 12 {
		return
	}
	idx := &bodyIndex{stride: stride}
	bit := uint64(1)
	for i := range p.Rules {
		r := &p.Rules[i]
		lit := r.BodyContains
		if len(lit) < 5 || bit == 0 {
			continue
		}
		idx.stride = min(idx.stride, len(lit)-2)
		r.BodyMask = bit
		idx.all |= bit
		bit <<= 1
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.BodyMask == 0 {
			continue
		}
		lit := r.BodyContains
		for j := 0; j < idx.stride; j++ {
			idx.masks[gram(lit[j], lit[j+1], lit[j+2])] |= r.BodyMask
		}
	}
	p.bodyIndex = idx
}

// BodyCandidates returns a superset. A missing index or small payload
// simply uses the regular per-rule matcher.
func (p *CompiledPolicy) BodyCandidates(body []byte) uint64 {
	idx := p.bodyIndex
	if idx == nil || len(body) < 512 {
		return ^uint64(0)
	}
	var found uint64
	for i := 2; i < len(body); i += idx.stride {
		found |= idx.masks[gram(body[i-2], body[i-1], body[i])]
		if found == idx.all {
			break
		}
	}
	return found
}
