package gad

import "github.com/consensys/gnark/frontend"

// SHA-256 over bits, without lookup tables, so that circuits using it need no
// commitment (a commitment in the aggregator makes the BN254 wrap ~2.4M
// constraints larger). Words are 32 bits, LSB first.

type word [32]frontend.Variable

var shaK = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var shaH0 = [8]uint32{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}

func constWord(v uint32) word {
	var w word
	for i := range w {
		w[i] = (v >> i) & 1
	}
	return w
}

func (g *G) xor(a, b frontend.Variable) frontend.Variable { return g.API.Xor(a, b) }

func (g *G) rotr(w word, n int) word {
	var r word
	for i := range r {
		r[i] = w[(i+n)%32]
	}
	return r
}

func (g *G) shr(w word, n int) word {
	var r word
	for i := range r {
		if i+n < 32 {
			r[i] = w[i+n]
		} else {
			r[i] = 0
		}
	}
	return r
}

func (g *G) xor3(a, b, c word) word {
	var r word
	for i := range r {
		// a xor b xor c as a degree-2 expression in two constraints
		r[i] = g.xor(g.xor(a[i], b[i]), c[i])
	}
	return r
}

func (g *G) val(w word) frontend.Variable { return g.API.FromBinary(w[:]...) }

// add sums words mod 2^32.
func (g *G) add(ws ...frontend.Variable) word {
	s := g.API.Add(ws[0], ws[1], ws[2:]...)
	bits := g.API.ToBinary(s, 32+3)
	var r word
	copy(r[:], bits[:32])
	return r
}

// SHA256 hashes msg (bytes as 8-bit values given as bits, MSB first per byte)
// and returns the 256 digest bits, MSB first per byte.
func (g *G) SHA256(msgBits []frontend.Variable) []frontend.Variable {
	api := g.API
	l := len(msgBits)
	pad := append([]frontend.Variable{}, msgBits...)
	pad = append(pad, 1)
	for (len(pad)+64)%512 != 0 {
		pad = append(pad, 0)
	}
	for i := 63; i >= 0; i-- {
		pad = append(pad, (uint64(l)>>i)&1)
	}
	var h [8]word
	for i := range h {
		h[i] = constWord(shaH0[i])
	}
	for blk := 0; blk < len(pad)/512; blk++ {
		var w [64]word
		for t := 0; t < 16; t++ {
			for i := 0; i < 32; i++ { // big-endian word, LSB-first storage
				w[t][i] = pad[blk*512+t*32+31-i]
			}
		}
		for t := 16; t < 64; t++ {
			s0 := g.xor3(g.rotr(w[t-15], 7), g.rotr(w[t-15], 18), g.shr(w[t-15], 3))
			s1 := g.xor3(g.rotr(w[t-2], 17), g.rotr(w[t-2], 19), g.shr(w[t-2], 10))
			w[t] = g.add(g.val(w[t-16]), g.val(s0), g.val(w[t-7]), g.val(s1))
		}
		a, b, c, d, e, f, gg, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for t := 0; t < 64; t++ {
			S1 := g.xor3(g.rotr(e, 6), g.rotr(e, 11), g.rotr(e, 25))
			var ch, maj word
			for i := 0; i < 32; i++ {
				// ch = e*f + (1-e)*g ; maj = ab + ac + bc - 2abc
				ch[i] = api.Add(gg[i], api.Mul(e[i], api.Sub(f[i], gg[i])))
				ab := api.Mul(a[i], b[i])
				maj[i] = api.Add(ab, api.Mul(c[i], api.Sub(api.Add(a[i], b[i]), api.Mul(2, ab))))
			}
			S0 := g.xor3(g.rotr(a, 2), g.rotr(a, 13), g.rotr(a, 22))
			t1 := []frontend.Variable{g.val(hh), g.val(S1), g.val(ch), shaK[t], g.val(w[t])}
			hh, gg, f = gg, f, e
			e = g.add(append(t1, g.val(d))...)
			d, c, b = c, b, a
			a = g.add(append(t1, g.val(S0), g.val(maj))...)
		}
		for i, x := range []word{a, b, c, d, e, f, gg, hh} {
			h[i] = g.add(g.val(h[i]), g.val(x))
		}
	}
	var out []frontend.Variable
	for i := range h {
		for k := 31; k >= 0; k-- {
			out = append(out, h[i][k])
		}
	}
	return out
}
