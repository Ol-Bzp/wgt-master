// Package qr draws a QR code (byte mode, level M, versions 1 to 6), enough for
// a short local address.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

type shape struct{ blocks, data, ecc, align int }

var shapes = []shape{{1, 16, 10, 0}, {1, 28, 16, 18}, {1, 44, 26, 22}, {2, 32, 18, 26}, {2, 43, 24, 30}, {4, 27, 16, 34}}

var exp, log [256]int

func init() {
	x := 1
	for i := range 255 {
		exp[i], log[x] = x, i
		if x <<= 1; x > 255 {
			x ^= 0x11d
		}
	}
}

func mul(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	return exp[(log[a]+log[b])%255]
}

func correction(data []byte, n int) []byte {
	gen := []int{1}
	for i := range n {
		next := make([]int, len(gen)+1)
		for j, g := range gen {
			next[j] ^= g
			next[j+1] ^= mul(g, exp[i])
		}
		gen = next
	}
	rem := make([]int, n)
	for _, d := range data {
		f := int(d) ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for j := range rem {
			rem[j] ^= mul(gen[j+1], f)
		}
	}
	out := make([]byte, n)
	for i, r := range rem {
		out[i] = byte(r)
	}
	return out
}

type grid struct {
	n          int
	dark, used [][]bool
}

func (g *grid) set(r, c int, d bool) {
	if r >= 0 && c >= 0 && r < g.n && c < g.n {
		g.dark[r][c], g.used[r][c] = d, true
	}
}

func masked(m, r, c int) bool {
	switch m {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return r*c%2+r*c%3 == 0
	case 6:
		return (r*c%2+r*c%3)%2 == 0
	}
	return ((r+c)%2+r*c%3)%2 == 0
}

func encode(text string) ([][]bool, error) {
	v := 0
	for v < len(shapes) && len(text)+2 > shapes[v].blocks*shapes[v].data {
		v++
	}
	if v == len(shapes) {
		return nil, errors.New("адреса задовга для QR-коду")
	}
	s := shapes[v]
	total := s.blocks * s.data
	// 4 bits mode, 8 bits length, the text, 4 bits end: everything sits half a byte off
	buf := append([]byte{4, byte(len(text) >> 4), byte(len(text) & 15)}, make([]byte, 0, 2*total)...)
	for _, b := range []byte(text) {
		buf = append(buf, b>>4, b&15)
	}
	buf = append(buf, 0)
	var data []byte
	for i := 0; i+1 < len(buf); i += 2 {
		data = append(data, buf[i]<<4|buf[i+1])
	}
	for pad := byte(0xec); len(data) < total; pad ^= 0xec ^ 0x11 {
		data = append(data, pad)
	}
	var words []byte
	var ecc [][]byte
	for b := range s.blocks {
		ecc = append(ecc, correction(data[b*s.data:(b+1)*s.data], s.ecc))
	}
	for i := range s.data {
		for b := range s.blocks {
			words = append(words, data[b*s.data+i])
		}
	}
	for i := range s.ecc {
		for b := range s.blocks {
			words = append(words, ecc[b][i])
		}
	}

	g := &grid{n: 21 + 4*v}
	for range g.n {
		g.dark = append(g.dark, make([]bool, g.n))
		g.used = append(g.used, make([]bool, g.n))
	}
	for _, p := range [][2]int{{0, 0}, {0, g.n - 7}, {g.n - 7, 0}} {
		for r := -1; r <= 7; r++ {
			for c := -1; c <= 7; c++ {
				ring := max(abs(r-3), abs(c-3))
				g.set(p[0]+r, p[1]+c, ring != 2 && ring != 4)
			}
		}
	}
	for i := 8; i < g.n-8; i++ {
		g.set(6, i, i%2 == 0)
		g.set(i, 6, i%2 == 0)
	}
	if a := s.align; a > 0 {
		for r := -2; r <= 2; r++ {
			for c := -2; c <= 2; c++ {
				g.set(a+r, a+c, max(abs(r), abs(c)) != 1)
			}
		}
	}
	g.format(0)
	bit := 0
	var free [][2]int
	for c := g.n - 1; c > 0; c -= 2 {
		if c == 6 {
			c--
		}
		up := (c+1)&2 == 0
		for i := range g.n {
			r := i
			if up {
				r = g.n - 1 - i
			}
			for _, cc := range []int{c, c - 1} {
				if !g.used[r][cc] {
					if bit < 8*len(words) {
						g.dark[r][cc] = words[bit/8]>>(7-bit%8)&1 == 1
						bit++
					}
					free = append(free, [2]int{r, cc})
				}
			}
		}
	}
	best, low := 0, 1<<30
	flip := func(m int) {
		for _, p := range free {
			if masked(m, p[0], p[1]) {
				g.dark[p[0]][p[1]] = !g.dark[p[0]][p[1]]
			}
		}
	}
	for m := range 8 {
		flip(m)
		g.format(m)
		if s := g.penalty(); s < low {
			best, low = m, s
		}
		flip(m)
	}
	flip(best)
	g.format(best)
	return g.dark, nil
}

func abs(x int) int { return max(x, -x) }

func (g *grid) format(mask int) {
	d := mask // level M is 00
	rem := d
	for range 10 {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	f := (d<<10 | rem) ^ 0x5412
	b := func(i int) bool { return f>>i&1 == 1 }
	for i := range 6 {
		g.set(i, 8, b(i))
		g.set(8, 5-i, b(9+i))
	}
	g.set(7, 8, b(6))
	g.set(8, 8, b(7))
	g.set(8, 7, b(8))
	for i := range 8 {
		g.set(8, g.n-1-i, b(i))
	}
	for i := 8; i < 15; i++ {
		g.set(g.n-15+i, 8, b(i))
	}
	g.set(g.n-8, 8, true)
}

func (g *grid) penalty() int {
	p, dark := 0, 0
	for a := range g.n {
		for _, at := range []func(int) bool{func(i int) bool { return g.dark[a][i] }, func(i int) bool { return g.dark[i][a] }} {
			run := 1
			for i := 1; i <= g.n; i++ {
				if i < g.n && at(i) == at(i-1) {
					run++
					continue
				}
				if run >= 5 {
					p += run - 2
				}
				run = 1
			}
		}
		for i := range g.n {
			if g.dark[a][i] {
				dark++
			}
			if a > 0 && i > 0 && g.dark[a][i] == g.dark[a-1][i] && g.dark[a][i] == g.dark[a][i-1] && g.dark[a][i] == g.dark[a-1][i-1] {
				p += 3
			}
		}
	}
	return p + abs(dark*20-g.n*g.n*10)/(g.n*g.n)*10
}

// SVG returns the code as a picture with its quiet border.
func SVG(text string) (string, error) {
	g, err := encode(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for r := range g {
		for c := range g {
			if g[r][c] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", c+4, r+4)
			}
		}
	}
	n := len(g) + 8
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h%dv%dH0z"/><path d="%s"/></svg>`, n, n, n, n, b.String()), nil
}
