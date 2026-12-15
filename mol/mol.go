// Package mol reads malecule formulas: cleave's summary of a file's traits
// as a molecule, such as O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa). An element is a
// capital letter and optional lowercase ones, a count follows it in ASCII or
// subscript digits, and parentheses after an element hold the elements its
// composite is built from.
package mol

import (
	"cmp"
	"slices"
	"strings"
)

// lead orders a shape's top-level elements: objectives, micro-behaviors,
// metadata, known, third-party. Any other element follows them, by symbol.
var lead = map[string]int{"O": 0, "H": 1, "Md": 2, "K": 3, "Th": 4}

// Shape is formula with its counts dropped, each composite's elements sorted
// and listed once, and its top-level elements in a fixed order:
// O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa) is O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa). Files
// whose traits differ only in how often they fire share a shape. Shape is
// "" for anything that is not a formula.
func Shape(formula string) string {
	type part struct {
		sym     string
		members []string
	}
	var parts []part
	s := strings.Join(strings.Fields(formula), "")
	for i := 0; i < len(s); {
		sym, n := element(s[i:])
		if n == 0 {
			return ""
		}
		i = skipCount(s, i+n)
		p := part{sym: sym}
		if i < len(s) && s[i] == '(' {
			i++
			for i < len(s) && s[i] != ')' {
				m, n := element(s[i:])
				if n == 0 {
					return ""
				}
				p.members = append(p.members, m)
				i = skipCount(s, i+n)
			}
			if i == len(s) {
				return "" // unclosed
			}
			i = skipCount(s, i+1) // a count may follow the composite
		}
		parts = append(parts, p)
	}
	if len(parts) == 0 {
		return ""
	}
	// One part per element: an element named twice holds what both did.
	slices.SortStableFunc(parts, func(a, b part) int {
		ra, oka := lead[a.sym]
		rb, okb := lead[b.sym]
		switch {
		case oka && okb:
			return cmp.Compare(ra, rb)
		case oka != okb:
			if oka {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.sym, b.sym)
	})
	var b strings.Builder
	for i := 0; i < len(parts); {
		sym, members := parts[i].sym, parts[i].members
		for i++; i < len(parts) && parts[i].sym == sym; i++ {
			members = append(members, parts[i].members...)
		}
		slices.Sort(members)
		members = slices.Compact(members)
		b.WriteString(sym)
		if len(members) > 0 {
			b.WriteByte('(')
			for _, m := range members {
				b.WriteString(m)
			}
			b.WriteByte(')')
		}
	}
	return b.String()
}

// element reads the element symbol s starts with, and its length in bytes:
// zero when s does not start with one.
func element(s string) (sym string, n int) {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return "", 0
	}
	n = 1
	for n < len(s) && s[n] >= 'a' && s[n] <= 'z' {
		n++
	}
	return s[:n], n
}

// skipCount returns the index past the count, if any, at s[i:]: ASCII digits
// or subscript ones (U+2080–U+2089, three bytes each in UTF-8).
func skipCount(s string, i int) int {
	for i < len(s) {
		switch {
		case s[i] >= '0' && s[i] <= '9':
			i++
		case i+3 <= len(s) && s[i] == 0xe2 && s[i+1] == 0x82 && s[i+2] >= 0x80 && s[i+2] <= 0x89:
			i += 3
		default:
			return i
		}
	}
	return i
}
