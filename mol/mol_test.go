package mol

import "testing"

func TestShape(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa)", "O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa)"},
		{"O4(AlEu2CaDy)H5(CmCrDb5Os4Po)Md(Pa)", "O(AlCaDyEu)H(CmCrDbOsPo)Md(Pa)"}, // ASCII counts
		{"H₂(Db₂Os)", "H(DbOs)"},
		{"H₂(Cm₆₅Db₃₉)", "H(CmDb)"},
		{"H(Cm₆)", "H(Cm)"}, // a subscript at the very end of a composite
		{"Os", "Os"},
		{"Cm₆", "Cm"}, // a subscript at the very end
		{"O2", "O"},
		{"O1(C)H2", "O(C)H"},
		{"O3(CC)", "O(C)"},
		{"O3(CCa2)", "O(CCa)"},
		{"O2(CaC)", "O(CCa)"},      // member order does not matter
		{"H(Os)O(C)", "O(C)H(Os)"}, // nor top-level order
		{"Md(Pa)Th(V)K(Li)H(F)O(S)", "O(S)H(F)Md(Pa)K(Li)Th(V)"},
		{"O(C)O(Ca)", "O(CCa)"},  // an element named twice
		{"Xe2Os", "OsXe"},        // other elements follow, by symbol
		{" O₂ (SXe) ", "O(SXe)"}, // spaces
		{"O₂(SXe)₃", "O(SXe)"},   // a count after a composite
		{"", ""},
		{"lowercase", ""},
		{"O(C", ""},
		{"O(C(D))", ""},
		{"C6H12O6!", ""},
	} {
		if got := Shape(tc.in); got != tc.want {
			t.Errorf("Shape(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A shape is its own shape: searching by one finds the same files.
func TestShapeIdempotent(t *testing.T) {
	for _, in := range []string{"O₄(AlEu₂CaDy)H₅(CmCrDb₅Os₄Po)Md(Pa)", "Xe2Os", "O1(C)H2"} {
		s := Shape(in)
		if again := Shape(s); again != s {
			t.Errorf("Shape(Shape(%q)) = %q, want %q", in, again, s)
		}
	}
}

func FuzzShape(f *testing.F) {
	for _, s := range []string{"O₄(AlEu₂CaDy)H₅", "H(Cm₆)", "O(C", "₉"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		shape := Shape(s)
		if again := Shape(shape); again != shape {
			t.Errorf("Shape(%q) = %q, but Shape of that is %q", s, shape, again)
		}
	})
}
