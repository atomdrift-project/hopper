package hopper

import (
	"testing"
)

// TestLitmusClass pins the Go mirror of the SQL class derivation.
func TestLitmusClass(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},                   // no litmus result
		{`{"class":2}`, 2},        // legacy class field wins
		{`{"class":0,"l":10}`, 0}, // ... even over a hostile-looking level
		// A present envelope stating no level says nothing about the verdict —
		// scan emits a null level for benign and suspicious manual-threshold
		// results exactly as it does for hostile ones — so it is unknown, not
		// hostile. Nested envelopes are read here, not mistaken for level-less.
		{`{}`, ClassUnknown},
		{`{"ml":{"lvl":-1}}`, 0}, // archived envelope: never fires
		{`{"ml":{"lvl":10}}`, 2}, // archived envelope: fires below the cutoff
		{`{"l":-1}`, 0},          // never fires
		{`{"l":25}`, 2},          // at the hostile cutoff (CriticalLevel)
		{`{"l":26}`, 1},          // just past the cutoff: suspicious
		{`{"lvl":3000}`, 1},      // at the ceiling, via the v7 'lvl' key
		{`{"l":3001}`, 0},        // looser than SuspiciousCeiling: benign
	}
	for _, c := range cases {
		if got := LitmusClass([]byte(c.in)); got != c.want {
			t.Errorf("LitmusClass(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

// TestMaxMemberLitmusClass covers the question TriageHighest's population asks:
// the selector keys on a hot MEMBER's class but returns the root archive, so a
// consumer holding a fresh scan of the archive needs the max over members, not
// the envelope's own class.
func TestMaxMemberLitmusClass(t *testing.T) {
	// Envelope-level lvl is benign; one member scores hostile.
	mixed := []byte(`{"v":"7","lvl":50000,"files":[
		{"id":0,"prob":0.01,"class":0},
		{"id":1,"prob":0.99,"class":2},
		{"id":2,"prob":0.30,"class":1}]}`)
	if got := MaxMemberLitmusClass(mixed); got != 2 {
		t.Errorf("mixed envelope = %d, want 2 (the hottest member)", got)
	}
	// The envelope's own class would have said otherwise — that is the bug this
	// helper exists to avoid.
	if env := LitmusClass(mixed); env >= 2 {
		t.Fatalf("fixture is not discriminating: envelope class = %d", env)
	}

	// All members cold: the archive has left the queue.
	cold := []byte(`{"v":"7","lvl":50000,"files":[
		{"id":0,"prob":0.01,"class":0},
		{"id":1,"prob":0.02,"class":0}]}`)
	if got := MaxMemberLitmusClass(cold); got != 0 {
		t.Errorf("cold envelope = %d, want 0", got)
	}

	// No member array: fall back to the envelope's own class.
	plain := []byte(`{"class":2}`)
	if got := MaxMemberLitmusClass(plain); got != 2 {
		t.Errorf("member-less envelope = %d, want the envelope class 2", got)
	}
	if got := MaxMemberLitmusClass(nil); got != 0 {
		t.Errorf("nil envelope = %d, want 0", got)
	}
}
