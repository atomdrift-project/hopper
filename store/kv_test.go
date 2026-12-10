package store

import "testing"

func TestKV(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	if v, err := st.KVGet(ctx, "stamp"); v != "" || err != nil {
		t.Fatalf("absent key: %q, %v", v, err)
	}
	for _, want := range []string{"first", "second"} {
		if err := st.KVSet(ctx, "stamp", want); err != nil {
			t.Fatal(err)
		}
		if v, err := st.KVGet(ctx, "stamp"); v != want || err != nil {
			t.Errorf("got %q, %v; want %q", v, err, want)
		}
	}
	if at, err := st.LatestScanned(ctx); !at.IsZero() || err != nil {
		t.Errorf("nothing scanned: %v, %v", at, err)
	}
}
