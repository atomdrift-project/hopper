package store

import (
	"slices"
	"testing"
)

// The leverage queue serves the ranking's good files in its order, drops a
// file once a label question about it is answered, and a new post replaces
// the ranking.
func TestTriageLeverage(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	names := world(ctx, t, st, base("first", "good"), base("second", "good"), base("third", "good"),
		base("relabelled", "bad"), base("judged", "good"), base("judged by highest", "good"))
	ranking := func(names ...string) []LeverageRow {
		var rows []LeverageRow
		for i, name := range names {
			rows = append(rows, LeverageRow{SHA256: digestOf(name), Rank: i + 1, Points: 1, Channel: "fp"})
		}
		return rows
	}
	matched, err := st.SetLeverage(ctx, "m:6000", ranking("third", "first", "relabelled", "judged",
		"judged by highest", "second", "not in hopper"))
	if err != nil {
		t.Fatal(err)
	}
	if matched != 6 {
		t.Errorf("matched %d rows, want 6 (one file is not held)", matched)
	}
	report(ctx, t, st, "judged", "leverage", 200*24*hour)
	report(ctx, t, st, "judged by highest", "highest", 200*24*hour)
	if got, want := queued(ctx, t, st, "leverage", names...), []string{"third", "first", "second"}; !slices.Equal(got, want) {
		t.Errorf("leverage = %q, want %q", got, want)
	}
	if _, err := st.SetLeverage(ctx, "m:3000", ranking("second")); err != nil {
		t.Fatal(err)
	}
	if got, want := queued(ctx, t, st, "leverage", names...), []string{"second"}; !slices.Equal(got, want) {
		t.Errorf("after a new post, leverage = %q, want %q", got, want)
	}
	if depth, _, err := st.TriageDepth(ctx, "leverage"); err != nil || depth != 1 {
		t.Errorf("depth = %d, %v; want 1", depth, err)
	}
}
