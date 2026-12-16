package store

import (
	"slices"
	"testing"
)

// The oof-fp queue serves the ranking's good files in its order, drops a file
// once judged by oof-fp, leverage, or highest, and a new post replaces the
// ranking.
func TestTriageOofFp(t *testing.T) {
	st := open(t)
	ctx := t.Context()
	names := world(ctx, t, st, base("first", "good"), base("second", "good"), base("third", "good"),
		base("relabelled", "bad"), base("judged", "good"), base("judged by leverage", "good"),
		base("judged by highest", "good"))
	ranking := func(names ...string) []OofFpRow {
		var rows []OofFpRow
		for i, name := range names {
			rows = append(rows, OofFpRow{
				SHA256: digestOf(name), Rank: i + 1, FiresAt: 50, Margin: 1.5, Filetype: "python",
			})
		}
		return rows
	}
	matched, err := st.SetOofFp(ctx, "m:500", ranking("third", "first", "relabelled", "judged",
		"judged by leverage", "judged by highest", "second", "not in hopper"))
	if err != nil {
		t.Fatal(err)
	}
	if matched != 7 {
		t.Errorf("matched %d rows, want 7 (one file is not held)", matched)
	}
	report(ctx, t, st, "judged", "oof-fp", 200*24*hour)
	report(ctx, t, st, "judged by leverage", "leverage", 200*24*hour)
	report(ctx, t, st, "judged by highest", "highest", 200*24*hour)
	if got, want := queued(ctx, t, st, "oof-fp", names...), []string{"third", "first", "second"}; !slices.Equal(got, want) {
		t.Errorf("oof-fp = %q, want %q", got, want)
	}
	if _, err := st.SetOofFp(ctx, "m:300", ranking("second")); err != nil {
		t.Fatal(err)
	}
	if got, want := queued(ctx, t, st, "oof-fp", names...), []string{"second"}; !slices.Equal(got, want) {
		t.Errorf("after a new post, oof-fp = %q, want %q", got, want)
	}
	if depth, _, err := st.TriageDepth(ctx, "oof-fp"); err != nil || depth != 1 {
		t.Errorf("depth = %d, %v; want 1", depth, err)
	}
}
