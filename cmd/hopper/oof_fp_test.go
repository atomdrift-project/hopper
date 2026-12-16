package main

import (
	"math"
	"strings"
	"testing"
)

func TestOofFpRowsValidation(t *testing.T) {
	good := func() oofFpRequest {
		return oofFpRequest{
			Source: "abcdef0123456789:500",
			Rows: []oofFpRow{{
				SHA256: strings.Repeat("cd", 32), Rank: 1, FiresAt: 42.5, Margin: 1.25, Filetype: "python",
			}},
		}
	}
	rows, err := oofFpRows(good())
	if err != nil || len(rows) != 1 || rows[0].Rank != 1 || rows[0].Filetype != "python" {
		t.Fatalf("oofFpRows(good) = %d, %v", len(rows), err)
	}
	for name, change := range map[string]func(*oofFpRequest){
		"no source":        func(in *oofFpRequest) { in.Source = "" },
		"no rows":          func(in *oofFpRequest) { in.Rows = nil },
		"bad sha":          func(in *oofFpRequest) { in.Rows[0].SHA256 = "xyz" },
		"zero rank":        func(in *oofFpRequest) { in.Rows[0].Rank = 0 },
		"repeated rank":    func(in *oofFpRequest) { in.Rows = append(in.Rows, in.Rows[0]) },
		"negative firesAt": func(in *oofFpRequest) { in.Rows[0].FiresAt = -1 },
		"nan margin":       func(in *oofFpRequest) { in.Rows[0].Margin = math.NaN() },
	} {
		in := good()
		change(&in)
		if _, err := oofFpRows(in); err == nil {
			t.Errorf("%s: accepted invalid ranking", name)
		}
	}
}
