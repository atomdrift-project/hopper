package main

import (
	"strings"
	"testing"
)

func TestLeverageValidation(t *testing.T) {
	good := func() leverageRequest {
		return leverageRequest{
			Source: "3ce6dd9d:6000",
			Rows:   []leverageRow{{SHA256: strings.Repeat("ab", 32), Rank: 1, Points: 0.35, Channel: "fp"}},
		}
	}
	rows, err := leverageRows(good())
	if err != nil || len(rows) != 1 || rows[0].Rank != 1 || len(rows[0].SHA256) != 32 {
		t.Fatalf("valid ranking: %+v, %v", rows, err)
	}
	for name, change := range map[string]func(*leverageRequest){
		"no source":     func(in *leverageRequest) { in.Source = "" },
		"no rows":       func(in *leverageRequest) { in.Rows = nil },
		"bad sha":       func(in *leverageRequest) { in.Rows[0].SHA256 = "xyz" },
		"bad channel":   func(in *leverageRequest) { in.Rows[0].Channel = "miss" },
		"zero rank":     func(in *leverageRequest) { in.Rows[0].Rank = 0 },
		"repeated rank": func(in *leverageRequest) { in.Rows = append(in.Rows, in.Rows[0]) },
	} {
		in := good()
		change(&in)
		if _, err := leverageRows(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
