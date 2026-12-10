package main

import (
	"os"
	"testing"
)

// TestCliAppNameIsPrefixed documents the shape the constant has to track.
func TestCliAppNameIsPrefixed(t *testing.T) {
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })

	for _, tc := range []struct{ arg, want string }{
		{"load", "hopper-load"},
		{"serve-replica", "hopper-serve-replica"},
		{"", "hopper-cli"},
	} {
		os.Args = []string{"hopper"}
		if tc.arg != "" {
			os.Args = append(os.Args, tc.arg)
		}
		if got := string(cliAppName()); got != tc.want {
			t.Errorf("cliAppName(%q) = %q, want %q", tc.arg, got, tc.want)
		}
	}
}
