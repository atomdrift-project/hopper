package hopper

import "testing"

func TestFetchedByScan(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		f    Fetch
		want bool
	}{
		{"a payload a scan worker fetched", Fetch{Collector: "scan+grima", URL: "https://www.dropbox.com/s/x/a.dll?dl=1"}, true},
		{"a payload a server's idle worker fetched", Fetch{Collector: "scan+nazgul-idle", URL: "https://example.com/stage2.sh"}, true},
		{"a file a scan uploaded from disk", Fetch{Collector: "scan+grima"}, false},
		{"a release forager fetched", Fetch{Collector: "forager+0a45da172e3f", URL: "https://registry.npmjs.org/x/-/x-1.0.0.tgz"}, false},
		{"a website upload", Fetch{Collector: "prism", URL: "https://example.com/a.exe"}, false},
	} {
		if got := tc.f.FetchedByScan(); got != tc.want {
			t.Errorf("%s: FetchedByScan() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
