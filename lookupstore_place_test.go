package hopper

import "testing"

// A finding is placed at its trait's first span, on the line a context window
// says that byte falls on; in a binary window at the offset alone; and not at
// all where no window holds it.
func TestPlaceFindings(t *testing.T) {
	report := []byte(`{
		"ctx": [
			{"ln": 100, "line": 10, "col": 1, "s": "one\ntwo\nspawn('bash')"},
			{"ln": 4096, "s": "MZ\u0090Ā\u0003"}
		],
		"traits": [
			{"id": "objectives/exec/shell::spawn", "spans": [[108, 5], [300, 2]]},
			{"id": "objectives/evasion/pack::upx", "spans": [[4098, 2]]},
			{"id": "metadata/archive::many-members", "spans": [[9000, 4]]},
			{"id": "objectives/none::spanless"}
		]
	}`)
	findings := []LookupFinding{
		{ID: "objectives/exec/shell::spawn", Crit: 5},
		{ID: "objectives/evasion/pack::upx", Crit: 4},
		{ID: "metadata/archive::many-members", Crit: 4},
		{ID: "objectives/none::spanless", Crit: 4},
		{ID: "intel/feed/malicious", Crit: 5},
	}
	placeFindings(findings, report)
	for _, tc := range []struct {
		off  int64 // -1: absent
		line int64 // 0: absent
	}{{108, 12}, {4098, 0}, {-1, 0}, {-1, 0}, {-1, 0}} {
		f := findings[0]
		findings = findings[1:]
		if got := value(f.Off); got != tc.off {
			t.Errorf("%s: off %d, want %d", f.ID, got, tc.off)
		}
		if got := f.Line; got != max(tc.line, 0) {
			t.Errorf("%s: line %d, want %d", f.ID, got, tc.line)
		}
	}

	// A report that will not parse places nothing, and fails nothing.
	unread := []LookupFinding{{ID: "objectives/exec/shell::spawn", Crit: 5}}
	placeFindings(unread, []byte("not json"))
	if unread[0].Off != nil || unread[0].Line != 0 {
		t.Errorf("placed %+v from an unreadable report", unread[0])
	}
}

func value(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}
