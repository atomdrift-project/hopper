package hopper

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

// TestDebRejectsHostileMemberSize covers ar sizes no real archive holds. A size
// of -60 used to step the scan back onto the header it had just read, forever,
// with the extraction slot held.
func TestDebRejectsHostileMemberSize(t *testing.T) {
	for _, size := range []string{"-60", "-1", "9999999999"} {
		for _, name := range []string{"debian-binary", "data.tar"} {
			t.Run(name+"/"+size, func(t *testing.T) {
				deb := []byte("!<arch>\n" + fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10s`\n", name, "0", "0", "0", "100644", size))
				done := make(chan error, 1)
				go func() {
					done <- StreamArchiveMember(bytes.NewReader(deb), int64(len(deb)), "deb", "usr/bin/x", 1<<20, func(int64) {}, io.Discard)
				}()
				select {
				case err := <-done:
					if err == nil {
						t.Error("hostile ar size was accepted")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("extraction did not terminate")
				}
			})
		}
	}
}

// TestCpioRejectsSignedField covers a signed size field: it passed the member
// size cap and was announced as a negative Content-Length.
func TestCpioRejectsSignedField(t *testing.T) {
	field := func(s string) string { return strings.Repeat("0", 8-len(s)) + s }
	const name = "x\x00"
	hdr := cpioNewcMagic + strings.Repeat(field(""), 6) + "-0000001" + strings.Repeat(field(""), 4) + field("2") + field("")
	err := streamCpioMember(strings.NewReader(hdr+name), "x", 1<<20, func(n int64) {
		t.Errorf("announced a length of %d", n)
	}, io.Discard)
	if err == nil {
		t.Error("signed cpio size was accepted")
	}
}
