package hopper

import (
	"os"
	"strings"
	"testing"
)

// The registry's own text must not carry a bare TriageFilter{} for a queue --
// that is the shape the six missing guards had. Source-level because the closure
// bodies are not reachable from a test without a database.
func TestRegistryUsesQueueFilterEverywhere(t *testing.T) {
	b, err := readSourceFile("triagequeues.go")
	if err != nil {
		t.Skipf("source not readable: %v", err)
	}
	for i, line := range strings.Split(b, "\n") {
		if !strings.Contains(line, "TriageFilter{}") {
			continue
		}
		if !strings.Contains(line, "queueFilter(") {
			t.Errorf("triagequeues.go:%d passes a bare TriageFilter{}; route it through "+
				"queueFilter so the queue keeps its report guard:\n\t%s",
				i+1, strings.TrimSpace(line))
		}
	}
}

func readSourceFile(name string) (string, error) {
	b, err := os.ReadFile(name)
	return string(b), err
}
