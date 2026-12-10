package hopper

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestUnreplicatedTablesAreLoggedVerdictTables fails when UNREPLICATED_TABLES
// in scripts/replica/replicated-tables.sh names a table store/schema.sql does
// not create as a logged table. A replica carries every other logged verdict
// table by rule, so a stale name there would read as an exclusion that keeps
// nothing out, and a misspelled one would let the table it meant replicate.
func TestUnreplicatedTablesAreLoggedVerdictTables(t *testing.T) {
	src, err := os.ReadFile("scripts/replica/replicated-tables.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(src), "\nUNREPLICATED_TABLES='")
	if !found {
		t.Fatal("UNREPLICATED_TABLES='...' not found in replicated-tables.sh")
	}
	list, _, found := strings.Cut(rest, "'")
	if !found {
		t.Fatal("UNREPLICATED_TABLES is not closed by a single quote")
	}

	schema, err := os.ReadFile("store/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	logged := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^CREATE (UNLOGGED )?TABLE ([a-z0-9_]+)`).FindAllStringSubmatch(string(schema), -1) {
		logged[m[2]] = m[1] == ""
	}
	if len(logged) == 0 {
		t.Fatal("parsed no CREATE TABLE from store/schema.sql — its shape changed")
	}
	seen := map[string]bool{}
	for name := range strings.FieldsSeq(list) {
		if seen[name] {
			t.Errorf("UNREPLICATED_TABLES names %s twice", name)
		}
		seen[name] = true
		if !logged[name] {
			t.Errorf("UNREPLICATED_TABLES names %s, which store/schema.sql does not create as a logged table", name)
		}
	}
}
