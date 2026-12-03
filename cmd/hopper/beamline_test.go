package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRulesToken(t *testing.T) {
	write := func(t *testing.T, path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("the token file wins", func(t *testing.T) {
		home, config := t.TempDir(), t.TempDir()
		write(t, filepath.Join(home, ".tok", "rules"), "\n  from-file \n")
		write(t, filepath.Join(config, "atomdrift", "isotope13-api.json"), `{"token":"from-login"}`)
		if got := rulesToken(home, config); got != "from-file" {
			t.Errorf("%q, want from-file", got)
		}
	})
	t.Run("else the saved login the deploy installs", func(t *testing.T) {
		config := t.TempDir()
		write(t, filepath.Join(config, "atomdrift", "isotope13-api.json"), `{"token":"from-login"}`+"\n")
		if got := rulesToken(t.TempDir(), config); got != "from-login" {
			t.Errorf("%q, want from-login", got)
		}
	})
	t.Run("else none", func(t *testing.T) {
		config := t.TempDir()
		write(t, filepath.Join(config, "atomdrift", "isotope13-api.json"), `not json`)
		if got := rulesToken(t.TempDir(), config); got != "" {
			t.Errorf("%q, want none", got)
		}
		if got := rulesToken("", ""); got != "" {
			t.Errorf("%q, want none", got)
		}
	})
}
