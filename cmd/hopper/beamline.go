package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/atomdrift-project/hopper"
)

// defaultBeamlineURL is the beamline whose cache hopper flushes unless
// --beamline names another, or none.
const defaultBeamlineURL = "https://api.atomdrift.org"

// beamlineToken is the bearer token hopper presents to beamline: the rules
// token, which beamline honours as a customer token. It is read where the
// rules login is kept: ~/.tok/rules, else the saved login the deploy renders
// from it for postdoc (<config>/atomdrift/isotope13-api.json; see
// scripts/master). Empty when neither holds one.
func beamlineToken() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	config, err := os.UserConfigDir()
	if err != nil {
		config = ""
	}
	return rulesToken(home, config)
}

// rulesToken is beamlineToken's lookup under the given home and config
// directories; an empty directory is not searched.
func rulesToken(home, config string) string {
	if home != "" {
		if t, err := hopper.ReadTokenFile(filepath.Join(home, ".tok", "rules")); err == nil {
			return t
		}
	}
	if config == "" {
		return ""
	}
	path := filepath.Join(config, "atomdrift", "isotope13-api.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var login struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(b, &login); err != nil {
		slog.Warn("rules login unreadable; beamline gets no token", "path", path, "error", err)
		return ""
	}
	return strings.TrimSpace(login.Token)
}
