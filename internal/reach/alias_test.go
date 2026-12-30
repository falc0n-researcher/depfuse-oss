package reach

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

// Code imports an aliased package by the alias. Looking only for the real
// name would call a used vulnerable function "never imported".
func TestAliasedImportIsReachable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.js"), []byte("const l = require('lodash4')\nl.template(x)\nrequire('lodash').chunk([])\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	idx, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	syms, err := DefaultSymbols()
	if err != nil {
		t.Fatal(err)
	}
	a := &Analyzer{Index: idx, Symbols: syms}
	cve := models.CveMatch{CVEID: "CVE-2021-23337"}
	old := models.Component{Name: "lodash", Version: "4.17.15", ImportNames: []string{"lodash4"}, DependentsKnown: true, DeclaredByApp: true}
	if r := a.Assess(old, cve); r.Status != models.ReachReachable {
		t.Errorf("aliased copy: %s (%s), want reachable", r.Status, r.Reason)
	}
	other := old
	other.ImportNames = nil
	if r := a.Assess(other, cve); r.Status != models.ReachNotReached {
		t.Errorf("copy imported as lodash: %s (%s), want not reached", r.Status, r.Reason)
	}
	if set, ok := a.LoadedSet([]models.Component{old}); !ok || !set[""]["lodash"] {
		t.Error("aliased package not counted as loaded")
	}
}
