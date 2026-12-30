package classify

import (
	_ "embed"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
)

//go:embed sabotage.yaml
var sabotageYAML []byte

// Sabotage is a curated release its own maintainer deliberately broke.
type Sabotage struct {
	Advisory string   `yaml:"advisory"`
	Package  string   `yaml:"package"`
	Versions []string `yaml:"versions"`
	What     string   `yaml:"what"`
	LastGood string   `yaml:"last_good"`
	Sources  []string `yaml:"sources"`
}

var sabotageByID = mustLoadSabotage(sabotageYAML)

func mustLoadSabotage(data []byte) map[string]Sabotage {
	var doc struct {
		Sabotage []Sabotage `yaml:"sabotage"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		panic(fmt.Sprintf("classify: sabotage.yaml: %v", err))
	}
	out := map[string]Sabotage{}
	for _, s := range doc.Sabotage {
		if s.Advisory == "" || s.Package == "" || len(s.Versions) == 0 || len(s.Sources) == 0 {
			panic(fmt.Sprintf("classify: sabotage.yaml: incomplete entry %+v", s))
		}
		out[strings.ToUpper(s.Advisory)] = s
	}
	return out
}

// SabotageList returns the curated sabotage entries (for docs and tests).
func SabotageList() []Sabotage {
	out := make([]Sabotage, 0, len(sabotageByID))
	for _, s := range sabotageByID {
		out = append(out, s)
	}
	return out
}

// SabotageFor reports whether an advisory is on the curated sabotage list.
func SabotageFor(cve models.CveMatch) (Sabotage, bool) {
	for _, id := range append([]string{cve.OSVID, cve.GHSAID, cve.CVEID}, cve.Aliases...) {
		if s, ok := sabotageByID[strings.ToUpper(strings.TrimSpace(id))]; ok {
			return s, true
		}
	}
	return Sabotage{}, false
}
