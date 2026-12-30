package purl

import (
	"fmt"
	"strings"
)

// NPM builds a Package URL for an npm package. A scope's leading "@" is
// percent-encoded as the purl spec requires (pkg:npm/%40babel/core@7.0.0),
// so the purl matches what other scanners and VEX consumers generate.
func NPM(name, version string) string {
	if strings.HasPrefix(name, "@") {
		name = "%40" + name[1:]
	}
	return fmt.Sprintf("pkg:npm/%s@%s", name, version)
}
