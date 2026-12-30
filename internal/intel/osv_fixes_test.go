package intel

import (
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/pkg/models"
	"github.com/stretchr/testify/require"
)

// An advisory naming two packages: each keeps its own fix lines, including
// one per affected branch, so a scan of one never gets the other's fix.
func TestMergeOSVPayloadKeepsFixesPerPackage(t *testing.T) {
	payload := []byte(`{"id":"GHSA-aaaa-bbbb-cccc","affected":[
	  {"package":{"ecosystem":"npm","name":"lib"},"ranges":[
	    {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.5"},{"introduced":"2.0.0"},{"fixed":"2.0.3"}]},
	    {"type":"GIT","events":[{"fixed":"6687ab55a362f1fe8cb15a76640cc87ff90d15f2"}]}]},
	  {"package":{"ecosystem":"npm","name":"lib-cli"},"ranges":[
	    {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.1.0"}]}]}]}`)
	m := mergeOSVPayload(models.CveMatch{}, payload)
	require.Equal(t, []string{"1.2.5", "2.0.3"}, m.FixedVersionsFor("lib"))
	require.Equal(t, []string{"9.1.0"}, m.FixedVersionsFor("lib-cli"))
	require.ElementsMatch(t, []string{"1.2.5", "2.0.3", "9.1.0"}, m.FixedVersions, "merged list unchanged for callers without a package")
}

func TestIndexMatchCarriesPerPackageFixes(t *testing.T) {
	a := NPMAdvisory{Package: "lib", ID: "GHSA-aaaa-bbbb-cccc",
		Ranges: []NPMInterval{{Introduced: "0", Fixed: "1.2.5"}, {Introduced: "2.0.0", Fixed: "2.0.3"}}}
	m := a.toCveMatch()
	require.Equal(t, []string{"1.2.5", "2.0.3"}, m.FixedVersionsFor("lib"))
}
