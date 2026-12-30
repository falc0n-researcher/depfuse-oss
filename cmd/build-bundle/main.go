// Command build-bundle builds the daily intel bundle from public, tokenless
// sources and writes intel-bundle.db.gz, its .sha256 and
// manifest.json.
//
// Usage (the scheduled workflow does this):
//
//	curl -sSfLo osv.zip  https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
//	curl -sSfLo kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
//	curl -sSfLo epss.gz  https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
//	curl -sSfLo nuclei.json https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json
//	curl -sSfLo msf.json https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json
//	go run ./cmd/build-bundle -osv osv.zip -kev kev.json -epss epss.gz -nuclei nuclei.json -metasploit msf.json -out dist/
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel/bundle"
)

func main() {
	osv := flag.String("osv", "", "OSV npm export all.zip (required)")
	kev := flag.String("kev", "", "CISA KEV catalog JSON (required)")
	epss := flag.String("epss", "", "EPSS scores CSV.gz (required)")
	nuclei := flag.String("nuclei", "", "Nuclei templates cves.json index (required)")
	msf := flag.String("metasploit", "", "Metasploit modules_metadata_base.json (required)")
	out := flag.String("out", "dist", "output directory")
	flag.Parse()
	if *osv == "" || *kev == "" || *epss == "" || *nuclei == "" || *msf == "" {
		fmt.Fprintln(os.Stderr, "error: -osv, -kev, -epss, -nuclei and -metasploit are required")
		os.Exit(2)
	}
	in := bundle.BuildInputs{BuiltAt: time.Now().UTC()}
	for _, f := range []struct {
		path string
		dst  *[]byte
	}{{*osv, &in.OSVNPMZip}, {*kev, &in.CISAKEV}, {*epss, &in.EPSSGzip}, {*nuclei, &in.NucleiIndex}, {*msf, &in.Metasploit}} {
		b, err := os.ReadFile(f.path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		*f.dst = b
	}
	start := time.Now()
	m, err := bundle.Build(in, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Printf("bundle %s/%s built in %s\n", *out, bundle.FileName, time.Since(start).Round(time.Second))
	fmt.Printf("  %.1f MB · %d advisories (%d malicious) · %d KEV · %d EPSS · %d Nuclei · %d Metasploit\n",
		float64(m.Bytes)/(1<<20), m.Advisories, m.Malicious, m.KEV, m.EPSS, m.Nuclei, m.Metasploit)
	fmt.Printf("  sha256 %s\n", m.SHA256)
}
