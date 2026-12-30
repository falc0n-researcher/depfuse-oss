package feeds

import (
	"context"

	"github.com/falc0n-researcher/depfuse-oss/internal/intel"
)

const msfURL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"

// Metasploit ingests MSF module metadata.
type Metasploit struct{}

func (f *Metasploit) Name() string { return "METASPLOIT" }

func (f *Metasploit) Fetch(ctx context.Context, runID string) ([]intel.NormalizedRecord, error) {
	_, body, err := FetchHTTPStatus(ctx, msfURL)
	if err != nil {
		return nil, err
	}
	return ParseMetasploit(body, runID)
}
