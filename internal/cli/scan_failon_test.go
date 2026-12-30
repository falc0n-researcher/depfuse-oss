package cli

import (
	"context"
	"testing"
)

func TestRunScanRejectsUnknownFailOnBeforeScanning(t *testing.T) {
	// The path does not exist: reaching the scanner would fail differently.
	err := runScan(context.Background(), scanOpts{Path: "/nonexistent/depfuse", FailOn: "P0,P1"})
	if err == nil || err.Error() != `--fail-on: unknown verdict "P0" (use fix-now, review, suppressed or none)` {
		t.Fatalf("runScan error = %v", err)
	}
}
