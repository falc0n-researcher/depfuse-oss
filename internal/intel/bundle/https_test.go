package bundle

import (
	"context"
	"strings"
	"testing"
)

func TestBundleNeedsHTTPS(t *testing.T) {
	_, err := get(context.Background(), "http://127.0.0.1:1/x", 10)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("err = %v, want a refusal of plain http", err)
	}
}
