package jsparse

import (
	"strings"
	"testing"
	"time"
)

// A long member chain once took quadratic time.
func TestLongChainIsLinear(t *testing.T) {
	for _, link := range []string{".b", "?.b", ".b()", "[0]"} {
		start := time.Now()
		Parse("x.js", "a"+strings.Repeat(link, 30000))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("30000 of %q took %s", link, d)
		}
	}
}
