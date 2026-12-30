package lockfile

import (
	"encoding/json"
	"testing"
)

func TestJSONCToJSON(t *testing.T) {
	in := `{
  // comment
  "lockfileVersion": 1, /* block */
  "packages": {
    "a": ["a@1.0.0", "", {}, "sha512-x,]"],
    "b": ["b@2.0.0", "", { "dependencies": { "c": "^1", }, }, "s//t"], // after
  },
}`
	var v struct {
		Packages map[string][]any `json:"packages"`
	}
	if err := json.Unmarshal(jsoncToJSON([]byte(in)), &v); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, jsoncToJSON([]byte(in)))
	}
	if got := v.Packages["a"][3]; got != "sha512-x,]" {
		t.Fatalf("string with ,] altered: %q", got)
	}
	if got := v.Packages["b"][3]; got != "s//t" {
		t.Fatalf("string with // altered: %q", got)
	}
}
