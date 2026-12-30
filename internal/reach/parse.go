package reach

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"time"

	"github.com/falc0n-researcher/depfuse-oss/internal/third_party/esbuild/jsparse"
)

const (
	// inProcessBytes is the largest file parsed in this process. The parser
	// recurses once per nesting level, and Go ends the whole process on stack
	// overflow. Of 32 kinds of nesting tried, none overflowed at this size;
	// two did at twice the size.
	inProcessBytes = 128 << 10
	parseTimeout   = 20 * time.Second
	maxParseOutput = 128 << 20
)

// ParseCommand starts a child that runs ParseChild. The command-line tool
// sets it, so a file built to crash the parser takes only the child down.
// When empty, every file is parsed in this process.
var ParseCommand func(ctx context.Context) *exec.Cmd

type parseRequest struct {
	Name   string `json:"name"`
	Source []byte `json:"source"`
}

// ParseChild reads one parse request from in and writes the result to out.
func ParseChild(in io.Reader, out io.Writer) error {
	var req parseRequest
	if err := json.NewDecoder(in).Decode(&req); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(jsparse.Parse(req.Name, string(req.Source)))
}

// parseSource parses one file. Nil means the parser could not finish, and the
// file must be treated as unread, never as free of uses.
func parseSource(name string, source []byte) *jsparse.Module {
	if len(source) <= inProcessBytes || ParseCommand == nil {
		return jsparse.Parse(name, string(source))
	}
	req, err := json.Marshal(parseRequest{Name: name, Source: source})
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), parseTimeout)
	defer cancel()
	cmd := ParseCommand(ctx)
	cmd.Stdin = bytes.NewReader(req)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	if err := cmd.Start(); err != nil {
		return nil
	}
	var mod jsparse.Module
	derr := json.NewDecoder(io.LimitReader(stdout, maxParseOutput)).Decode(&mod)
	if derr != nil {
		cancel()
	}
	if err := cmd.Wait(); err != nil || derr != nil {
		return nil
	}
	return &mod
}
