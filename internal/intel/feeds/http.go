package feeds

import (
	"context"
	"io"
	"net/http"
)

// FetchHTTPStatus performs a bounded GET request.
func FetchHTTPStatus(ctx context.Context, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	// The feed context carries the deadline (collector feedTimeouts); a short
	// client timeout here cut 10 MB downloads off on slow links.
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return resp.StatusCode, body, err
}
