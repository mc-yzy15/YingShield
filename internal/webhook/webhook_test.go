package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (transport roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestPostDoesNotFollowRedirectOrLogSecret(t *testing.T) {
	previous := client
	t.Cleanup(func() { client = previous })
	calls := 0
	client = &http.Client{CheckRedirect: previous.CheckRedirect, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodPost || req.Header.Get("Authorization") != "Bearer test-webhook-secret" {
			t.Errorf("unexpected webhook request")
		}
		var payload map[string]int
		if err := json.NewDecoder(req.Body).Decode(&payload); err != nil || payload["decisions"] != 12 {
			t.Errorf("bad webhook payload: %v, %v", payload, err)
		}
		req.Body.Close()
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": []string{"https://redirect.example/"}},
			Body: io.NopCloser(strings.NewReader("test-webhook-secret"))}, nil
	})}
	err := Post(context.Background(), "https://webhook.example/", "test-webhook-secret", map[string]int{"decisions": 12})
	if err == nil || err.Error() != "webhook: HTTP 307" || calls != 1 {
		t.Fatalf("webhook redirected or leaked data: err=%v calls=%d", err, calls)
	}
}
