package geo

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

type geoRoundTripper func(*http.Request) (*http.Response, error)

func (transport geoRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestDKLYDoesNotRedirectCredentialedLookups(t *testing.T) {
	provider := NewDKLY("test-key")
	calls := 0
	provider.client.Transport = geoRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls != 1 {
			t.Errorf("contacted redirect destination %s", req.URL.Host)
		}
		if req.Header.Get("X-API-Key") != "test-key" {
			t.Error("provider request missing configured key")
		}
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://redirect.example/"}},
			Body: io.NopCloser(strings.NewReader("redirect")), Request: req}, nil
	})
	if _, ok := provider.ServerLocation(context.Background(), netip.Addr{}); ok || calls != 1 {
		t.Fatalf("redirect lookup success=%v, calls=%d", ok, calls)
	}
}
