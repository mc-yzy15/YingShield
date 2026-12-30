package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

func TestSpoolRequestBodyCleanup(t *testing.T) {
	tempDir := t.TempDir()
	t.Setenv("TMPDIR", tempDir)
	t.Setenv("TMP", tempDir)
	const payload = "buffered payload"
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	eff := &compiledOptions{opts: core.SiteOptions{ClientBodyBufferBytes: 1}}
	body, getBody, cleanup, err := spoolRequestBody(req, eff)
	t.Cleanup(cleanup)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	replay, err := getBody()
	if err != nil {
		t.Fatal(err)
	}
	got, readErr := io.ReadAll(replay)
	closeErr := replay.Close()
	if string(got) != payload || readErr != nil || closeErr != nil {
		t.Fatalf("replay = %q, read error = %v, close error = %v", got, readErr, closeErr)
	}
	if got, err := io.ReadAll(body); string(got) != payload || err != nil {
		t.Fatalf("original body = %q, error = %v", got, err)
	}
	cleanup()
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
		t.Errorf("original body after cleanup: got %v, want a closed file", err)
	}
	if entries, err := os.ReadDir(tempDir); err != nil || len(entries) != 0 {
		t.Errorf("temp dir after cleanup: entries = %v, error = %v", entries, err)
	}
}

func TestCachePurgeKeepsInsertionOrder(t *testing.T) {
	cache := newResponseCache()
	const limit = 2
	cache.store("first", &cacheEntry{}, limit)
	cache.store("second", &cacheEntry{}, limit)
	for range 3 {
		if !cache.purge("first") {
			t.Fatal("expected purge to find first")
		}
		cache.store("first", &cacheEntry{}, limit)
	}
	if len(cache.order) != limit {
		t.Errorf("eviction queue has %d keys for %d entries", len(cache.order), limit)
	}
	cache.store("third", &cacheEntry{}, limit)
	if cache.get("second") != nil || cache.get("first") == nil || cache.get("third") == nil {
		t.Error("eviction should only remove second, the oldest live entry")
	}
}

type resourceRoundTripper func(*http.Request) (*http.Response, error)

func (transport resourceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestProxySpilledBodyRetry(t *testing.T) {
	const payload = "buffered payload"
	site := compileSite(core.Site{
		Upstreams: []core.UpstreamServer{{URL: "http://primary.example"}, {URL: "http://backup.example", Backup: true}},
		SiteOptions: core.SiteOptions{
			ClientBodyBufferBytes: 1,
			Proxy: &core.ProxyOptions{
				RequestBuffering: boolPtr(true),
				NextUpstream:     []string{"error", "non_idempotent"},
			},
		},
	}, nil)
	var attempts []string
	for _, proxy := range site.eff.proxies {
		proxy.Transport = resourceRoundTripper(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			attempts = append(attempts, req.URL.Host)
			body, err := io.ReadAll(req.Body)
			if string(body) != payload || err != nil {
				t.Errorf("%s received %q, error = %v", req.URL.Host, body, err)
			}
			if req.URL.Host == "primary.example" {
				return nil, io.ErrUnexpectedEOF
			}
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
		})
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	rec := httptest.NewRecorder()
	site.serve(rec, req, &core.RequestContext{Path: "/", StartedAt: time.Now()})
	if rec.Code != http.StatusOK || strings.Join(attempts, ",") != "primary.example,backup.example" {
		t.Errorf("status = %d, attempts = %v", rec.Code, attempts)
	}
}

func TestProxyBodyReplayFailure(t *testing.T) {
	site := compileSite(core.Site{Host: "example.com", Upstream: "http://origin.example"}, nil)
	for _, proxy := range site.eff.proxies {
		proxy.Transport = resourceRoundTripper(func(req *http.Request) (*http.Response, error) {
			t.Error("upstream called without a replayable body")
			return nil, errors.New("unexpected upstream call")
		})
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("payload"))
	req.GetBody = func() (io.ReadCloser, error) { return nil, os.ErrNotExist }
	rec := httptest.NewRecorder()
	site.serve(rec, req, &core.RequestContext{Path: "/", StartedAt: time.Now()})
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
}

func TestCacheBackgroundRefreshSnapshotsRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		site := compileSite(core.Site{
			Host:     "example.com",
			Upstream: "http://origin.example",
			SiteOptions: core.SiteOptions{Proxy: &core.ProxyOptions{
				Cache:                 boolPtr(true),
				CacheValidSeconds:     60,
				CacheBackgroundUpdate: boolPtr(true),
				CacheUseStale:         []string{"updating"},
				IgnoreClientAbort:     boolPtr(true),
			}},
		}, nil)
		const target = "http://example.com/page?original"
		key := site.eff.cacheNamespace + target
		site.cache.store(key, &cacheEntry{status: http.StatusOK, body: []byte("stale")}, 0)
		resume := make(chan struct{})
		for _, proxy := range site.eff.proxies {
			proxy.Transport = resourceRoundTripper(func(req *http.Request) (*http.Response, error) {
				if _, ok := req.Context().Deadline(); !ok {
					t.Error("background refresh lost its own deadline")
				}
				<-resume
				vars := attemptFromContext(req.Context()).vars
				body := vars.expand("$args/$http_x_marker")
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        make(http.Header),
					Body:          io.NopCloser(strings.NewReader(body)),
					ContentLength: int64(len(body)),
					Request:       req,
				}, nil
			})
		}
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		rc := &core.RequestContext{Path: "/page", StartedAt: time.Now(), Headers: http.Header{"X-Marker": {"before"}}}
		site.serve(rec, req, rc)
		if rec.Code != http.StatusOK || rec.Body.String() != "stale" {
			t.Errorf("served response = %d %q, want 200 stale", rec.Code, rec.Body.String())
		}
		synctest.Wait()
		req.URL.RawQuery = "later"
		rc.Headers["X-Marker"][0] = "later"
		close(resume)
		synctest.Wait()
		if entry := site.cache.get(key); entry == nil || !entry.fresh(time.Now()) || string(entry.body) != "original/before" {
			t.Errorf("refreshed entry = %+v, want body original/before", entry)
		}
	})
}

func BenchmarkModifyUncachedUpstreamResponse(b *testing.B) {
	eff := &compiledOptions{}
	srv := &poolServer{}
	header := http.Header{"Content-Type": {"text/plain"}, "Cache-Control": {"no-store"}}
	b.ReportAllocs()
	for b.Loop() {
		resp := http.Response{StatusCode: http.StatusOK, Header: header, Body: http.NoBody}
		if err := modifyUpstreamResponse(eff, srv, &resp); err != nil {
			b.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
