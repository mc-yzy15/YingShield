package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
)

type healthTransport func(*http.Request) (*http.Response, error)

func (transport healthTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestActiveAndPassiveHealthKeepIndependentFailureState(t *testing.T) {
	handler := NewHandler([]core.ZoneConfig{{Zone: "example.com", Sites: []core.Site{{Host: "example.com",
		Upstreams:   []core.UpstreamServer{{URL: "http://primary.example.net/mount", MaxFails: 1}, {URL: "http://backup.example.net", Backup: true}},
		HealthCheck: &core.UpstreamHealthCheck{Path: "/ready", FailureThreshold: 2, SuccessThreshold: 2},
	}}}}, nil)
	targets := handler.healthTargets()
	primary, backup := targets[0], targets[1]
	checkPick := func(want *poolServer) {
		t.Helper()
		got := primary.pool.pick("round_robin", "", nil)
		if got != want {
			t.Fatalf("pool selected %v, want %v", got, want)
		}
		primary.pool.end(got)
	}
	code := http.StatusFound
	primary.transport = healthTransport(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.String() != "http://primary.example.net/ready" || request.Host != "example.com" {
			t.Fatalf("unexpected probe: %s %s (Host: %s)", request.Method, request.URL, request.Host)
		}
		if _, present := request.Context().Deadline(); !present {
			t.Fatal("probe lacks deadline")
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	primary.probe(t.Context())
	checkPick(primary.server)
	primary.probe(t.Context())
	checkPick(backup.server)
	if status := handler.UpstreamHealth()[0]; status.ActiveStatus != "down" || status.Available || status.PassiveDown {
		t.Fatalf("unexpected health status: %+v", status)
	}
	primary.pool.record(primary.server, false)
	code = http.StatusNoContent
	primary.probe(t.Context())
	checkPick(backup.server)
	primary.probe(t.Context())
	checkPick(backup.server)
	if status := handler.UpstreamHealth()[0]; status.ActiveStatus != "up" || !status.PassiveDown || status.Available {
		t.Fatalf("active recovery cleared passive health: %+v", status)
	}
	primary.pool.mu.Lock()
	primary.server.downUntil = time.Time{}
	primary.pool.mu.Unlock()
	checkPick(primary.server)
}

func TestHealthLoopStartsAndCancelsProbe(t *testing.T) {
	handler := NewHandler([]core.ZoneConfig{{Sites: []core.Site{{Host: "example.com", Upstream: "http://origin.example.net",
		HealthCheck: &core.UpstreamHealthCheck{Path: "/ready"},
	}}}}, nil)
	started, canceled, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	handler.routes["example.com"].site.eff.transport = healthTransport(func(request *http.Request) (*http.Response, error) {
		close(started)
		<-request.Context().Done()
		close(canceled)
		return nil, request.Context().Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		defer close(stopped)
		handler.RunHealthChecks(ctx)
	}()
	wait := func(channel <-chan struct{}) {
		t.Helper()
		select {
		case <-channel:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for probe lifecycle")
		}
	}
	wait(started)
	cancel()
	wait(canceled)
	wait(stopped)
}

func TestChallengeVerificationStaysLocalAndLimited(t *testing.T) {
	var limited bool
	var received string
	var normal, feedback int
	handler := NewHandler([]core.ZoneConfig{{Sites: []core.Site{{Host: "example.com", Upstream: "http://origin.example.net"}}}},
		func(_ context.Context, _ *core.RequestContext) core.Decision {
			normal++
			return core.Decision{Action: core.ActionAllow}
		}, WithChallengeHandler(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			data, err := io.ReadAll(request.Body)
			if err != nil {
				t.Fatal(err)
			}
			received = string(data)
			writer.WriteHeader(http.StatusNoContent)
		})), WithChallengeVerificationLimit(func(_ context.Context, request *core.RequestContext) core.Decision {
			if len(request.Body) != 0 {
				t.Fatal("challenge body entered request inspection context")
			}
			if limited {
				return core.Decision{Action: core.ActionRateLimit}
			}
			return core.Decision{Action: core.ActionAllow}
		}), WithPostResponse(func(_ *core.RequestContext, _ int, _ int64) { feedback++ }))
	const body = `{"signals":7}`
	for _, test := range []struct {
		host    string
		limited bool
		want    int
	}{{"unlisted.example.com", false, 404}, {"example.com", true, 429}, {"example.com", false, 204}} {
		limited = test.limited
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "http://"+test.host+"/app?__yingshield_verify=1", strings.NewReader(body))
		handler.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Fatalf("verification on %s: got %d, want %d", test.host, response.Code, test.want)
		}
	}
	if received != body || normal != 0 || feedback != 0 {
		t.Fatalf("verification escaped local handler: normal=%d feedback=%d received=%q", normal, feedback, received)
	}
}
