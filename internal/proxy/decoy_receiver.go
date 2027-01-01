package proxy

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mc-yzy15/YingShield/decoyplugin"
	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/events"
)

type canaryReceiver struct {
	host string
	path string
	zone string
	url  string
}

func (handler *Handler) DecoyReceiverStatus() (path string, conflicted bool) {
	if snapshot := handler.decoys; snapshot != nil && snapshot.receiver != nil {
		path = snapshot.receiver.path
		return path, snapshot.Occupied(path)
	}
	return "", false
}

func (snapshot *decoySnapshot) bindReceiver(zones []core.ZoneConfig, handler *Handler) error {
	cfg := snapshot.Receiver
	if !cfg.Enabled {
		return nil
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if snapshot.Canaries == nil || snapshot.ReceiverBudget == nil || snapshot.AlertCanary == nil {
		return errors.New("decoy receiver requires Canary state, receiver budget and alert sink")
	}
	host := normaliseHost(cfg.Host)
	route := handler.routes[host]
	if route == nil || !route.site.valid {
		return errors.New("decoy receiver requires a valid configured site")
	}
	path := cfg.RoutePath(snapshot.Canaries)
	if snapshot.Occupied(path) || snapshot.hosts[host][path] != nil {
		return decoy.ErrConflict
	}
	for _, zone := range zones {
		for _, site := range zone.Sites {
			if normaliseHost(site.Host) == host && site.DecoyPathOwned(path, true) {
				return decoy.ErrConflict
			}
		}
	}
	cfg.Host = host
	endpoint := cfg.URL(path)
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() != host || parsed.Path != path ||
		parsed.RawPath != "" || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return errors.New("decoy receiver endpoint must be HTTPS and match the bound host and path")
	}
	snapshot.receiver = &canaryReceiver{host: host, path: path, zone: route.zone, url: endpoint}
	return nil
}

func (snapshot *decoySnapshot) canaryTemplate(route *decoyRoute, scope decoy.Scope) (decoy.Template, bool) {
	if snapshot.receiver == nil || snapshot.Occupied(snapshot.receiver.path) {
		return decoy.Template{}, false
	}
	token, err := snapshot.Canaries.Issue(scope, snapshot.Now())
	if err != nil {
		return decoy.Template{}, false
	}
	template, err := route.template.WithCanary(token, snapshot.receiver.url)
	return template, err == nil
}

func (snapshot *decoySnapshot) deployed(scope decoy.Scope) bool {
	for _, route := range snapshot.canaryRoutes[scope] {
		if !route.conflict.Load() && !snapshot.Occupied(route.entry.Path) {
			return true
		}
	}
	return false
}

func (snapshot *decoySnapshot) serveReceiver(writer http.ResponseWriter, request *http.Request) bool {
	receiver := snapshot.receiver
	if receiver == nil || request.URL.Path != receiver.path || normaliseHost(request.Host) != receiver.host {
		return false
	}
	controller := http.NewResponseController(writer)
	_ = controller.SetWriteDeadline(time.Now().Add(decoy.WriteTimeout))
	defer controller.SetWriteDeadline(time.Time{})
	headers := writer.Header()
	headers.Set("Cache-Control", "no-store")
	headers.Set("Content-Length", "0")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-Robots-Tag", "noindex, nofollow")
	bodyless := (request.Body == nil || request.Body == http.NoBody) &&
		request.ContentLength == 0 && len(request.TransferEncoding) == 0
	if !bodyless {
		headers.Set("Connection", "close")
		_ = controller.SetReadDeadline(time.Now())
	}
	now := snapshot.Now()
	peer := peerIP(request.RemoteAddr)
	budget := snapshot.ReceiverBudget
	if !budget.Allow(now, receiver.zone, peer) || !budget.AcquireWriter() {
		headers.Set("Retry-After", "60")
		writer.WriteHeader(http.StatusTooManyRequests)
		_ = controller.Flush()
		return true
	}
	defer budget.ReleaseWriter()
	headers.Set("WWW-Authenticate", "Bearer")
	writer.WriteHeader(http.StatusUnauthorized)
	_ = controller.Flush()
	if bodyless {
		snapshot.receiveCanary(request, now, peer)
	}
	return true
}

func (snapshot *decoySnapshot) receiveCanary(request *http.Request, now time.Time, peer string) {
	receiver := snapshot.receiver
	exact := request.URL.RawPath == "" && request.URL.Opaque == "" && request.URL.RawQuery == ""
	if !exact || request.Method != http.MethodPost || isUpgradeRequest(request) || snapshot.Occupied(receiver.path) {
		return
	}
	if len(request.Header.Values("Content-Type")) > 1 || len(request.Header.Values("User-Agent")) > 1 {
		return
	}
	if accept := snapshot.Receiver.Plan.AcceptTransport; accept != nil {
		if !accept(decoyplugin.ReceiverTransport{TLS: request.TLS != nil, PeerIP: peer}) {
			return
		}
	} else if request.TLS == nil {
		return
	}
	authorization := request.Header.Values("Authorization")
	if len(authorization) != 1 || len(authorization[0]) > len("Bearer ")+decoy.MaxCanaryBytes {
		return
	}
	scheme, token, ok := strings.Cut(authorization[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return
	}
	attribution, valid := snapshot.Canaries.Use(token, now, snapshot.deployed)
	if !valid || !(attribution.FirstUse || attribution.Grace) {
		return
	}
	event := events.DecoyEvent{
		Event: events.Event{
			Time: now, RequestID: newRequestID(), Zone: attribution.Scope.Zone, Host: attribution.Scope.Host,
			Method: http.MethodPost, Path: attribution.Scope.Template,
			Action: core.ActionLog, Module: "decoy",
			Rule: "canary_grace_seen", Reason: "retired Canary batch seen within grace period",
		},
		Template: attribution.Scope.Template, Batch: attribution.Batch, Fingerprint: attribution.Fingerprint,
	}
	if attribution.FirstUse {
		event.Event.Rule, event.Event.Reason = "canary_first_use", "authenticated Canary batch submitted for the first time"
		event.Priority = "high"
		event.PersistenceFailed = attribution.PersistenceFailed
	}
	snapshot.AddEvent(event)
	if attribution.FirstUse {
		snapshot.AlertCanary(event)
	}
}
