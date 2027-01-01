package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/mc-yzy15/YingShield/internal/core"
	"github.com/mc-yzy15/YingShield/internal/decoy"
	"github.com/mc-yzy15/YingShield/internal/events"
)

type DecoyOptions struct {
	Budget         *decoy.Budget
	Occupied       func(path string) bool
	AddEvent       func(events.DecoyEvent)
	Inspect        InspectFunc
	Canaries       *decoy.Canaries
	Receiver       decoy.ReceiverConfig
	ReceiverBudget *decoy.Budget
	AlertCanary    func(events.DecoyEvent)
	Now            func() time.Time
}

type decoySnapshot struct {
	DecoyOptions
	hosts        map[string]map[string]*decoyRoute
	receiver     *canaryReceiver
	canaryRoutes map[decoy.Scope][]*decoyRoute
}

type decoyRoute struct {
	mode          decoy.Mode
	entry         decoy.Entry
	template      decoy.Template
	contentLength string
	conflict      atomic.Bool
}

func (handler *Handler) DecoyConflicted(host string) bool {
	if snapshot := handler.decoys; snapshot != nil {
		for path, route := range snapshot.hosts[host] {
			if route.mode == decoy.Active && (route.conflict.Load() || snapshot.Occupied(path)) {
				return true
			}
		}
	}
	return false
}

func (handler *Handler) CanaryAvailable(scope decoy.Scope) bool {
	snapshot := handler.decoys
	return snapshot != nil && snapshot.receiver != nil && !snapshot.Occupied(snapshot.receiver.path) && snapshot.deployed(scope)
}

func NewHandlerWithDecoys(zones []core.ZoneConfig, inspect InspectFunc, local DecoyOptions, opts ...Option) (*Handler, error) {
	if local.Now == nil {
		local.Now = time.Now
	}
	snapshot := &decoySnapshot{
		DecoyOptions: local, hosts: make(map[string]map[string]*decoyRoute),
		canaryRoutes: make(map[decoy.Scope][]*decoyRoute),
	}
	seen := make(map[string]bool)
	for _, zone := range zones {
		for _, site := range zone.Sites {
			host := normaliseHost(site.Host)
			enabled := site.Decoy != nil && site.Decoy.Enabled()
			if seen[host] && (enabled || snapshot.hosts[host] != nil) {
				return nil, fmt.Errorf("site %q: decoy requires a unique hostname", host)
			}
			seen[host] = true
			if err := snapshot.addSite(host, site); err != nil {
				return nil, err
			}
		}
	}
	handler := NewHandler(zones, inspect, opts...)
	if len(snapshot.hosts) > 0 || local.Receiver.Enabled {
		if local.Budget == nil || local.Occupied == nil || local.AddEvent == nil {
			return nil, errors.New("decoy runtime requires a budget, endpoint inventory and event sink")
		}
		for host := range snapshot.hosts {
			if !handler.routes[host].site.valid {
				return nil, fmt.Errorf("site %q: cannot configure decoy on invalid routing", host)
			}
			for _, route := range snapshot.hosts[host] {
				if route.mode != decoy.Active || route.entry.Kind != decoy.CanaryKind {
					continue
				}
				if !local.Receiver.Enabled {
					return nil, errors.New("active Canary template requires an enabled decoy receiver")
				}
				scope := decoy.Scope{Zone: handler.routes[host].zone, Host: host, Template: route.entry.TemplateID}
				snapshot.canaryRoutes[scope] = append(snapshot.canaryRoutes[scope], route)
			}
		}
		if err := snapshot.bindReceiver(zones, handler); err != nil {
			return nil, err
		}
		handler.decoys = snapshot
	}
	return handler, nil
}

func (snapshot *decoySnapshot) addSite(host string, site core.Site) error {
	if err := site.ValidateDecoy(); err != nil {
		return err
	}
	if site.Decoy == nil || !site.Decoy.Enabled() {
		return nil
	}
	if host == "" {
		return errors.New("decoy requires a valid site hostname")
	}
	for _, entry := range site.Decoy.Entries {
		if site.DecoyPathOwned(entry.Path, false) {
			continue
		}
		active := site.Decoy.Mode == decoy.Active
		if active && snapshot.Occupied != nil && snapshot.Occupied(entry.Path) {
			return fmt.Errorf("site %q, path %q: %w (endpoint inventory)", host, entry.Path, decoy.ErrConflict)
		}
		if snapshot.hosts[host] == nil {
			snapshot.hosts[host] = make(map[string]*decoyRoute, len(site.Decoy.Entries))
		}
		template, ok := decoy.Builtin(entry.TemplateID)
		if !ok {
			return errors.New("decoy template unavailable")
		}
		snapshot.hosts[host][entry.Path] = &decoyRoute{
			mode: site.Decoy.Mode, entry: entry, template: template, contentLength: template.ContentLength(),
		}
	}
	return nil
}

func (snapshot *decoySnapshot) serve(writer http.ResponseWriter, request *http.Request, rc *core.RequestContext) bool {
	if len(request.URL.Path) > 256 || request.URL.RawPath != "" {
		return false
	}
	route := snapshot.hosts[rc.Host][request.URL.Path]
	if route == nil || route.conflict.Load() {
		return false
	}
	if snapshot.Occupied(route.entry.Path) {
		if route.mode == decoy.Active && !route.conflict.Swap(true) {
			snapshot.record(rc, route, "route_conflict", "endpoint inventory owns this path", 0)
		}
		return false
	}
	if route.conflict.Load() {
		return false
	}
	eligibleMethod := request.Method == http.MethodGet || request.Method == http.MethodHead
	bodyless := request.Body == nil || request.Body == http.NoBody
	noPayload := bodyless && request.ContentLength == 0 && len(request.TransferEncoding) == 0
	eligible := eligibleMethod && noPayload && !isUpgradeRequest(request)
	if route.mode == decoy.Observe {
		if eligible && snapshot.Budget.Allow(time.Now(), rc.Zone, rc.ClientIP) {
			snapshot.record(rc, route, "would_match", "observe-only decoy match", alertScore(request.Method))
		}
		return false
	}
	snapshot.respond(writer, request, rc, route, eligibleMethod, eligible)
	return true
}

func (snapshot *decoySnapshot) respond(writer http.ResponseWriter, request *http.Request, rc *core.RequestContext, route *decoyRoute, eligibleMethod, eligible bool) {
	controller := http.NewResponseController(writer)
	_ = controller.SetWriteDeadline(time.Now().Add(decoy.WriteTimeout))
	acquired := false
	defer func() {
		_ = controller.Flush()
		_ = controller.SetWriteDeadline(time.Time{})
		if acquired {
			snapshot.Budget.ReleaseWriter()
		}
	}()
	headers := writer.Header()
	headers.Set("Cache-Control", "no-store")
	headers.Set("X-Robots-Tag", "noindex, nofollow")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-YingShield-Request-ID", rc.ID)
	if !eligible {
		headers.Set("Connection", "close")
		_ = controller.SetReadDeadline(time.Now())
	}
	if !snapshot.Budget.Allow(time.Now(), rc.Zone, rc.ClientIP) || !snapshot.Budget.AcquireWriter() {
		headers.Set("Retry-After", "60")
		writer.WriteHeader(http.StatusTooManyRequests)
		return
	}
	acquired = true
	if !eligibleMethod {
		headers.Set("Allow", "GET, HEAD")
		writer.WriteHeader(http.StatusMethodNotAllowed)
		snapshot.record(rc, route, "method_not_allowed", "local decoy method not supported", 0)
		return
	}
	if !eligible {
		writer.WriteHeader(http.StatusBadRequest)
		snapshot.record(rc, route, "invalid_request", "local decoy requires a bodyless request without upgrade", 0)
		return
	}
	if snapshot.Inspect != nil {
		verdict := snapshot.Inspect(request.Context(), rc)
		switch verdict.Action {
		case core.ActionAllow, core.ActionLog:
		case core.ActionRateLimit:
			snapshot.record(rc, route, "not_presented", "local decoy stopped by existing rules", 0)
			writer.WriteHeader(http.StatusTooManyRequests)
			return
		default:
			snapshot.record(rc, route, "not_presented", "local decoy stopped by existing rules", 0)
			writer.WriteHeader(http.StatusForbidden)
			return
		}
	}
	template, contentLength := route.template, route.contentLength
	if request.Method == http.MethodGet && route.entry.Kind == decoy.CanaryKind {
		scope := decoy.Scope{Zone: rc.Zone, Host: rc.Host, Template: route.entry.TemplateID}
		if result, ok := snapshot.canaryTemplate(route, scope); ok {
			template, contentLength = result, result.ContentLength()
		} else {
			snapshot.record(rc, route, "canary_not_issued", "Canary issuance unavailable; static template selected", 0)
		}
	}
	headers.Set("Content-Type", "application/json")
	if request.Method != http.MethodHead || route.entry.Kind != decoy.CanaryKind {
		headers.Set("Content-Length", contentLength)
	}
	writer.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		if _, err := template.WriteTo(writer); err != nil {
			snapshot.record(rc, route, "not_presented", "local decoy response write failed", 0)
			return
		}
	}
	snapshot.record(rc, route, "presented", "local decoy response selected", alertScore(request.Method))
}

func alertScore(method string) int {
	if method == http.MethodGet {
		return decoy.MaxAlertScore
	}
	return 0
}

func (snapshot *decoySnapshot) record(rc *core.RequestContext, route *decoyRoute, rule, reason string, shadowScore int) {
	method := rc.Method
	if method != http.MethodGet && method != http.MethodHead {
		method = "OTHER"
	}
	snapshot.AddEvent(events.DecoyEvent{
		Event: events.Event{
			Time: rc.StartedAt, RequestID: rc.ID, Zone: rc.Zone, Host: rc.Host,
			Method: method, Path: route.entry.Path, Action: core.ActionLog,
			Module: "decoy", Rule: rule, Reason: reason,
		},
		Template: route.entry.TemplateID,
		Source:   snapshot.Budget.Source(rc.StartedAt, rc.Zone, rc.ClientIP), ShadowScore: shadowScore,
	})
}
