package panel

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// JSON API handlers beyond stats/events: coarse configuration read
// and apply, endpoint inventory, and event search filters.
//
// Configuration changes are the panel's only state-changing route.
// They sit behind the same guard as everything else (token auth
// when configured, loopback-only otherwise) plus three checks that
// hold even in loopback no-token mode, where a malicious website in
// the operator's browser is the realistic attacker:
//
//   - a per-process CSRF token embedded in the dashboard, required
//     as the X-YingShield-CSRF header (cross-site code cannot read
//     it, and a custom header forces a CORS preflight that fails);
//   - Sec-Fetch-Site must not be cross-site (enforced in guard);
//   - an Origin header, when present, must match the Host.
//
// The patch shape only contains Community Edition coarse presets;
// unknown fields are rejected, enum values are allowlisted here,
// and the ConfigStore contract requires running the existing
// internal/config validation on the merged config before
// persisting. Over-limit creations are rejected individually;
// existing protection is never dropped to make room.

func (h *handler) apiConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"config": h.configSnapshot()})
}

func (h *handler) apiEndpoints(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.endpointSnapshot())
}

func (h *handler) apiCertificates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.certificateSnapshot())
}

// apiCertificateObtain triggers ACME issuance/renewal for one
// configured protected hostname. It is state-changing, so it sits
// behind the same CSRF + origin checks as POST /api/config, and
// the hostname must be a configured site — the panel cannot be
// used to ask a CA for certificates for arbitrary domains (the
// manager's allowlist re-checks this independently). Issuance runs
// asynchronously; progress and failures show in the snapshot.
func (h *handler) apiCertificateObtain(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.deps.Certificates.(CertificateManager)
	if !ok || manager == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "certificate issuance is not wired (enable acme in the config file)",
		})
		return
	}
	if h.csrfToken == "" || !h.csrfOK(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing or invalid CSRF token"})
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "content type must be application/json"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body unreadable"})
		return
	}
	var req struct {
		Host string `json:"host"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	host := strings.ToLower(strings.TrimSpace(req.Host))
	configured := false
	for _, site := range h.configSnapshot().Sites {
		if strings.EqualFold(site.Host, host) {
			configured = true
			break
		}
	}
	if !configured {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "host is not a configured protected site; certificates are only issued for configured hostnames",
		})
		return
	}
	if err := manager.ObtainCertificate(host); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": cleanRedacted(err.Error(), 512)})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"host":    host,
		"message": "issuance started; watch the certificate list for the result",
	})
}

const maxConfigPatchBytes = 64 << 10

func (h *handler) exportEvents(w http.ResponseWriter, r *http.Request) {
	const maxExportEvents = 5000
	limit := maxExportEvents
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxExportEvents {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 5000"})
			return
		}
		limit = parsed
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="yingshield-decisions.jsonl"`)
	encoder := json.NewEncoder(w)
	records := h.events(limit)
	for index := len(records) - 1; index >= 0; index-- {
		if err := encoder.Encode(records[index]); err != nil {
			return
		}
	}
}

func (h *handler) apiConfigApply(w http.ResponseWriter, r *http.Request) {
	if h.deps.Config == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "configuration store not wired; panel is read-only",
		})
		return
	}
	if !h.allowConfigWrite(w, r) {
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "content type must be application/json"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxConfigPatchBytes+1))
	if err != nil || len(body) > maxConfigPatchBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body too large"})
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	var patch ConfigPatch
	if err := dec.Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid configuration patch: " + err.Error()})
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unexpected data after configuration patch"})
		return
	}
	if err := validatePatch(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	result, err := h.deps.Config.ApplyConfig(patch)
	writeConfigResult(w, result, err)
}

func (h *handler) apiConfigReload(w http.ResponseWriter, r *http.Request) {
	if !h.allowConfigWrite(w, r) {
		return
	}
	result, err := h.deps.ReloadConfig()
	writeConfigResult(w, result, err)
}

func (h *handler) allowConfigWrite(w http.ResponseWriter, r *http.Request) bool {
	if h.csrfToken == "" || !h.csrfOK(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing or invalid CSRF token"})
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return false
		}
	}
	return true
}

func writeConfigResult(w http.ResponseWriter, result ConfigApplyResult, err error) {
	if err != nil {
		// The store's error is operator-facing (config validation
		// wording); clean it like any other displayed field.
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": cleanRedacted(err.Error(), 512)})
		return
	}
	result.Message = cleanRedacted(result.Message, 512)
	result.Config = sanitizeConfig(result.Config)
	writeJSON(w, http.StatusOK, result)
}

func (h *handler) csrfOK(r *http.Request) bool {
	presented := r.Header.Get("X-YingShield-CSRF")
	if presented == "" {
		return false
	}
	want := sha256.Sum256([]byte(h.csrfToken))
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

// validatePatch allowlists the coarse Community Edition presets.
// Fine-grained values are not merely hidden in the UI; they cannot
// be expressed in a patch at all.
func validatePatch(p *ConfigPatch) error {
	oneOf := func(name string, v *string, allowed ...string) error {
		if v == nil {
			return nil
		}
		*v = strings.ToLower(strings.TrimSpace(*v))
		for _, a := range allowed {
			if *v == a {
				return nil
			}
		}
		return fmt.Errorf("invalid %s %q (want one of %s)", name, *v, strings.Join(allowed, ", "))
	}
	if err := oneOf("level", p.Level, "low", "medium", "high", "under_attack"); err != nil {
		return err
	}
	if err := oneOf("ruleset", p.Ruleset, "filtered", "off"); err != nil {
		return err
	}
	if err := oneOf("ai_mode", p.AIMode, "off", "local", "cloud"); err != nil {
		return err
	}
	if err := oneOf("ai_model_tier", p.AIModelTier, "classifier", "small-llm"); err != nil {
		return err
	}
	if err := oneOf("unknown_api_policy", p.UnknownAPIPolicy, "challenge", "score", "block"); err != nil {
		return err
	}
	if p.Zone != nil {
		*p.Zone = strings.ToLower(strings.TrimSpace(*p.Zone))
		if strings.Contains(*p.Zone, "*") {
			return fmt.Errorf("wildcard zone requires a commercial edition")
		}
		if len(*p.Zone) > 255 {
			return fmt.Errorf("zone name too long")
		}
	}
	if p.Sites != nil {
		if len(*p.Sites) > MaxSites {
			// Over-limit creation is rejected as a whole patch;
			// the existing sites keep working untouched.
			return fmt.Errorf("community edition allows at most %d hostnames; the new site was not added and existing sites are unchanged (more hostnames require a commercial edition)", MaxSites)
		}
		for i, s := range *p.Sites {
			host := strings.ToLower(strings.TrimSpace(s.Host))
			upstream := strings.TrimSpace(s.Upstream)
			if strings.Contains(host, "*") {
				return fmt.Errorf("wildcard site %q requires a commercial edition", host)
			}
			if host == "" || len(host) > 255 {
				return fmt.Errorf("site %d: invalid host", i+1)
			}
			if upstream == "" || len(upstream) > 512 {
				return fmt.Errorf("site %d: invalid upstream", i+1)
			}
			(*p.Sites)[i] = SiteView{Host: host, Upstream: upstream}
		}
	}
	if p.BodyInspectLimitKB != nil && (*p.BodyInspectLimitKB < 1 || *p.BodyInspectLimitKB > 1024) {
		return fmt.Errorf("body_inspect_limit_kb out of range (want 1-1024)")
	}
	if p.TrustedProxyHops != nil && (*p.TrustedProxyHops < 0 || *p.TrustedProxyHops > 10) {
		return fmt.Errorf("trusted_proxy_hops out of range (want 0-10)")
	}
	return nil
}

// filterEvents applies the log-search filters over the fetched
// sample. Search scope is the sample the provider returned (the
// panel labels it); a persistent store can implement the same
// filters server-side later without changing the API shape.
func filterEvents(events []Event, q url.Values) []Event {
	needle := strings.ToLower(strings.TrimSpace(q.Get("q")))
	action := strings.ToLower(strings.TrimSpace(q.Get("action")))
	module := strings.ToLower(strings.TrimSpace(q.Get("module")))
	host := strings.ToLower(strings.TrimSpace(q.Get("host")))
	ip := strings.TrimSpace(q.Get("ip"))
	if needle == "" && action == "" && module == "" && host == "" && ip == "" {
		return events
	}
	out := make([]Event, 0, len(events))
	for _, e := range events {
		if action != "" && !strings.EqualFold(e.Action, action) {
			continue
		}
		if module != "" && !strings.Contains(strings.ToLower(e.Module), module) {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(e.Host), host) {
			continue
		}
		if ip != "" && !strings.Contains(e.ClientIP, ip) {
			continue
		}
		if needle != "" {
			hay := strings.ToLower(strings.Join([]string{
				e.Host, e.ClientIP, e.Method, e.Path, e.Action,
				e.Module, e.RuleID, e.Reason,
			}, " "))
			if !strings.Contains(hay, needle) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// parseLimit reads the shared ?limit= parameter (default 50, max
// 200). It writes the error response itself when invalid.
func parseLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "limit must be a non-negative integer",
			})
			return 0, false
		}
		limit = n
	}
	if limit > 200 {
		limit = 200
	}
	return limit, true
}

// apiMigrateNginxPreview parses an existing nginx configuration on
// the host and returns the one-click migration preview: accepted
// and rejected sites, supported/unsupported directives with
// reasons, certificate checks and quota rejections. It is
// read-only (nothing is written or applied) but still sits behind
// CSRF + origin checks because it reads host filesystem paths the
// operator names; include reads are confined to the import root by
// the migration parser.
func (h *handler) apiMigrateNginxPreview(w http.ResponseWriter, r *http.Request) {
	if h.deps.MigrationPreview == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "nginx migration preview is not wired"})
		return
	}
	if h.csrfToken == "" || !h.csrfOK(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing or invalid CSRF token"})
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
	}
	var req struct {
		Path string `json:"path"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path to nginx.conf is required"})
		return
	}
	report, err := h.deps.MigrationPreview(strings.TrimSpace(req.Path))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": cleanRedacted(err.Error(), 512)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": report})
}
