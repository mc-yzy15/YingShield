package panel

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/mc-yzy15/YingShield/internal/endpoint"
)

type ModelStatus struct {
	Ready       bool   `json:"ready"`
	Downloading bool   `json:"downloading"`
	Error       string `json:"error,omitempty"`
}

type ModelManager interface {
	ModelStatus() ModelStatus
	StartModelDownload() bool
}

func (h *handler) allowMutation(w http.ResponseWriter, r *http.Request) bool {
	if h.csrfToken == "" || !h.csrfOK(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing or invalid CSRF token"})
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(parsed.Host, r.Host) ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RequestURI() != "/" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return false
		}
	}
	return true
}

func (h *handler) apiOpenAPIImport(w http.ResponseWriter, r *http.Request) {
	if !h.allowMutation(w, r) {
		return
	}
	if h.deps.ImportOpenAPI == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "OpenAPI import is not wired"})
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "use application/json for the OpenAPI 3.x document"})
		return
	}
	if r.ContentLength > endpoint.MaxOpenAPIBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "OpenAPI document exceeds 16 MiB"})
		return
	}
	if !h.importMu.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "another OpenAPI import is in progress"})
		return
	}
	defer h.importMu.Unlock()
	body := http.MaxBytesReader(w, r.Body, endpoint.MaxOpenAPIBytes)
	defer body.Close()
	count, err := h.deps.ImportOpenAPI(body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "OpenAPI document exceeds 16 MiB"})
	case errors.Is(err, endpoint.ErrRegistryFull):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "endpoint inventory is full"})
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": cleanRedacted(err.Error(), 512)})
	default:
		writeJSON(w, http.StatusOK, map[string]int{"imported": count})
	}
}

func (h *handler) apiModelStatus(w http.ResponseWriter, _ *http.Request) {
	if h.deps.Models == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "model management is not wired for this tier"})
		return
	}
	status := h.deps.Models.ModelStatus()
	status.Error = cleanRedacted(status.Error, 512)
	writeJSON(w, http.StatusOK, status)
}

func (h *handler) apiModelDownload(w http.ResponseWriter, r *http.Request) {
	if !h.allowMutation(w, r) {
		return
	}
	if h.deps.Models == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "model management is not wired for this tier"})
		return
	}
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 0)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "model download does not accept a request body"})
		return
	}
	h.deps.Models.StartModelDownload()
	writeJSON(w, http.StatusAccepted, ModelStatus{Downloading: true})
}
