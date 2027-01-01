package panel

import (
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mc-yzy15/YingShield/internal/modpkg"
	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
)

type featureFixture struct {
	modules SignedModulesView
	decoys  DecoysView
	calls   int
	err     error
}

func (fixture *featureFixture) ModuleStatus() SignedModulesView { return fixture.modules }
func (fixture *featureFixture) DecoyStatus() DecoysView         { return fixture.decoys }
func (fixture *featureFixture) DecoyOverrides() bool            { return fixture.decoys.Overrides }
func (fixture *featureFixture) ImportModule(pack, policy io.Reader) error {
	fixture.calls++
	return fixture.err
}
func (fixture *featureFixture) ChangeModule(action, target string) error {
	fixture.calls++
	return fixture.err
}
func (fixture *featureFixture) ChangeDecoy(change DecoyChange) error {
	fixture.calls++
	return fixture.err
}

func featureRequest(h http.Handler, method, path string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://localhost"+path, body)
	request.RemoteAddr = "127.0.0.1:12345"
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, request)
	return recorder
}

func TestSecurityFeatureGuardsAndUnwired(t *testing.T) {
	fixture := &featureFixture{modules: SignedModulesView{Status: modstate.Status{Trust: modtrust.Unwired}, Writable: true}}
	h := New(Deps{AuthToken: "test-token", SignedModules: fixture, Decoys: fixture})
	auth := map[string]string{"Authorization": "Bearer test-token"}
	page := featureRequest(h, "GET", "/", nil, auth)
	body := page.Body.String()
	const meta = `name="yingshield-csrf" content="`
	_, rest, found := strings.Cut(body, meta)
	csrf, _, _ := strings.Cut(rest, `"`)
	if page.Code != http.StatusOK || !found || !strings.Contains(body, "信任锚未注入，外部模块拒绝") || strings.Contains(body, `data-feature-form="import"`) {
		t.Fatalf("unexpected unwired dashboard: %d, token found: %v", page.Code, found)
	}
	for _, path := range []string{"/api/modules/import", "/api/modules/change", "/api/decoys/change"} {
		for _, attempt := range []struct {
			name    string
			headers map[string]string
			status  int
		}{
			{"unauthenticated", nil, http.StatusUnauthorized},
			{"missing CSRF", auth, http.StatusForbidden},
			{"wrong CSRF", map[string]string{"Authorization": "Bearer test-token", "X-YingShield-CSRF": "wrong"}, http.StatusForbidden},
			{"cross-site origin", map[string]string{"Authorization": "Bearer test-token", "X-YingShield-CSRF": csrf, "Origin": "https://other.example"}, http.StatusForbidden},
		} {
			response := featureRequest(h, "POST", path, strings.NewReader(`{}`), attempt.headers)
			if response.Code != attempt.status {
				t.Errorf("%s %s: %d %s", path, attempt.name, response.Code, response.Body)
			}
		}
	}
	auth["X-YingShield-CSRF"] = csrf
	for _, path := range []string{"/api/modules/import", "/api/modules/change"} {
		response := featureRequest(h, "POST", path, nil, auth)
		if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "SIGNER_UNTRUSTED") {
			t.Errorf("%s: %d %s", path, response.Code, response.Body)
		}
	}
	for _, change := range []string{`{"action":"configure","mode":"active"}`, `{"action":"receiver","enabled":true}`, `{"action":"rotate"}`, `{"action":"revoke"}`} {
		response := featureRequest(h, "POST", "/api/decoys/change", strings.NewReader(change), auth)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "CONFIRMATION_REQUIRED") {
			t.Errorf("%s: %d %s", change, response.Code, response.Body)
		}
	}
	if fixture.calls != 0 {
		t.Fatal("unauthorized or unconfirmed requests reached a writer")
	}
}

func TestSecurityFeatureRenderingEscapesAndRedacts(t *testing.T) {
	const payload = `<img src=x onerror=alert(1)>`
	release := modstate.Release{ID: payload, Version: "1.0.0"}
	fixture := &featureFixture{modules: SignedModulesView{Status: modstate.Status{Trust: modtrust.Wired, Staged: []modstate.Release{release}}, Writable: true},
		decoys: DecoysView{Wired: true, Writable: true, Hosts: []DecoyHostView{{Host: "preview.example.com", Mode: "observe",
			Events: []Event{{Time: time.Now(), Reason: payload + " token=DO-NOT-DISPLAY", Path: "/?token=HIDE-ME", RuleID: payload}}}}}}
	h := New(Deps{SignedModules: fixture, Decoys: fixture})
	response := featureRequest(h, "GET", "/", nil, nil)
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Count(body, "&lt;img src=x onerror=alert(1)&gt;") < 3 || !strings.Contains(body, "最近命中事件") {
		t.Fatalf("module and event markup did not render safely: %d", response.Code)
	}
	for _, forbidden := range []string{payload, "DO-NOT-DISPLAY", "HIDE-ME"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("dashboard exposed %q", forbidden)
		}
	}
	fixture.err = &modtrust.Error{Code: modtrust.SignatureInvalid, Detail: payload}
	response = featureRequest(h, "POST", "/api/modules/change", strings.NewReader(`{"action":"activate","target":"test@1.0.0","confirmed":true}`),
		map[string]string{"X-YingShield-CSRF": csrfFromDashboard(t, h)})
	if !strings.Contains(response.Body.String(), "SIGNATURE_INVALID") || strings.Contains(response.Body.String(), "alert(1)") {
		t.Fatalf("unfiltered module error: %s", response.Body)
	}
}

type uploadFiller struct{}

func (uploadFiller) Read(buffer []byte) (int, error) { clear(buffer); return len(buffer), nil }

func TestModuleUploadRejectsStreamedOversizeParts(t *testing.T) {
	fixture := &featureFixture{modules: SignedModulesView{Status: modstate.Status{Trust: modtrust.Wired}, Writable: true}}
	h := New(Deps{SignedModules: fixture})
	csrf := csrfFromDashboard(t, h)
	for name, limit := range map[string]int64{"package": modpkg.MaxCompressed, "policy": modstate.MaxPolicyFile} {
		t.Run(name, func(t *testing.T) {
			reader, writer := io.Pipe()
			defer reader.Close()
			multipartWriter := multipart.NewWriter(writer)
			go func() {
				defer writer.Close()
				part, err := multipartWriter.CreateFormFile(name, "input.ysmod")
				if err == nil {
					_, _ = io.CopyN(part, uploadFiller{}, limit+1)
				}
				_ = multipartWriter.Close()
			}()
			response := featureRequest(h, "POST", "/api/modules/import", reader, map[string]string{
				"Content-Type": multipartWriter.FormDataContentType(), "X-YingShield-CSRF": csrf})
			if response.Code != http.StatusRequestEntityTooLarge || !strings.Contains(response.Body.String(), "PACKAGE_LIMIT_EXCEEDED") {
				t.Fatalf("upload status %d: %s", response.Code, response.Body)
			}
		})
	}
	if fixture.calls != 0 {
		t.Fatal("oversized upload reached importer")
	}
}
