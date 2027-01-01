package modstate_test

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mc-yzy15/YingShield/internal/modstate"
	"github.com/mc-yzy15/YingShield/internal/modtrust"
	"github.com/mc-yzy15/YingShield/internal/panel"
	"github.com/mc-yzy15/YingShield/internal/statefile"
)

type panelModuleStore struct{ store modstate.Store }

func (bridge panelModuleStore) ModuleStatus() panel.SignedModulesView {
	loaded, err := bridge.store.Load()
	return panel.SignedModulesView{Status: loaded.Status, Running: loaded.Status.Active, Writable: true, Problem: panel.FeatureProblem(err)}
}

func (bridge panelModuleStore) ImportModule(pack, policy io.Reader) error {
	_, err := bridge.store.Import(pack, policy)
	return err
}

func (bridge panelModuleStore) ChangeModule(action, target string) error {
	switch action {
	case "activate":
		return bridge.store.Activate(target)
	case "rollback":
		return bridge.store.Rollback()
	case "remove":
		return bridge.store.Remove(target)
	default:
		return modtrust.Incompatible
	}
}

func TestSignedModulePanelPKILifecycle(t *testing.T) {
	fixture := newFixture(t)
	store := fixture.store
	lease, err := statefile.Acquire(store.Dir)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, lease.Close()) })
	store.PanelLease = lease
	h := panel.New(panel.Deps{SignedModules: panelModuleStore{store}})
	request := func(method, path, csrf, contentType string, body io.Reader) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://localhost"+path, body)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-YingShield-CSRF", csrf)
		recorder := httptest.NewRecorder()
		h.ServeHTTP(recorder, req)
		return recorder
	}
	page := request("GET", "/", "", "", nil)
	_, rest, ok := strings.Cut(page.Body.String(), `name="yingshield-csrf" content="`)
	if page.Code != http.StatusOK || !ok {
		t.Fatalf("could not render module page: %d", page.Code)
	}
	csrf, _, _ := strings.Cut(rest, `"`)
	first, old := fixture.pack(t, "test-module", 1, "")
	second, next := fixture.pack(t, "test-module", 2, "")
	policy := fixture.policy(t, 1, fixture.catalog("test-module", old))
	push := func(pack, policy []byte) {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, err := writer.CreateFormFile("package", "fixture.ysmod")
		requireOK(t, err)
		_, err = part.Write(pack)
		requireOK(t, err)
		if policy != nil {
			part, err := writer.CreateFormFile("policy", "policy.json")
			requireOK(t, err)
			_, err = part.Write(policy)
			requireOK(t, err)
		}
		requireOK(t, writer.Close())
		response := request("POST", "/api/modules/import", csrf, writer.FormDataContentType(), &body)
		if response.Code != http.StatusOK {
			t.Fatalf("import: %d %s", response.Code, response.Body)
		}
	}
	post := func(payload string, want int) {
		t.Helper()
		response := request("POST", "/api/modules/change", csrf, "application/json", strings.NewReader(payload))
		if response.Code != want {
			t.Fatalf("%s: %d %s", payload, response.Code, response.Body)
		}
	}
	push(first, policy)
	push(first, nil)
	loaded, err := store.Load()
	requireOK(t, err)
	if len(loaded.Status.Active) != 0 || len(loaded.Status.Staged) != 1 || loaded.Status.PolicySequence != 1 {
		t.Fatalf("unexpected import status: %+v", loaded.Status)
	}
	post(`{"action":"activate","target":"test-module@1.0.1","confirmed":true}`, http.StatusOK)
	push(second, fixture.policy(t, 2, fixture.catalog("test-module", old, next)))
	post(`{"action":"activate","target":"test-module@1.0.2"}`, http.StatusBadRequest)
	post(`{"action":"activate","target":"test-module@1.0.2","confirmed":true}`, http.StatusOK)
	loaded, err = store.Load()
	requireOK(t, err)
	if len(loaded.Status.Active) != 1 || loaded.Status.Active[0].Manifest != next.Manifest {
		t.Fatalf("unexpected active set: %+v", loaded.Status)
	}
	post(`{"action":"rollback","confirmed":true}`, http.StatusOK)
	loaded, err = store.Load()
	requireOK(t, err)
	if len(loaded.Status.Active) != 1 || loaded.Status.Active[0].Manifest != old.Manifest || loaded.Status.CanRollback || loaded.Status.Audit[0].Operation != "rollback" || loaded.Status.Audit[0].Actor != "panel: administrator credentials" {
		t.Fatalf("rollback not committed and audited: %+v", loaded.Status)
	}
	post(`{"action":"remove","target":"test-module","confirmed":true}`, http.StatusOK)
	loaded, err = store.Load()
	requireOK(t, err)
	if len(loaded.Status.Staged) != 0 {
		t.Fatalf("uninstall did not remove all releases: %+v", loaded.Status)
	}
	if lock, lockErr := statefile.Lock(store.Dir); lockErr == nil {
		lock.Close()
		t.Fatal("offline writer acquired the live lease")
	}
}
