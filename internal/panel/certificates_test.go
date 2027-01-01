package panel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeCertManager struct {
	snap     CertificateSnapshot
	obtained []string
	err      error
}

func (f *fakeCertManager) CertificateSnapshot() CertificateSnapshot { return f.snap }
func (f *fakeCertManager) Inventory() InventorySnapshot {
	return InventorySnapshot{Certificates: f.snap}
}
func (f *fakeCertManager) ObtainCertificate(host string) error {
	if f.err != nil {
		return f.err
	}
	f.obtained = append(f.obtained, host)
	return nil
}

func certPanelHandler(mgr *fakeCertManager) http.Handler {
	return New(Deps{
		Inventory: mgr,
		Config: &fakeConfig{snap: ConfigSnapshot{
			Configured: true, Zone: "example.com", MaxSites: MaxSites,
			Sites: []SiteView{{Host: "www.example.com", Upstream: "http://127.0.0.1:8080"}},
		}},
		Zone: "example.com",
	})
}

func postObtain(t *testing.T, h http.Handler, body, csrf string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/certificates/obtain", strings.NewReader(body))
	req.Host = "127.0.0.1:8081"
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-YingShield-CSRF", csrf)
	}
	h.ServeHTTP(rec, req)
	return rec
}

func TestCertificateObtainEndpoint(t *testing.T) {
	mgr := &fakeCertManager{snap: CertificateSnapshot{
		Configured:   true,
		Certificates: []CertificateView{},
		ACME: &ACMEStatus{
			Enabled: true, CA: "letsencrypt", Challenge: "http-01",
			Hosts: []ACMEHostStatus{{Host: "www.example.com", State: "idle"}},
		},
	}}
	h := certPanelHandler(mgr)
	token := csrfFromDashboard(t, h)

	if rec := postObtain(t, h, `{"host":"www.example.com"}`, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("no csrf = %d, want 403", rec.Code)
	}
	if rec := postObtain(t, h, `{"host":"evil.example.net"}`, token); rec.Code != http.StatusBadRequest {
		t.Fatalf("foreign host = %d, want 400 (body %s)", rec.Code, rec.Body)
	}
	if len(mgr.obtained) != 0 {
		t.Fatalf("manager called for rejected requests: %v", mgr.obtained)
	}
	if rec := postObtain(t, h, `{"host":"www.example.com"}`, token); rec.Code != http.StatusAccepted {
		t.Fatalf("obtain = %d, want 202 (body %s)", rec.Code, rec.Body)
	}
	if len(mgr.obtained) != 1 || mgr.obtained[0] != "www.example.com" {
		t.Fatalf("obtained = %v", mgr.obtained)
	}

	mgr.err = errors.New("issuance already in progress")
	if rec := postObtain(t, h, `{"host":"www.example.com"}`, token); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate obtain = %d, want 409", rec.Code)
	}
}

func TestCertificateObtainNotWired(t *testing.T) {
	h := New(Deps{Zone: "example.com"})
	token := csrfFromDashboard(t, h)
	if rec := postObtain(t, h, `{"host":"www.example.com"}`, token); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("not wired = %d, want 503", rec.Code)
	}
}

func TestCertificateSnapshotSanitizesACME(t *testing.T) {
	mgr := &fakeCertManager{snap: CertificateSnapshot{
		Configured: true,
		Certificates: []CertificateView{{
			Domains: []string{"WWW.Example.com"}, Issuer: "Test CA",
			NotAfter: time.Now().Add(60 * 24 * time.Hour), Source: "acme:letsencrypt",
		}},
		ACME: &ACMEStatus{
			Enabled: true, CA: "letsencrypt", Challenge: "http-01",
			Hosts: []ACMEHostStatus{{
				Host: "www.example.com", State: "error",
				LastError: "dial ca failed: password=supersecret",
			}},
		},
	}}
	h := &handler{deps: Deps{Inventory: mgr}}
	snap := h.certificateSnapshot()
	if !snap.Configured || snap.ACME == nil || !snap.ACME.CanObtain {
		t.Fatalf("snapshot = %+v, want configured with can_obtain derived from wiring", snap)
	}
	if strings.Contains(snap.ACME.Hosts[0].LastError, "supersecret") {
		t.Fatalf("last error not redacted: %q", snap.ACME.Hosts[0].LastError)
	}
	if snap.Certificates[0].Status != "valid" {
		t.Fatalf("cert status = %q, want valid", snap.Certificates[0].Status)
	}
}
