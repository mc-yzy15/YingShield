package challenge

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrowserSignalsRequireScoredProof(t *testing.T) {
	secret := []byte("test-browser-signals-secret-32-bytes")
	const host = "example.com"
	const base = 4
	issued, _ := IssueForHost(secret, host, base, time.Minute)
	server := New(secret, base).HandlerForPolicy(base, true)
	request := httptest.NewRequest(http.MethodGet, "http://"+host, nil)
	page := httptest.NewRecorder()
	server.ServeHTTP(page, request)
	if !strings.Contains(page.Body.String(), "navigator.webdriver") || strings.Contains(page.Body.String(), "toDataURL") {
		t.Fatal("challenge must collect capabilities, not canvas data")
	}
	submit := func(nonce string, mask any) int {
		data, err := json.Marshal(map[string]any{"challenge": issued, "nonce": nonce, "signals": mask})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "http://"+host+"/?__yingshield_verify=1", strings.NewReader(string(data)))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		return response.Code
	}
	var weak, strong string
	for index := 0; weak == "" || strong == ""; index++ {
		nonce := fmt.Sprint(index)
		digest := sha256.Sum256([]byte(issued + ":15." + nonce))
		bits := LeadingZeroBits(digest[:])
		if bits >= base+2 {
			strong = nonce
		} else if bits >= base {
			weak = nonce
		}
	}
	for _, test := range []struct {
		nonce string
		mask  any
		code  int
	}{{strong, nil, 403}, {strong, 16, 403}, {weak, 15, 403}, {strong, 15, 204}, {strong, 15, 403}} {
		if got := submit(test.nonce, test.mask); got != test.code {
			t.Fatalf("submit(%q, %v) = %d, want %d", test.nonce, test.mask, got, test.code)
		}
	}
	page = httptest.NewRecorder()
	New(secret, base).HandlerForDifficulty(base).ServeHTTP(page, request)
	if strings.Contains(page.Body.String(), "navigator.webdriver") {
		t.Fatal("disabled policy collects browser signals")
	}
}
