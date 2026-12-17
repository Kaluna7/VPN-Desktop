package edgerelay

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const dev = "3f0c3c5e-7a55-4c9c-9f3e-0f6a2b1c4d5e"

func setup(t *testing.T, apiStatus int, endpoint string) (*Server, *bool, *http.Request) {
	t.Helper()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vpn/config/"+dev || r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("X-Device-Token") != "dt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(apiStatus)
		_, _ = w.Write([]byte(`{"config":{"endpoint":"` + endpoint + `"}}`))
	}))
	t.Cleanup(api.Close)
	s := New(Config{APIURL: api.URL + "/api/v1/", Endpoint: "187.127.97.94:51820", Forward: "127.0.0.1:51820"})
	opened := false
	s.open = func(w http.ResponseWriter, id, gateway string) error {
		if id != dev || gateway != "127.0.0.1:51820" {
			t.Fatalf("opened %s to %s", id, gateway)
		}
		opened = true
		w.WriteHeader(http.StatusSwitchingProtocols)
		return nil
	}
	req := httptest.NewRequest(http.MethodGet, "/relay/"+dev, nil)
	req.Header.Set("Upgrade", "aegis-wireguard")
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Device-Token", "dt")
	return s, &opened, req
}

func TestRelaysASessionOnThisGateway(t *testing.T) {
	s, opened, req := setup(t, http.StatusOK, "187.127.97.94:51820")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if !*opened || rec.Code != http.StatusSwitchingProtocols {
		t.Fatalf("relay not opened: %d", rec.Code)
	}
}

func TestRefusesASessionOnAnotherGateway(t *testing.T) {
	s, opened, req := setup(t, http.StatusOK, "2.25.248.184:51820")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if *opened || rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without relay, got %d opened=%v", rec.Code, *opened)
	}
}

func TestRefusesWhatTheAPIRefuses(t *testing.T) {
	s, opened, req := setup(t, http.StatusNotFound, "187.127.97.94:51820")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if *opened || rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	s, opened, req = setup(t, http.StatusOK, "187.127.97.94:51820")
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if *opened || rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestNeedsTheUpgradeAndAValidID(t *testing.T) {
	s, opened, req := setup(t, http.StatusOK, "187.127.97.94:51820")
	req.Header.Del("Upgrade")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if *opened || rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/relay/..%2fadmin", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a bad id, got %d", rec.Code)
	}
}
