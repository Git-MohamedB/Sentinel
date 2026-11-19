package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsEndpointFormat(t *testing.T) {
	reg := NewRegistry()
	reg.BansApplied.Add(4)
	reg.BansRejected.Add(2)
	reg.EnforcementErrors.Add(1)
	reg.ActiveBans.Store(4)
	reg.LastSyncUnix.Store(1795300000)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"sentinel_firewall_bans_applied_total 4",
		"sentinel_firewall_bans_rejected_total 2",
		"sentinel_firewall_enforcement_errors_total 1",
		"sentinel_firewall_active_bans 4",
		"sentinel_firewall_last_sync_timestamp_seconds 1795300000",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, body)
		}
	}
}

func TestHealthzEndpoint(t *testing.T) {
	reg := NewRegistry()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("unexpected healthz response: code=%d body=%q", rec.Code, rec.Body.String())
	}
}
