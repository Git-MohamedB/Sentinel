package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// Registry holds lock-free atomic counters exported to Prometheus.
type Registry struct {
	BansApplied       atomic.Uint64
	BansRejected      atomic.Uint64
	EnforcementErrors atomic.Uint64
	ActiveBans        atomic.Int64
	LastSyncUnix      atomic.Int64
}

// NewRegistry initializes a metrics Registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Handler returns an HTTP handler exposing /metrics and /healthz endpoints.
func (r *Registry) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprintf(w,
			"# HELP sentinel_firewall_bans_applied_total Total valid IP bans enforced.\n"+
				"# TYPE sentinel_firewall_bans_applied_total counter\n"+
				"sentinel_firewall_bans_applied_total %d\n"+
				"# HELP sentinel_firewall_bans_rejected_total Total invalid or unsafe entries skipped.\n"+
				"# TYPE sentinel_firewall_bans_rejected_total counter\n"+
				"sentinel_firewall_bans_rejected_total %d\n"+
				"# HELP sentinel_firewall_enforcement_errors_total Total enforcement command errors.\n"+
				"# TYPE sentinel_firewall_enforcement_errors_total counter\n"+
				"sentinel_firewall_enforcement_errors_total %d\n"+
				"# HELP sentinel_firewall_active_bans Number of unique bans tracked by the agent.\n"+
				"# TYPE sentinel_firewall_active_bans gauge\n"+
				"sentinel_firewall_active_bans %d\n"+
				"# HELP sentinel_firewall_last_sync_timestamp_seconds Unix timestamp of last ban file sync.\n"+
				"# TYPE sentinel_firewall_last_sync_timestamp_seconds gauge\n"+
				"sentinel_firewall_last_sync_timestamp_seconds %d\n",
			r.BansApplied.Load(),
			r.BansRejected.Load(),
			r.EnforcementErrors.Load(),
			r.ActiveBans.Load(),
			r.LastSyncUnix.Load(),
		)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
