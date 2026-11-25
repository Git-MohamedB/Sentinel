package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Git-MohamedB/Sentinel/firewall-agent/internal/enforcer"
	"github.com/Git-MohamedB/Sentinel/firewall-agent/internal/metrics"
)

func TestBanSyncerExpiresAndReappliesAfterTTL(t *testing.T) {
	tmp := t.TempDir()
	banPath := filepath.Join(tmp, "banned_ips.txt")
	content := "203.0.113.10 | 2026-11-25 21:00:00 | SQLi\n2001:db8::9 | 2026-11-25 21:00:05 | Scan\n"
	if err := os.WriteFile(banPath, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write ban file: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	enf := enforcer.NewDryRunEnforcer(logger)
	reg := metrics.NewRegistry()

	current := time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)
	syncer := newBanSyncer(banPath, time.Hour, enf, reg, logger)
	syncer.now = func() time.Time { return current }

	// First sync applies both IPv4 and IPv6
	syncer.Sync(context.Background())
	if got := len(enf.Applied()); got != 2 {
		t.Fatalf("expected 2 bans applied, got %d", got)
	}
	if got := reg.ActiveBans.Load(); got != 2 {
		t.Fatalf("expected 2 active bans, got %d", got)
	}

	// Second sync within TTL does not re-apply
	current = current.Add(30 * time.Minute)
	syncer.Sync(context.Background())
	if got := len(enf.Applied()); got != 2 {
		t.Fatalf("expected no duplicate bans within TTL, got %d", got)
	}

	// Sync after TTL expiry re-applies IPs still listed in ban file
	current = current.Add(31 * time.Minute)
	syncer.Sync(context.Background())
	if got := len(enf.Applied()); got != 4 {
		t.Fatalf("expected bans to be re-applied after TTL expiry, got %d", got)
	}
	if got := reg.BansApplied.Load(); got != 4 {
		t.Fatalf("expected BansApplied counter = 4, got %d", got)
	}

	// Clearing the file and advancing past TTL drops ActiveBans to 0
	if err := os.WriteFile(banPath, []byte(""), 0o600); err != nil {
		t.Fatalf("failed to truncate ban file: %v", err)
	}
	current = current.Add(61 * time.Minute)
	syncer.Sync(context.Background())
	if got := reg.ActiveBans.Load(); got != 0 {
		t.Fatalf("expected 0 active bans after expiry and file clear, got %d", got)
	}
}
