package enforcer

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"regexp"
	"sync"
	"time"
)

var validNftIdent = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Enforcer applies an IP ban with a bounded TTL.
type Enforcer interface {
	ApplyBan(ctx context.Context, ip netip.Addr, ttl time.Duration) error
}

// CommandRunner executes a system command without invoking a shell.
type CommandRunner func(ctx context.Context, name string, args ...string) error

// DryRunEnforcer records bans in memory and logs audit events without modifying kernel tables.
type DryRunEnforcer struct {
	logger  *slog.Logger
	mu      sync.Mutex
	applied []netip.Addr
}

// NewDryRunEnforcer creates a DryRunEnforcer using the provided structured logger.
func NewDryRunEnforcer(logger *slog.Logger) *DryRunEnforcer {
	if logger == nil {
		logger = slog.Default()
	}
	return &DryRunEnforcer{logger: logger}
}

// ApplyBan logs and records the ban in memory.
func (d *DryRunEnforcer) ApplyBan(_ context.Context, ip netip.Addr, ttl time.Duration) error {
	if !ip.IsValid() {
		return fmt.Errorf("invalid IP address")
	}
	if ttl < time.Second {
		return fmt.Errorf("ttl must be at least 1s")
	}

	d.mu.Lock()
	d.applied = append(d.applied, ip)
	d.mu.Unlock()

	d.logger.Info("dry-run ban applied",
		"event", "ban_enforced",
		"mode", "dry-run",
		"ip", ip.String(),
		"ttl_seconds", int(ttl.Seconds()),
	)
	return nil
}

// Applied returns a copy of all IPs recorded in dry-run mode.
func (d *DryRunEnforcer) Applied() []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]netip.Addr, len(d.applied))
	copy(out, d.applied)
	return out
}

// NftablesEnforcer inserts banned IP elements into a named inet nftables set.
type NftablesEnforcer struct {
	table  string
	set    string
	runner CommandRunner
	logger *slog.Logger
}

// NewNftablesEnforcer validates nftables identifiers and builds an enforcer.
func NewNftablesEnforcer(table, set string, runner CommandRunner, logger *slog.Logger) (*NftablesEnforcer, error) {
	if !validNftIdent.MatchString(table) {
		return nil, fmt.Errorf("invalid nftables table name: %q", table)
	}
	if !validNftIdent.MatchString(set) {
		return nil, fmt.Errorf("invalid nftables set name: %q", set)
	}
	if runner == nil {
		runner = defaultCommandRunner
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &NftablesEnforcer{
		table:  table,
		set:    set,
		runner: runner,
		logger: logger,
	}, nil
}

// ApplyBan executes "nft add element inet <table> <set> { <ip> timeout <ttl>s }" directly.
func (n *NftablesEnforcer) ApplyBan(ctx context.Context, ip netip.Addr, ttl time.Duration) error {
	if !ip.IsValid() || ip.Zone() != "" {
		return fmt.Errorf("invalid IP address: %v", ip)
	}
	seconds := int(ttl.Seconds())
	if seconds < 1 {
		return fmt.Errorf("ttl must be at least 1s")
	}

	elem := fmt.Sprintf("{ %s timeout %ds }", ip.String(), seconds)
	if err := n.runner(ctx, "nft", "add", "element", "inet", n.table, n.set, elem); err != nil {
		return fmt.Errorf("nftables add element failed for %s: %w", ip.String(), err)
	}

	n.logger.Info("nftables ban applied",
		"event", "ban_enforced",
		"mode", "nftables",
		"ip", ip.String(),
		"table", n.table,
		"set", n.set,
		"ttl_seconds", seconds,
	)
	return nil
}

func defaultCommandRunner(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}
