package enforcer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestDryRunEnforcerApplyBan(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := NewDryRunEnforcer(logger)
	ip := netip.MustParseAddr("203.0.113.20")

	if err := e.ApplyBan(context.Background(), ip, 10*time.Minute); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := e.Applied()
	if len(got) != 1 || got[0] != ip {
		t.Fatalf("expected [%s], got %v", ip, got)
	}
}

func TestNftablesEnforcerValidation(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := NewNftablesEnforcer("sentinel; rm", "banned_v4", "banned_v6", nil, logger); err == nil {
		t.Fatal("expected error for unsafe table identifier")
	}
	if _, err := NewNftablesEnforcer("sentinel", "banned-v4!", "banned_v6", nil, logger); err == nil {
		t.Fatal("expected error for unsafe IPv4 set identifier")
	}
	if _, err := NewNftablesEnforcer("sentinel", "banned_v4", "banned-v6!", nil, logger); err == nil {
		t.Fatal("expected error for unsafe IPv6 set identifier")
	}
}

func TestNftablesEnforcerBuildsExactArgs(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var gotName string
	var gotArgs []string

	runner := func(_ context.Context, name string, args ...string) error {
		gotName = name
		gotArgs = args
		return nil
	}

	e, err := NewNftablesEnforcer("sentinel", "banned_v4", "banned_v6", runner, logger)
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}

	ip := netip.MustParseAddr("198.51.100.7")
	if err := e.ApplyBan(context.Background(), ip, 30*time.Minute); err != nil {
		t.Fatalf("unexpected apply error: %v", err)
	}

	wantArgs := []string{"add", "element", "inet", "sentinel", "banned_v4", "{ 198.51.100.7 timeout 1800s }"}
	if gotName != "nft" {
		t.Fatalf("expected binary nft, got %q", gotName)
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args mismatch: got %v, want %v", gotArgs, wantArgs)
	}

	ipv6 := netip.MustParseAddr("2001:db8::42")
	if err := e.ApplyBan(context.Background(), ipv6, 15*time.Minute); err != nil {
		t.Fatalf("unexpected IPv6 apply error: %v", err)
	}
	wantV6Args := []string{"add", "element", "inet", "sentinel", "banned_v6", "{ 2001:db8::42 timeout 900s }"}
	if !reflect.DeepEqual(gotArgs, wantV6Args) {
		t.Fatalf("IPv6 args mismatch: got %v, want %v", gotArgs, wantV6Args)
	}
}

func TestNftablesEnforcerRejectsIPv6WhenUnconfigured(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := func(_ context.Context, _ string, _ ...string) error {
		return nil
	}
	e, err := NewNftablesEnforcer("sentinel", "banned_v4", "", runner, logger)
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}
	if err := e.ApplyBan(context.Background(), netip.MustParseAddr("2001:db8::1"), time.Minute); err == nil {
		t.Fatal("expected error when IPv6 set is not configured")
	}
}

func TestNftablesEnforcerPropagatesRunnerError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := func(_ context.Context, _ string, _ ...string) error {
		return errors.New("permission denied")
	}
	e, err := NewNftablesEnforcer("sentinel", "banned_v4", "banned_v6", runner, logger)
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}
	if err := e.ApplyBan(context.Background(), netip.MustParseAddr("203.0.113.99"), time.Minute); err == nil {
		t.Fatal("expected error when runner fails")
	}
}
