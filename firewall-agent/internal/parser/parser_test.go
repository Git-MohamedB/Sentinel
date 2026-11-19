package parser

import (
	"strings"
	"testing"
)

func TestParseBanReaderValidAndDeduplicated(t *testing.T) {
	input := strings.Join([]string{
		"# comment line",
		"",
		"203.0.113.10 | 2026-11-19 20:10:00 | SQLi",
		"203.0.113.10 | 2026-11-19 20:11:00 | duplicate",
		"2001:db8:0:0::1 | 2026-11-19 20:12:00 | scan",
	}, "\n")

	res, err := ParseBanReader(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Rejected != 0 {
		t.Fatalf("expected 0 rejected, got %d", res.Rejected)
	}
	if len(res.Addrs) != 2 {
		t.Fatalf("expected 2 unique addresses, got %d", len(res.Addrs))
	}
	if res.Addrs[0].String() != "203.0.113.10" {
		t.Fatalf("unexpected first IP: %s", res.Addrs[0])
	}
	if res.Addrs[1].String() != "2001:db8::1" {
		t.Fatalf("unexpected canonical IPv6: %s", res.Addrs[1])
	}
}

func TestParseBanReaderRejectsUnsafeAndInvalidEntries(t *testing.T) {
	input := strings.Join([]string{
		"127.0.0.1 | 2026-11-19 20:10:00 | loopback",
		"::1 | 2026-11-19 20:10:00 | ipv6 loopback",
		"0.0.0.0 | 2026-11-19 20:10:00 | unspecified",
		":: | 2026-11-19 20:10:00 | ipv6 unspecified",
		"192.0.2.1; rm -rf / | 2026-11-19 20:10:00 | injection",
		"fe80::1%eth0 | 2026-11-19 20:10:00 | zoned ipv6",
		"not-an-ip | 2026-11-19 20:10:00 | invalid",
		"198.51.100.42 | 2026-11-19 20:10:00 | valid",
	}, "\n")

	res, err := ParseBanReader(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Rejected != 7 {
		t.Fatalf("expected 7 rejected entries, got %d", res.Rejected)
	}
	if len(res.Addrs) != 1 || res.Addrs[0].String() != "198.51.100.42" {
		t.Fatalf("expected only 198.51.100.42, got %+v", res.Addrs)
	}
}
