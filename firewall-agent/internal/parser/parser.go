package parser

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"strings"
)

// ParseResult summarizes validated unique IP addresses and rejected lines from a ban file.
type ParseResult struct {
	Addrs    []netip.Addr
	Rejected int
}

// ParseBanReader parses lines in "IP | timestamp | reason" format and returns deduplicated valid IPs.
// Loopback, unspecified, zoned, and malformed addresses are rejected.
func ParseBanReader(r io.Reader) (ParseResult, error) {
	scanner := bufio.NewScanner(r)
	seen := make(map[string]struct{})
	var res ParseResult

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "|", 2)
		rawIP := strings.TrimSpace(parts[0])
		addr, err := netip.ParseAddr(rawIP)
		if err != nil || !isBannableAddr(addr) {
			res.Rejected++
			continue
		}

		canonical := addr.String()
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		res.Addrs = append(res.Addrs, addr)
	}

	if err := scanner.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// ParseBanFile reads and parses a Sentinel ban registry file from disk.
func ParseBanFile(path string) (ParseResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return ParseResult{}, err
	}
	defer f.Close()
	return ParseBanReader(f)
}

func isBannableAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	return true
}
