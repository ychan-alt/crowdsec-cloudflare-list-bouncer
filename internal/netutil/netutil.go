// Package netutil provides IP address and CIDR validation, masking, and normalization
// conforming to Cloudflare IP List API constraints.
package netutil

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	minIPv4PrefixBits = 8
	maxIPv4PrefixBits = 32
	minIPv6PrefixBits = 12
	maxIPv6PrefixBits = 128
	ipv6DefaultMask   = 64
)

var nonPublicPrefixes = []netip.Prefix{
	// IPv4 non-globally-routable ranges
	netip.MustParsePrefix("0.0.0.0/8"),      // "This network" / unspecified (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),     // Private-Use (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),  // Shared Address Space / CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),    // Loopback (RFC 1122)
	netip.MustParsePrefix("169.254.0.0/16"), // Link-Local (RFC 3927)
	netip.MustParsePrefix("172.16.0.0/12"),  // Private-Use (RFC 1918)
	netip.MustParsePrefix("192.168.0.0/16"), // Private-Use (RFC 1918)
	netip.MustParsePrefix("198.18.0.0/15"),  // Benchmarking (RFC 2544)
	netip.MustParsePrefix("224.0.0.0/4"),    // Multicast (RFC 5771)
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved / Broadcast (RFC 1112)

	// IPv6 non-globally-routable ranges
	netip.MustParsePrefix("::/128"),        // Unspecified (RFC 4291)
	netip.MustParsePrefix("::1/128"),       // Loopback (RFC 4291)
	netip.MustParsePrefix("::ffff:0:0/96"), // IPv4-mapped IPv6 (RFC 4291)
	netip.MustParsePrefix("100::/64"),      // Discard-Only (RFC 6666)
	netip.MustParsePrefix("fc00::/7"),      // Unique-Local / Private (RFC 4193)
	netip.MustParsePrefix("fe80::/10"),     // Link-Local Unicast (RFC 4291)
	netip.MustParsePrefix("ff00::/8"),      // Multicast (RFC 4291)
}

// PrefixEntry associates a normalized IP/CIDR prefix with priority and metadata
// for deduplication, subnet merging, and priority-based list capping.
type PrefixEntry struct {
	Prefix   netip.Prefix
	Comment  string
	Origin   string
	Scenario string
	Priority int
}

// NormalizeIP validates an incoming CrowdSec decision scope and value,
// converting single IPv6 addresses into standard /64 prefixes and canonicalizing CIDR representations.
func NormalizeIP(scope, value string) (string, bool) {
	prefix, ok := NormalizePrefix(scope, value)
	if !ok {
		return "", false
	}
	return FormatPrefix(prefix), true
}

// NormalizePrefix validates an incoming CrowdSec decision scope and value,
// returning the canonical masked netip.Prefix within Cloudflare IP List bounds.
func NormalizePrefix(scope, value string) (netip.Prefix, bool) {
	trimmedVal := strings.TrimSpace(value)
	if trimmedVal == "" {
		return netip.Prefix{}, false
	}

	if strings.EqualFold(scope, "Ip") {
		return normalizeSingleIPPrefix(trimmedVal)
	}

	if strings.EqualFold(scope, "Range") {
		return normalizeCIDRPrefix(trimmedVal)
	}

	return netip.Prefix{}, false
}

// FormatPrefix formats a canonical netip.Prefix for Cloudflare IP List API payloads,
// rendering single IPv4 /32 prefixes without the /32 suffix.
func FormatPrefix(p netip.Prefix) string {
	if p.Addr().Is4() && p.Bits() == maxIPv4PrefixBits {
		return p.Addr().String()
	}
	return p.String()
}

// MergePrefixes deduplicates overlapping prefixes and aggregates adjacent sibling
// subnets into parent CIDRs within Cloudflare's allowed prefix bounds (/8-/32 IPv4, /12-/64 IPv6).
func MergePrefixes(entries []PrefixEntry) []PrefixEntry {
	if len(entries) == 0 {
		return nil
	}

	var v4, v6 []PrefixEntry
	for _, e := range entries {
		p := e.Prefix.Masked()
		if !p.IsValid() {
			continue
		}
		e.Prefix = p
		if p.Addr().Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}

	mergedV4 := mergeFamily(v4, minIPv4PrefixBits)
	mergedV6 := mergeFamily(v6, minIPv6PrefixBits)

	out := make([]PrefixEntry, 0, len(mergedV4)+len(mergedV6))
	out = append(out, mergedV4...)
	out = append(out, mergedV6...)
	return out
}

func mergeFamily(entries []PrefixEntry, minBits int) []PrefixEntry {
	if len(entries) == 0 {
		return nil
	}

	slices.SortFunc(entries, func(a, b PrefixEntry) int {
		if cmp := a.Prefix.Addr().Compare(b.Prefix.Addr()); cmp != 0 {
			return cmp
		}
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return a.Prefix.Bits() - b.Prefix.Bits()
		}
		return a.Priority - b.Priority
	})

	filtered := deduplicateSubsumed(entries)
	return aggregateSiblings(filtered, minBits)
}

func deduplicateSubsumed(entries []PrefixEntry) []PrefixEntry {
	filtered := make([]PrefixEntry, 0, len(entries))
	for _, cur := range entries {
		if len(filtered) > 0 {
			last := &filtered[len(filtered)-1]
			if last.Prefix.Bits() <= cur.Prefix.Bits() && last.Prefix.Overlaps(cur.Prefix) {
				if cur.Priority < last.Priority {
					last.Priority = cur.Priority
					last.Comment = cur.Comment
					last.Origin = cur.Origin
					last.Scenario = cur.Scenario
				}
				continue
			}
		}
		filtered = append(filtered, cur)
	}
	return filtered
}

func aggregateSiblings(filtered []PrefixEntry, minBits int) []PrefixEntry {
	merged := make([]PrefixEntry, 0, len(filtered))
	for _, cur := range filtered {
		merged = append(merged, cur)
		for len(merged) >= 2 {
			b := merged[len(merged)-1]
			a := merged[len(merged)-2]
			if a.Prefix.Bits() != b.Prefix.Bits() || a.Prefix.Bits() <= minBits {
				break
			}
			parent := netip.PrefixFrom(a.Prefix.Addr(), a.Prefix.Bits()-1).Masked()
			if parent.Addr() != a.Prefix.Addr() || !parent.Contains(b.Prefix.Addr()) {
				break
			}
			winner := a
			if b.Priority < a.Priority {
				winner = b
			}
			winner.Prefix = parent
			merged[len(merged)-2] = winner
			merged = merged[:len(merged)-1]
		}
	}
	return merged
}

func normalizeSingleIPPrefix(val string) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(val)
	if err != nil {
		return netip.Prefix{}, false
	}

	addr = addr.Unmap()
	var prefix netip.Prefix
	if addr.Is4() {
		prefix = netip.PrefixFrom(addr, maxIPv4PrefixBits)
	} else {
		prefix = netip.PrefixFrom(addr, ipv6DefaultMask).Masked()
	}

	if isNonPublicPrefix(prefix) {
		return netip.Prefix{}, false
	}
	return prefix, true
}

func normalizeCIDRPrefix(val string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(val)
	if err != nil {
		return netip.Prefix{}, false
	}

	masked := prefix.Masked()
	bits := masked.Bits()

	if masked.Addr().Is4() {
		if bits < minIPv4PrefixBits || bits > maxIPv4PrefixBits || isNonPublicPrefix(masked) {
			return netip.Prefix{}, false
		}
		return masked, true
	}

	if bits < minIPv6PrefixBits || bits > maxIPv6PrefixBits {
		return netip.Prefix{}, false
	}
	if bits > ipv6DefaultMask {
		masked = netip.PrefixFrom(masked.Addr(), ipv6DefaultMask).Masked()
	}
	if isNonPublicPrefix(masked) {
		return netip.Prefix{}, false
	}
	return masked, true
}

func isNonPublicPrefix(p netip.Prefix) bool {
	return slices.ContainsFunc(nonPublicPrefixes, p.Overlaps)
}
