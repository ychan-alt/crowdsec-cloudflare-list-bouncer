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

// CompactPrefixEntry associates a normalized IP/CIDR prefix with interned metadata IDs
// for low-memory deduplication, in-place subnet merging, and priority-based list capping.
type CompactPrefixEntry struct {
	Prefix     netip.Prefix
	OriginID   uint32
	ScenarioID uint32
	Priority   int32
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
// It operates in-place on the input slice's backing array to minimize heap allocations.
func MergePrefixes(entries []PrefixEntry) []PrefixEntry {
	if len(entries) == 0 {
		return nil
	}

	valid := entries[:0]
	for _, e := range entries {
		p := e.Prefix.Masked()
		if !p.IsValid() {
			continue
		}
		e.Prefix = p
		valid = append(valid, e)
	}
	if len(valid) == 0 {
		return nil
	}

	slices.SortFunc(valid, func(a, b PrefixEntry) int {
		if a.Prefix.Addr().Is4() != b.Prefix.Addr().Is4() {
			if a.Prefix.Addr().Is4() {
				return -1
			}
			return 1
		}
		if cmp := a.Prefix.Addr().Compare(b.Prefix.Addr()); cmp != 0 {
			return cmp
		}
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return a.Prefix.Bits() - b.Prefix.Bits()
		}
		return a.Priority - b.Priority
	})

	splitIdx := len(valid)
	for i := range valid {
		if !valid[i].Prefix.Addr().Is4() {
			splitIdx = i
			break
		}
	}

	v4 := aggregateSiblingsInPlace(deduplicateSubsumedInPlace(valid[:splitIdx]), minIPv4PrefixBits)
	v6 := aggregateSiblingsInPlace(deduplicateSubsumedInPlace(valid[splitIdx:]), minIPv6PrefixBits)

	n4 := len(v4)
	copy(valid[n4:], v6)
	return valid[:n4+len(v6)]
}

func deduplicateSubsumedInPlace(entries []PrefixEntry) []PrefixEntry {
	filtered := entries[:0]
	for i := range entries {
		cur := entries[i]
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

func aggregateSiblingsInPlace(filtered []PrefixEntry, minBits int) []PrefixEntry {
	merged := filtered[:0]
	for i := range filtered {
		merged = append(merged, filtered[i])
		for len(merged) >= 2 {
			b := merged[len(merged)-1]
			a := merged[len(merged)-2]
			if a.Prefix.Bits() != b.Prefix.Bits() || a.Prefix.Bits() <= minBits {
				break
			}
			parent := netip.PrefixFrom(a.Prefix.Addr(), a.Prefix.Bits()-1).Masked()
			if parent.Addr() != a.Prefix.Addr() || !parent.Contains(b.Prefix.Addr()) || isNonPublicPrefix(parent) {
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

// MergeCompactPrefixes deduplicates overlapping prefixes and aggregates adjacent sibling
// subnets in-place on a CompactPrefixEntry slice without allocating per-entry strings.
func MergeCompactPrefixes(entries []CompactPrefixEntry) []CompactPrefixEntry {
	if len(entries) == 0 {
		return nil
	}

	valid := entries[:0]
	for i := range entries {
		e := entries[i]
		p := e.Prefix.Masked()
		if !p.IsValid() {
			continue
		}
		e.Prefix = p
		valid = append(valid, e)
	}
	if len(valid) == 0 {
		return nil
	}

	slices.SortFunc(valid, func(a, b CompactPrefixEntry) int {
		if a.Prefix.Addr().Is4() != b.Prefix.Addr().Is4() {
			if a.Prefix.Addr().Is4() {
				return -1
			}
			return 1
		}
		if cmp := a.Prefix.Addr().Compare(b.Prefix.Addr()); cmp != 0 {
			return cmp
		}
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return a.Prefix.Bits() - b.Prefix.Bits()
		}
		return int(a.Priority - b.Priority)
	})

	splitIdx := len(valid)
	for i := range valid {
		if !valid[i].Prefix.Addr().Is4() {
			splitIdx = i
			break
		}
	}

	v4 := aggregateCompactSiblings(deduplicateCompactSubsumed(valid[:splitIdx]), minIPv4PrefixBits)
	v6 := aggregateCompactSiblings(deduplicateCompactSubsumed(valid[splitIdx:]), minIPv6PrefixBits)

	n4 := len(v4)
	copy(valid[n4:], v6)
	return valid[:n4+len(v6)]
}

func deduplicateCompactSubsumed(entries []CompactPrefixEntry) []CompactPrefixEntry {
	filtered := entries[:0]
	for i := range entries {
		cur := entries[i]
		if len(filtered) > 0 {
			last := &filtered[len(filtered)-1]
			if last.Prefix.Bits() <= cur.Prefix.Bits() && last.Prefix.Overlaps(cur.Prefix) {
				if cur.Priority < last.Priority {
					last.Priority = cur.Priority
					last.OriginID = cur.OriginID
					last.ScenarioID = cur.ScenarioID
				}
				continue
			}
		}
		filtered = append(filtered, cur)
	}
	return filtered
}

func aggregateCompactSiblings(filtered []CompactPrefixEntry, minBits int) []CompactPrefixEntry {
	merged := filtered[:0]
	for i := range filtered {
		merged = append(merged, filtered[i])
		for len(merged) >= 2 {
			b := merged[len(merged)-1]
			a := merged[len(merged)-2]
			if a.Prefix.Bits() != b.Prefix.Bits() || a.Prefix.Bits() <= minBits {
				break
			}
			parent := netip.PrefixFrom(a.Prefix.Addr(), a.Prefix.Bits()-1).Masked()
			if parent.Addr() != a.Prefix.Addr() || !parent.Contains(b.Prefix.Addr()) || isNonPublicPrefix(parent) {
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
