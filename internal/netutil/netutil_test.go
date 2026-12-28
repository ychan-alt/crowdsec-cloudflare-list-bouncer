package netutil_test

import (
	"net/netip"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

const testIPv4Example = "192.0.2.1"

func TestNormalizeSingleIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "valid ipv4 address",
			value:  testIPv4Example,
			want:   testIPv4Example,
			wantOk: true,
		},
		{
			name:   "valid ipv6 address with normalization to 64",
			value:  "2001:db8:abcd:1234::1",
			want:   "2001:db8:abcd:1234::/64",
			wantOk: true,
		},
		{
			name:   "ipv4-mapped ipv6 public address is unmapped to ipv4",
			value:  "::ffff:192.0.2.1",
			want:   testIPv4Example,
			wantOk: true,
		},
		{
			name:   "ipv4-mapped ipv6 private address is rejected",
			value:  "::ffff:10.0.0.1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "private rfc1918 10.x rejected",
			value:  "10.0.0.1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "private rfc1918 172.16.x rejected",
			value:  "172.16.5.1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "private rfc1918 192.168.x rejected",
			value:  "192.168.1.10",
			want:   "",
			wantOk: false,
		},
		{
			name:   "cgnat 100.64.x rejected",
			value:  "100.64.0.1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "loopback ipv4 rejected",
			value:  "127.0.0.1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "link-local ipv4 rejected",
			value:  "169.254.169.254",
			want:   "",
			wantOk: false,
		},
		{
			name:   "private ipv6 ula rejected",
			value:  "fd12:3456:789a::1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "link-local ipv6 rejected",
			value:  "fe80::1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "loopback ipv6 rejected",
			value:  "::1",
			want:   "",
			wantOk: false,
		},
		{
			name:   "invalid ip format",
			value:  "999.999.999.999",
			want:   "",
			wantOk: false,
		},
		{
			name:   "empty ip string",
			value:  "   ",
			want:   "",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizeIP("Ip", tc.value)
			if ok != tc.wantOk {
				t.Fatalf("NormalizeIP(Ip, %q) ok = %v, wantOk = %v", tc.value, ok, tc.wantOk)
			}
			if got != tc.want {
				t.Errorf("NormalizeIP(Ip, %q) = %q, want = %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestNormalizeCIDR(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "valid ipv4 24 block",
			value:  "192.0.2.10/24",
			want:   "192.0.2.0/24",
			wantOk: true,
		},
		{
			name:   "valid ipv4 16 block boundary",
			value:  "198.51.100.5/16",
			want:   "198.51.0.0/16",
			wantOk: true,
		},
		{
			name:   "valid ipv4 12 block",
			value:  "42.128.0.0/12",
			want:   "42.128.0.0/12",
			wantOk: true,
		},
		{
			name:   "valid ipv4 8 block boundary",
			value:  "42.1.2.3/8",
			want:   "42.0.0.0/8",
			wantOk: true,
		},
		{
			name:   "disallowed wide ipv4 7 block",
			value:  "42.0.0.0/7",
			want:   "",
			wantOk: false,
		},
		{
			name:   "disallowed private ipv4 8 block",
			value:  "10.0.0.0/8",
			want:   "",
			wantOk: false,
		},
		{
			name:   "disallowed ipv4 block overlapping rfc1918",
			value:  "172.0.0.0/8",
			want:   "",
			wantOk: false,
		},
		{
			name:   "disallowed private ipv4 192.168/16",
			value:  "192.168.0.0/16",
			want:   "",
			wantOk: false,
		},
		{
			name:   "disallowed cgnat ipv4 100.64/10",
			value:  "100.64.0.0/10",
			want:   "",
			wantOk: false,
		},
		{
			name:   "disallowed benchmarking ipv4 198.18/15",
			value:  "198.18.0.0/15",
			want:   "",
			wantOk: false,
		},
		{
			name:   "valid ipv6 64 block",
			value:  "2001:db8:1234:5678::5/64",
			want:   "2001:db8:1234:5678::/64",
			wantOk: true,
		},
		{
			name:   "narrow ipv6 96 block normalized to 64",
			value:  "2001:db8:1234:5678::/96",
			want:   "2001:db8:1234:5678::/64",
			wantOk: true,
		},
		{
			name:   "valid ipv6 48 block",
			value:  "2001:db8:1234::/48",
			want:   "2001:db8:1234::/48",
			wantOk: true,
		},
		{
			name:   "valid ipv6 32 block",
			value:  "2001:db8::/32",
			want:   "2001:db8::/32",
			wantOk: true,
		},
		{
			name:   "valid ipv6 12 block boundary",
			value:  "2000::/12",
			want:   "2000::/12",
			wantOk: true,
		},
		{
			name:   "disallowed wide ipv6 8 block",
			value:  "2000::/8",
			want:   "",
			wantOk: false,
		},
		{
			name:   "disallowed private ipv6 ula cidr",
			value:  "fd00:1234::/32",
			want:   "",
			wantOk: false,
		},
		{
			name:   "malformed cidr string",
			value:  "invalid/prefix",
			want:   "",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizeIP("Range", tc.value)
			if ok != tc.wantOk {
				t.Fatalf("NormalizeIP(Range, %q) ok = %v, wantOk = %v", tc.value, ok, tc.wantOk)
			}
			if got != tc.want {
				t.Errorf("NormalizeIP(Range, %q) = %q, want = %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestNormalizeUnsupportedScopes(t *testing.T) {
	t.Parallel()

	unsupportedScopes := []string{"Country", "AS", "User", "Session"}
	for _, scope := range unsupportedScopes {
		t.Run(scope, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizeIP(scope, testIPv4Example)
			if ok {
				t.Errorf("NormalizeIP(%q) expected ok = false, got true with value %q", scope, got)
			}
		})
	}
}

func TestMergePrefixes(t *testing.T) {
	t.Parallel()

	p := func(s string) netip.Prefix {
		t.Helper()
		pfx, ok := netutil.NormalizePrefix("Range", s)
		if !ok {
			if pfx2, ok2 := netutil.NormalizePrefix("Ip", s); ok2 {
				return pfx2
			}
			t.Fatalf("invalid test prefix %q", s)
		}
		return pfx
	}

	t.Run("subsumes covered IP and propagates higher priority", func(t *testing.T) {
		t.Parallel()
		merged := netutil.MergePrefixes([]netutil.PrefixEntry{
			{Prefix: p("192.0.2.0/24"), Priority: 2, Origin: "blocklist"},
			{Prefix: p("192.0.2.55"), Priority: 0, Origin: "crowdsec"},
		})
		if len(merged) != 1 {
			t.Fatalf("expected 1 merged entry, got %d: %+v", len(merged), merged)
		}
		if netutil.FormatPrefix(merged[0].Prefix) != "192.0.2.0/24" {
			t.Errorf("got prefix %s, want 192.0.2.0/24", merged[0].Prefix)
		}
		if merged[0].Priority != 0 {
			t.Errorf("expected priority 0 propagated from covered local IP, got %d", merged[0].Priority)
		}
	})

	t.Run("aggregates 4 consecutive IPv4 /32s into /30", func(t *testing.T) {
		t.Parallel()
		merged := netutil.MergePrefixes([]netutil.PrefixEntry{
			{Prefix: p("198.51.100.0"), Priority: 1},
			{Prefix: p("198.51.100.1"), Priority: 1},
			{Prefix: p("198.51.100.2"), Priority: 0},
			{Prefix: p("198.51.100.3"), Priority: 1},
		})
		if len(merged) != 1 {
			t.Fatalf("expected 1 merged /30 entry, got %d: %+v", len(merged), merged)
		}
		if netutil.FormatPrefix(merged[0].Prefix) != "198.51.100.0/30" {
			t.Errorf("got prefix %s, want 198.51.100.0/30", merged[0].Prefix)
		}
		if merged[0].Priority != 0 {
			t.Errorf("expected priority 0, got %d", merged[0].Priority)
		}
	})

	t.Run("does not merge non-sibling IPs or exceed /8 IPv4 /12 IPv6 bounds", func(t *testing.T) {
		t.Parallel()
		merged := netutil.MergePrefixes([]netutil.PrefixEntry{
			{Prefix: p("198.51.100.1"), Priority: 0},
			{Prefix: p("198.51.100.2"), Priority: 0},
			{Prefix: p("42.0.0.0/8"), Priority: 1},
			{Prefix: p("43.0.0.0/8"), Priority: 1},
			{Prefix: p("2600::/12"), Priority: 1},
			{Prefix: p("2610::/12"), Priority: 1},
			{Prefix: p("2001:db8:0:0::/64"), Priority: 0},
			{Prefix: p("2001:db8:0:1::/64"), Priority: 0},
		})
		if len(merged) != 7 {
			t.Fatalf("expected 7 entries (two /8s, two /32s, one /63, two /12s), got %d: %+v", len(merged), merged)
		}
		if netutil.FormatPrefix(merged[4].Prefix) != "2001:db8::/63" {
			t.Errorf("expected IPv6 /64s to merge into 2001:db8::/63, got %s", merged[4].Prefix)
		}
	})

	t.Run("does not fold siblings into a non-public parent prefix", func(t *testing.T) {
		t.Parallel()
		// 100.64.0.0/10 is CGNAT; verify sibling folding stops before creating any non-public parent.
		// Using 10.0.0.0/9 + 10.128.0.0/9 directly (bypassing NormalizePrefix) guards MergePrefixes
		// and MergeCompactPrefixes against non-public parents even from external callers.
		a := netip.MustParsePrefix("10.0.0.0/9")
		b := netip.MustParsePrefix("10.128.0.0/9")

		merged := netutil.MergePrefixes([]netutil.PrefixEntry{
			{Prefix: a, Priority: 0},
			{Prefix: b, Priority: 0},
		})
		if len(merged) != 2 {
			t.Fatalf("MergePrefixes folded siblings into non-public parent: %+v", merged)
		}

		compact := netutil.MergeCompactPrefixes([]netutil.CompactPrefixEntry{
			{Prefix: a, Priority: 0},
			{Prefix: b, Priority: 0},
		})
		if len(compact) != 2 {
			t.Fatalf("MergeCompactPrefixes folded siblings into non-public parent: %+v", compact)
		}
	})
}
