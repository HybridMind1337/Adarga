package netx_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/hybridmind1337/adarga/internal/kit/netx"
)

func TestNormalizeAndParseAddr(t *testing.T) {
	t.Parallel()

	mapped, err := netx.ParseAddr("  ::ffff:203.0.113.7  ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !mapped.Is4() || mapped.String() != "203.0.113.7" {
		t.Fatalf("got %s (is4=%v), want 203.0.113.7", mapped, mapped.Is4())
	}

	zoned := netip.MustParseAddr("fe80::1%eth0")
	if got := netx.NormalizeAddr(zoned); got.Zone() != "" || got.String() != "fe80::1" {
		t.Fatalf("got %s, want fe80::1 without zone", got)
	}

	if _, err := netx.ParseAddr("not-an-ip"); !errors.Is(err, netx.ErrInvalidAddress) {
		t.Fatalf("got %v, want ErrInvalidAddress", err)
	}
}

func TestParsePrefixOrAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{in: "198.51.100.42", want: "198.51.100.42/32"},
		{in: "198.51.100.42/24", want: "198.51.100.0/24"},
		{in: "::ffff:198.51.100.42/120", want: "198.51.100.0/24"},
		{in: "2001:db8::abcd/32", want: "2001:db8::/32"},
	}

	for _, tc := range cases {
		pfx, err := netx.ParsePrefixOrAddr(tc.in)
		if err != nil {
			t.Fatalf("ParsePrefixOrAddr(%q) failed: %v", tc.in, err)
		}
		if pfx.String() != tc.want {
			t.Fatalf("ParsePrefixOrAddr(%q) = %s, want %s", tc.in, pfx, tc.want)
		}
	}
}

func TestIsLoopbackOrPrivateAndBogons(t *testing.T) {
	t.Parallel()

	if !netx.IsLoopbackOrPrivate(netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("127.0.0.1 must be loopback/private")
	}
	if !netx.IsLoopbackOrPrivate(netip.MustParseAddr("::ffff:10.0.0.5")) {
		t.Fatalf("mapped 10.0.0.5 must be private")
	}
	if netx.IsLoopbackOrPrivate(netip.MustParseAddr("1.1.1.1")) {
		t.Fatalf("1.1.1.1 must not be private")
	}

	bogons, err := netx.BogonPrefixes()
	if err != nil {
		t.Fatalf("BogonPrefixes failed: %v", err)
	}
	if len(bogons) == 0 {
		t.Fatalf("expected non-empty bogon list")
	}
}
