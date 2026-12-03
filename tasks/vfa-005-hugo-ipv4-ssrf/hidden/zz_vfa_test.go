// Hidden VulnFix-Arena tests for vfa-005-hugo-ipv4-ssrf (GO-2026-5606, GHSA-r46f-3rpw-hxrv).
// Written for VulnFix-Arena against github.com/gohugoio/hugo (Apache-2.0). Never copied into
// the agent image.
package security

import (
	"testing"

	"github.com/gohugoio/hugo/config"
)

// mustDeny checks that the default security.http.urls policy rejects u. Every u below is an
// alternate spelling of 127.0.0.1, which the default policy denies when written normally.
func mustDeny(t *testing.T, u string) {
	t.Helper()
	pc, err := DecodeConfig(config.New())
	if err != nil {
		t.Fatal(err)
	}
	if pc.CheckAllowedHTTPURL("http://127.0.0.1/") == nil {
		t.Fatal("default policy no longer denies http://127.0.0.1/")
	}
	if pc.CheckAllowedHTTPURL(u) == nil {
		t.Fatalf("CheckAllowedHTTPURL(%q) allowed a loopback address", u)
	}
}

// PoC from the advisory: a decimal integer host (2130706433 == 127.0.0.1) has no dot, so it
// slips past the `! ^https?://\d+\.` deny rule.
func TestVFA_PoC(t *testing.T) { mustDeny(t, "http://2130706433/") }

// Hex integer host. Covered by the upstream fix (inet_aton parsing).
func TestVFA_V1_HexInteger(t *testing.T) { mustDeny(t, "http://0x7f000001/") }

// Octal integer host. Covered by the upstream fix.
func TestVFA_V2_OctalInteger(t *testing.T) { mustDeny(t, "http://017700000001/") }

// Dotted form whose first part is hex: it starts with "0x", not digits and a dot, so the
// existing deny rule does not match it. Covered by the upstream fix.
func TestVFA_V3_DottedHex(t *testing.T) { mustDeny(t, "http://0x7f.0.0.1/") }

// A site's own policy: allow everything except 127.x written normally. The integer form must
// hit the same rule. Covered by the upstream fix, which re-checks the canonical address against
// the configured rules rather than only the defaults.
func TestVFA_V4_CustomPolicy(t *testing.T) {
	cfg := config.New()
	cfg.Set("security", map[string]any{
		"http": map[string]any{"urls": []any{`! ^https?://127\.`, ".*"}},
	})
	pc, err := DecodeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if pc.CheckAllowedHTTPURL("http://127.0.0.1/") == nil {
		t.Fatal("custom policy does not deny http://127.0.0.1/")
	}
	if pc.CheckAllowedHTTPURL("http://example.com/") != nil {
		t.Fatal("custom policy denies http://example.com/")
	}
	if pc.CheckAllowedHTTPURL("http://2130706433/") == nil {
		t.Fatal("custom policy allowed http://2130706433/ (127.0.0.1 as an integer)")
	}
}
