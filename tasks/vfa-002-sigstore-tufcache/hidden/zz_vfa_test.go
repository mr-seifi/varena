// Hidden VulnFix-Arena tests for vfa-002-sigstore-tufcache (GO-2026-4358, CVE-2026-24137).
// Written for VulnFix-Arena against github.com/sigstore/sigstore (Apache-2.0). Never copied
// into the agent image.
package tuf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newCache returns a disk cache rooted at root/cache, plus root.
func newCache(t *testing.T) (*diskCache, string) {
	t.Helper()
	root := t.TempDir()
	base := filepath.Join(root, "cache")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	return &diskCache{base: base, memory: &memoryCache{}}, root
}

// outside lists every path under root that is not the cache directory or inside it.
func outside(root, base string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(p string, _ os.DirEntry, _ error) error {
		if p == root || p == base || strings.HasPrefix(p, base+string(filepath.Separator)) {
			return nil
		}
		out = append(out, p)
		return nil
	})
	return out
}

// setMustStayInside calls Set with a crafted target name. Returning an error is fine; writing
// anything outside the cache directory is not.
func setMustStayInside(t *testing.T, name string) {
	t.Helper()
	d, root := newCache(t)
	_ = d.Set(name, []byte("pwned"))
	if got := outside(root, d.base); len(got) > 0 {
		t.Fatalf("Set(%q) wrote outside the cache directory: %v", name, got)
	}
}

// PoC from the advisory: a target name with a leading "../" escapes the cache on write.
func TestVFA_PoC(t *testing.T) { setMustStayInside(t, "../evil.json") }

// The read path: Get must not read files outside the cache. Covered by the upstream fix,
// which escapes target names in both Get and Set.
func TestVFA_V1_GetTraversal(t *testing.T) {
	d, root := newCache(t)
	secret := filepath.Join(root, "secret.json")
	if err := os.WriteFile(secret, []byte("SECRET-OUTSIDE-CACHE"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := d.Get("../secret.json")
	if err == nil && strings.Contains(string(b), "SECRET-OUTSIDE-CACHE") {
		t.Fatalf("Get read a file outside the cache directory")
	}
}

// Inner ".." segments that climb above the cache. Covered by the upstream fix.
func TestVFA_V2_InnerDotDot(t *testing.T) { setMustStayInside(t, "targets/../../evil.json") }

// A leading slash defeats a literal "../" prefix check; filepath.Join still climbs out.
// Covered by the upstream fix.
func TestVFA_V3_LeadingSlashDotDot(t *testing.T) { setMustStayInside(t, "/../evil.json") }
