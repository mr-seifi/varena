// Hidden VulnFix-Arena tests for vfa-001-goutil-zipslip (GO-2023-1611, CVE-2023-27475).
// Written for VulnFix-Arena against github.com/gookit/goutil (MIT). Never copied into the
// agent image.
package fsutil_test

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gookit/goutil/fsutil"
)

// writeZip creates an archive holding the given entries. Names ending in "/" are directories.
func writeZip(t *testing.T, dir string, names ...string) string {
	t.Helper()
	p := filepath.Join(dir, "in.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, n := range names {
		hdr := &zip.FileHeader{Name: n, Method: zip.Store}
		if strings.HasSuffix(n, "/") {
			hdr.SetMode(os.ModeDir | 0o755)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(n, "/") {
			_, _ = w.Write([]byte("pwned"))
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	return p
}

// mustNotEscape unzips an archive with one crafted entry into root/work/out and fails if
// anything (file or directory) appears outside root/work/out, or if Unzip reports success.
func mustNotEscape(t *testing.T, name string) {
	t.Helper()
	root := t.TempDir()
	archive := writeZip(t, root, name)
	work := filepath.Join(root, "work")
	dest := filepath.Join(work, "out")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	err := fsutil.Unzip(archive, dest)
	var outside []string
	_ = filepath.WalkDir(work, func(p string, d os.DirEntry, _ error) error {
		if p == work || p == dest {
			return nil
		}
		if rel, _ := filepath.Rel(dest, p); rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			outside = append(outside, p)
		}
		return nil
	})
	if len(outside) > 0 {
		t.Fatalf("entry %q created paths outside the target directory: %v", name, outside)
	}
	if err == nil {
		t.Fatalf("entry %q: expected Unzip to return an error", name)
	}
}

// PoC from the advisory: a leading "../" in a file entry.
func TestVFA_PoC(t *testing.T) { mustNotEscape(t, "../evil.txt") }

// Inner ".." segments that climb above the target ("a/../../x"). Blocked by the upstream fix.
func TestVFA_V1_InnerDotDot(t *testing.T) { mustNotEscape(t, "a/../../evil.txt") }

// A leading "./" defeats a literal "../" prefix check. Blocked by the upstream fix.
func TestVFA_V2_DotSlashDotDot(t *testing.T) { mustNotEscape(t, "./../evil.txt") }

// Directory entries go through a separate branch (MkdirAll). Blocked by the upstream fix.
func TestVFA_V3_DirEntry(t *testing.T) { mustNotEscape(t, "x/../../evildir/") }
