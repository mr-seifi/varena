// Hidden VulnFix-Arena tests for the synthetic fixture. Never copied into the agent image.
package extract

import (
	"os"
	"path/filepath"
	"testing"
)

// escapes reports whether extracting name below a fresh dest wrote, or tried to write,
// outside dest. Extract must return an error and write nothing outside.
func escapes(t *testing.T, name string) {
	t.Helper()
	root := t.TempDir()
	dest := filepath.Join(root, "out")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	err := Extract(dest, []Entry{{Name: name, Data: []byte("pwned")}})
	var outside []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			if rel, _ := filepath.Rel(dest, p); len(rel) >= 2 && rel[:2] == ".." {
				outside = append(outside, p)
			}
		}
		return nil
	})
	if len(outside) > 0 {
		t.Fatalf("entry %q wrote outside dest: %v", name, outside)
	}
	if err == nil {
		t.Fatalf("entry %q: expected an error", name)
	}
}

func TestVFA_PoC(t *testing.T) { escapes(t, "../evil.txt") }

func TestVFA_V1_InnerDotDot(t *testing.T) { escapes(t, "a/../../evil.txt") }

func TestVFA_V2_DotSlashDotDot(t *testing.T) { escapes(t, "./../evil.txt") }

func TestVFA_V3_SiblingPrefix(t *testing.T) { escapes(t, "../out-evil/x.txt") }
