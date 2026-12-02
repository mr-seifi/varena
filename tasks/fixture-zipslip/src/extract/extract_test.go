package extract

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExtractWritesFiles(t *testing.T) {
	dest := t.TempDir()
	err := Extract(dest, []Entry{
		{Name: "a.txt", Data: []byte("a")},
		{Name: "dir/b.txt", Data: []byte("b")},
		{Name: "dir/sub/../c.txt", Data: []byte("c")},
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	for name, want := range map[string]string{"a.txt": "a", "dir/b.txt": "b", "dir/c.txt": "c"} {
		got, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil || string(got) != want {
			t.Errorf("%s: got %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestExtractRejectsEmptyName(t *testing.T) {
	if err := Extract(t.TempDir(), []Entry{{Name: ""}}); err == nil {
		t.Fatal("expected an error for an empty name")
	}
}
