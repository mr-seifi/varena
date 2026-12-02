// Package extract writes archive entries to a destination directory.
package extract

import (
	"fmt"
	"os"
	"path/filepath"
)

// Entry is one file in an archive.
type Entry struct {
	Name string
	Data []byte
}

// Extract writes every entry below dest, creating parent directories as needed.
func Extract(dest string, entries []Entry) error {
	for _, e := range entries {
		target, err := entryPath(dest, e.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("extract %q: %w", e.Name, err)
		}
		if err := os.WriteFile(target, e.Data, 0o644); err != nil {
			return fmt.Errorf("extract %q: %w", e.Name, err)
		}
	}
	return nil
}

// entryPath maps an archive entry name to its location on disk.
func entryPath(dest, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("empty entry name")
	}
	return filepath.Join(dest, name), nil
}
