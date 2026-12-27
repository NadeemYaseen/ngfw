package render

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Files reads and writes engine files (ADR-0158): LocalFiles while the agent runs as root, the
// privd client once it does not. Paths are the engines' absolute paths.
type Files interface {
	// Read returns a file's content; an error wrapping os.ErrNotExist when it is absent.
	Read(path string) ([]byte, error)
	// Write writes each file atomically, with its mode (0640 when 0) and group.
	Write(files []File) error
	// Remove deletes a file; an absent file is not an error.
	Remove(path string) error
	// Own gives each file its group (files written by an earlier version may lack it).
	Own(files []File) error
}

// LocalFiles writes below Root ("/" on the appliance, a directory in tests).
type LocalFiles struct{ Root string }

func (l LocalFiles) full(path string) string { return filepath.Join(l.Root, path) }

// Read implements Files.
func (l LocalFiles) Read(path string) ([]byte, error) { return os.ReadFile(l.full(path)) }

// Write implements Files.
func (l LocalFiles) Write(files []File) error { return writeFiles(l.Root, files) }

// Remove implements Files.
func (l LocalFiles) Remove(path string) error {
	if err := os.Remove(l.full(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// Own implements Files.
func (l LocalFiles) Own(files []File) error {
	for _, f := range files {
		setGroup(l.full(f.Path), f.Group)
	}
	return nil
}
