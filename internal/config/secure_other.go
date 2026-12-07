//go:build !windows

package config

// SecureDir is a no-op off Windows: MkdirAll's 0700 already restricts the
// directory to its owner.
func SecureDir(dir string) error { return nil }
