//go:build !linux

package sysinfo

// DisableTHP does nothing outside Linux.
func DisableTHP() error { return nil }
