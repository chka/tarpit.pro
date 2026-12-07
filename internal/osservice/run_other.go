//go:build !windows

package osservice

import (
	"context"
	"errors"
)

// IsWindowsService is always false off Windows: systemd and launchd run the
// agent as an ordinary foreground process.
func IsWindowsService() bool { return false }

func RunService(fn func(ctx context.Context) error) error {
	return errors.New("not a Windows service")
}
