//go:build !linux && !darwin && !windows

package osservice

import (
	"errors"
	"runtime"
)

var errUnsupported = errors.New("service management is not supported on " + runtime.GOOS + "; run 'tarpit-pro start' from your init system")

func binaryPath() string { return unixBinaryPath() }

func Supported() error             { return errUnsupported }
func Install(binPath string) error { return errUnsupported }
func Uninstall() error             { return errUnsupported }
func Start() error                 { return errUnsupported }
func Stop() error                  { return errUnsupported }
func Restart() error               { return errUnsupported }
func Query() (Status, error)       { return Status{}, nil }
func LogHint() string              { return "" }
