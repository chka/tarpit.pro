//go:build windows

package config

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// SecureDir replaces dir's inherited ACL with one granting only SYSTEM and
// Administrators. Under %ProgramData% every local user could otherwise read
// the agent secret; Unix modes like 0600 mean nothing to NTFS.
func SecureDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return fmt.Errorf("failed to build ACL for %s: %w", dir, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("failed to build ACL for %s: %w", dir, err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("failed to restrict access to %s: %w", dir, err)
	}
	return nil
}
