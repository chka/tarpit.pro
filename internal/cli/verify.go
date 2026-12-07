package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/signing"
)

var verifyCmd = &cobra.Command{
	Use:    "verify",
	Short:  "Verify binary signature",
	Hidden: true,
	RunE:   runVerify,
}

func init() {
	rootCmd.AddCommand(verifyCmd)
}

// runVerify checks the signature of the currently running binary.
// Exit codes:
//
//	0 = valid signature
//	1 = invalid or tampered signature
//	2 = not signed (development build)
func runVerify(cmd *cobra.Command, args []string) error {
	err := signing.VerifySelf()
	if err == nil {
		fmt.Println("Signature valid")
		return nil
	}

	if err == signing.ErrNotSigned || err == signing.ErrNoCAKey {
		fmt.Fprintf(os.Stderr, "Not signed: %v\n", err)
		os.Exit(2)
	}

	fmt.Fprintln(os.Stderr, "SECURITY ALERT: Binary has been tampered with!")
	fmt.Fprintln(os.Stderr, "Re-download from https://get.tarpit.pro")
	os.Exit(1)
	return nil // unreachable
}
