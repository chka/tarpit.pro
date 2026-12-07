// Command tarpit-pro is the TarPit.pro honeypot agent and its command line
// interface in a single executable.
//
// main does nothing but hand control to the cobra command tree in
// internal/cli, which prints its own error message, and turn a failed
// command into exit status 1. "tarpit-pro start" runs the long-lived agent;
// every other subcommand is a short administrative command. See the
// internal/cli package documentation for the full command list and for how
// the two kinds of process cooperate.
//
// # Build-time variables
//
// The build can set the following with the linker's -X flag:
//
//	-X github.com/tarpit-pro/tarpit-agent/internal/signing.CAPublicKey=<hex>
//
// CAPublicKey is the hex-encoded Ed25519 public key of the certificate
// authority that signs release binaries. With it the binary checks its own
// embedded signature at start-up and in "tarpit-pro verify", and checks the
// signature of any binary it downloads in "tarpit-pro upgrade". Without it
// the binary reports itself as unsigned and still runs with a warning, but
// "tarpit-pro upgrade" refuses to run, since it could not tell a genuine
// release from a substituted one, and verify exits with status 2, which the
// official installers treat as a refusal. A source build is expected to be unsigned; it is installed with
// "make install" or by copying the binary into place and running
// "tarpit-pro install".
//
// The version a binary reports is not a build-time variable: it is
// cli.Version in internal/cli/start.go, a constant in the source that is
// raised with every agent change, and it is what the platform and the
// upgrade check compare. Release builds also pass
//
//	-X main.version=<git describe> -X main.commit=<short hash> -X main.date=<UTC timestamp>
//
// The linker ignores -X for a variable that does not exist, and this package
// declares none of the three, so these flags currently have no effect.
package main

import (
	"os"

	"github.com/tarpit-pro/tarpit-agent/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
