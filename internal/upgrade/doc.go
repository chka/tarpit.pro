// Package upgrade replaces the running agent binary with a newer official
// release.
//
// # Procedure
//
// PerformUpgrade runs these steps in order and stops at the first failure,
// leaving the installed binary untouched:
//
//  1. Refuse a target version that is not strictly newer than the running one
//     (or equal, when a reinstall was asked for explicitly).
//  2. Refuse outright on a development build, one compiled without the CA
//     public key (see package signing): nothing it downloads could be
//     verified, so it does not download at all.
//  3. Download tarpit-pro-<GOOS>-<GOARCH>[.exe] from https://releases.tarpit.pro
//     into a temporary file, with a two minute timeout.
//  4. On Linux and macOS check the file starts with an ELF or Mach-O magic
//     number, to turn an HTML error page or a truncated download into a clear
//     message before any cryptography runs.
//  5. Verify the signature trailer against the embedded CA and read the
//     release version the signature binds (signing.VerifyReleaseVersion).
//     The binary must be signed, the signature must bind a version, that
//     version must equal the one requested and must again pass the
//     not-a-downgrade check of step 1. The second check matters because the
//     version in step 1 came from an unauthenticated source; only the signed
//     version is trustworthy.
//  6. Swap the file in place (see below).
//
// Restarting onto the new binary is the caller's job: the CLI tells the user,
// and the agent's remote upgrade handler asks the service manager.
//
// # Replacing a running executable
//
// A running binary cannot simply be overwritten on every platform (Linux
// reports ETXTBSY, Windows refuses). Renaming it is allowed, because the
// kernel tracks the open image by inode or handle, not by path. So the current
// binary is renamed to <path>.old, the new one is copied to the original path
// and the .old file is removed; if the copy fails the rename is reversed. Only
// if the rename itself fails is a direct copy over the original attempted.
//
// # What a self-hosting user must know
//
// The download location (https://releases.tarpit.pro) and the version source
// (GetLatestVersion, https://api.tarpit.pro/v1/agent/version) are fixed in this
// package and do not follow the platform URLs in the agent configuration. An
// upgrade, whether started by `tarpit-pro upgrade` or by a signed "upgrade"
// command from the platform, therefore always installs the official signed
// release build of the TarPit.pro agent. That binary is the commercial build,
// not this open-source edition, and it replaces whatever binary was running,
// including one you compiled yourself.
//
// This can only happen to a binary that carries the CA public key, because a
// development build refuses both the remote command (it cannot verify it) and
// the upgrade itself (step 2). If you build this edition with the official CA
// key injected and connect it to the TarPit.pro platform, expect a remote
// upgrade to replace it with the official build. Build without the key, or do
// not connect to the platform, if you want to keep running your own binary.
package upgrade
