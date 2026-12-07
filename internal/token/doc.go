// Package token holds the agent's platform credential in memory and defines
// how it may change while the agent runs.
//
// # Where the credential comes from
//
// `tarpit-pro init --code <registration code>` registers the server with the
// platform over TLS and receives a bearer secret in return. The CLI writes that
// secret to the file "secret" in the agent's configuration directory with mode
// 0600 (on Windows, inside a directory whose ACL admits only Administrators and
// SYSTEM), and the tier, API URL and receiver URL to the configuration file. At every start the CLI
// reads both back and builds a Token with NewFromSecret. The secret is not
// encrypted at rest; file permissions are its only protection, which is why it
// lives in a root-only location. `tarpit-pro deactivate` marks the cloud
// connection disabled in the configuration; the agent then starts with no
// credential and runs offline (package agent).
//
// The Token type has more fields than NewFromSecret fills (company, user, token
// and group IDs, expiry). They describe the full token format the platform
// issues and are kept for compatibility; the running agent authenticates with
// Secret alone, sent as "Authorization: Bearer <secret>" over TLS on every
// HTTP request and on the WebSocket upgrade. Validate and the Validator type
// check that full format; nothing in this edition calls them.
//
// # Rotation
//
// The platform can replace the secret without operator involvement. It sends a
// signed "token_rotate" command over the stream carrying the new secret sealed
// with AES-256-GCM under a key derived from the current secret (package cloud,
// OpenRotatedSecret). The agent then:
//
//  1. decrypts and format-checks the new secret;
//  2. writes it to the secret file atomically (temporary file, fsync, rename),
//     so a crash leaves either the old secret or the new one, never a torn file;
//  3. swaps it into the in-memory Token with SetSecret;
//  4. confirms to the platform and reconnects with the new secret.
//
// The order is essential: the platform revokes the old secret as soon as it
// hears the confirmation, so the new one must already be durable on disk.
// If any step before the confirmation fails, the agent keeps the old secret
// and reports the failure instead of a confirmation.
//
// # Concurrency
//
// Several goroutines (the HTTP client, the stream client, the payload
// uploader) read the secret while rotation may write it. CurrentSecret and
// SetSecret guard it with a read-write mutex; code outside this package should
// never read the Secret field directly once the agent is running. Tier is not
// guarded and is updated in place when the platform reports a tier change.
package token
