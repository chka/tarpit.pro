package config

// TierLocal is the tier of a standalone agent: one set up with
// `tarpit-pro init --local`, or unlinked with `tarpit-pro deactivate`. It
// has no account and no platform, so nothing it captures ever leaves the
// machine; there is therefore no reason to capture less than a paid tier
// does, and it keeps full payloads, credentials, commands and exploits in
// local storage.
const TierLocal = "local"

// KeepsPayload reports whether a tier records what attackers send, beyond
// the source, port and time of the connection. The platform keeps payloads
// for Starter (called "basic" there) and Pro; a standalone agent keeps them
// locally.
func KeepsPayload(tier string) bool {
	switch tier {
	case "starter", "basic", "pro", TierLocal:
		return true
	}
	return false
}

// HasWebGuard reports whether a tier includes the web tripwire and maze: Pro
// only, plus a standalone agent, which keeps every feature.
func HasWebGuard(tier string) bool {
	return tier == "pro" || tier == TierLocal
}
