// Package scanner checks which ports of a port profile the honeypot can bind
// on this host, before the honeypot is asked to listen on them.
//
// # Purpose
//
// TarPit.pro relies on the customer filter: a decoy port has no legitimate
// client, so the first connection to it is hostile. That only holds if the
// decoy never shares a port with a real service. A port that a real daemon
// already owns must be left alone, both because the bind would fail and
// because legitimate clients of that daemon would otherwise be counted as
// attackers. The scanner answers, for each port in a profile, "is this port
// free on this machine?" so the operator can see conflicts before starting
// the agent (`tarpit-pro ports scan`).
//
// # Method
//
// The test is a bind, not a connect. A connect test only finds services that
// accept connections on the address tried; a bind test asks the kernel the
// question the honeypot will ask later, so it also catches services bound to
// one specific interface and sockets that are bound but not yet listening.
// The socket is closed immediately after the bind succeeds.
//
// The TCP bind uses the unspecified address with network "tcp", which Go
// opens as a dual-stack IPv6 socket where the host supports one. A conflict on
// either the IPv4 or the IPv6 side therefore marks the port as in use. This is
// slightly stricter than the honeypot itself, which binds the two families
// separately and accepts success on either.
//
// For a short list of ports whose real service is usually UDP (DNS, NTP,
// SNMP, IKE, syslog and others) the scanner also binds UDP. A port whose real
// service runs on UDP is not a safe TCP decoy either: DNS, for example, falls
// back to TCP for large answers, so a TCP decoy beside a real UDP resolver
// would catch legitimate clients.
//
// Ports are checked concurrently by a fixed worker pool (50 by default). Each
// check is a local bind and close, so the pool size only bounds file
// descriptor use during the scan.
//
// # Limits and failure modes
//
//   - The result is a snapshot. A service that starts between the scan and
//     the honeypot's bind still wins the port; the honeypot then reports it
//     as failed rather than displacing the service.
//   - Ports already held by a running TarPit.pro agent show as in use.
//   - On Unix, ports below 1024 need root or CAP_NET_BIND_SERVICE. Without
//     the privilege the bind fails and the port is reported as in use even
//     though nothing occupies it.
//   - Results follow the operating system's bind rules, which differ between
//     Linux, macOS and Windows for sockets bound to specific addresses. The
//     answer is exact for the question "can a wildcard listener bind here?",
//     which is the question the honeypot asks.
//   - Cancelling the context stops workers between ports; ports not yet
//     checked appear in neither list, while TotalScanned still counts them.
package scanner
