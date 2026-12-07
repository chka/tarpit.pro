// Package network discovers the addresses by which this server is known, so
// the agent can register it with the TarPit.pro platform.
//
// # Purpose
//
// When a server is enrolled (`tarpit-pro init`), the platform records its
// public address, its private address and its global IPv6 address. The
// public address is the one attackers reach and the one the operator
// recognises the server by on the dashboard; the private and IPv6 addresses
// are recorded beside it, which matters when several servers share one NAT
// address.
//
// # Method
//
// The public address cannot be read from the host: behind NAT or a cloud
// provider's one-to-one NAT, no local interface carries it. It is therefore
// asked of public "what is my IP" services over HTTPS, tried in a fixed order
// with a 10 second timeout each, accepting the first answer that parses as an
// IP address. Several services are listed because any one of them may be
// down, rate limited or blocked by an egress policy. These requests go to
// third parties, not to the platform, and reveal only the address they
// return.
//
// The private and IPv6 addresses are read from the local interfaces, skipping
// loopback and interfaces that are down. When several qualify, en0 (the usual
// primary interface on macOS) or eth0 (on Linux with traditional naming) is
// preferred; otherwise the first in the operating system's interface order is
// used.
//
// # Failure modes
//
//   - If every public IP service fails, DetectIPs returns an error and
//     enrolment stops, because a server without a public address cannot be
//     identified on the platform.
//   - The answer is the address the services saw. On a host whose default
//     route prefers IPv6, a service may return an IPv6 address; behind a
//     shared NAT or an outbound proxy it is the NAT's or proxy's address.
//   - Private address detection recognises the RFC 1918 ranges only.
//     Carrier-grade NAT space (100.64.0.0/10) and IPv6 unique local
//     addresses are not reported as private.
//   - With predictable interface names (ens3, enp0s31f6) neither preferred
//     name exists and the choice falls to interface order, which is stable on
//     a given host but not meaningful across hosts.
//   - Missing private or IPv6 addresses are not errors; those fields are
//     left empty.
package network
