// Package maze serves banned addresses that come back on 80 or 443, after
// the firewall redirects them here: slow, endless directory listings and bait
// files whose credentials name the address they were handed to.
//
// A ban normally drops every packet from the address. With the maze on, the
// ban backend (package ban, EnableMaze) instead redirects the banned
// address's connections to TCP 80 and 443 to this server's two listeners,
// by default on ports 48080 and 48443; every other port stays dropped. The
// listeners are bound before the redirect is installed, so a banned address
// is never sent to a port nothing answers on, and the agent removes the
// redirect whenever the maze stops.
//
// # Pages
//
// pages.go makes up one fictional Apache file server per install, kept in
// maze_site.json so bait handed out earlier keeps naming the same hosts and
// different installs do not share one fingerprint. Nothing in it comes from
// the real machine, so bait never points at the operator. It serves
// directory listings that lead to further listings without end, and the
// files a scanner hopes to find there. Listings are dripped a
// few bytes a second, which holds a tool for minutes per page at almost no
// cost. HTTPS uses one self-signed P-256 certificate kept in maze_tls.pem,
// because a scanner that records certificates would notice one that changed
// between visits.
//
// # Bait
//
// Bait files arrive at normal speed after a short pause: a scanner gives up
// long before a dripped file reaches its password, and bait is only worth
// anything once someone holds it. Every secret in them (database and SMTP
// passwords, an AWS key pair, an admin password, a Git token) is derived from
// the requesting address with a key kept in maze_bait.key, so the same
// scanner always sees the same values and a value seen later names the
// address it was handed to. Bait keeps the index of handed-out values in
// maze_bait_index.json, bounded in size. When the same credentials turn up
// later at a decoy port, from any address, the agent records the address the
// bait was made for in Attack.BaitFrom: two addresses, one actor.
//
// # Limits
//
// Every request is hostile and only ever answered, never acted on. Header
// and body sizes are capped, connections are limited in total, per address
// and in lifetime, a token bucket limits new connections per address, and
// what is recorded per address is aggregated and flushed periodically
// rather than stored per request.
package maze
