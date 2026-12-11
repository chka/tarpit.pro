// Package webguard is the web tripwire: it follows the access logs of the
// web server the operator really runs (nginx or Apache) and turns requests no
// legitimate visitor makes into honeypot.Attack records, which the agent
// then stores, bans and reports exactly like a connection to a decoy port.
//
// The decoy ports catch attackers on services the server never offered. Port
// 80 and 443 are usually not free for a decoy, because the operator's site
// is there; this package covers them without sitting in the request path.
// It only reads the log, so a bug or a slow disk here can never slow down or
// break a page for a visitor.
//
// # Reading the logs
//
// Guard tails each log the way `tail -F` does (logtail.go): it starts at the
// end, follows rename rotation by draining the old file first, restarts on
// truncation and waits for a missing file to appear. Lines are parsed in the
// "combined" or "common" format (parse.go), undoing the escapes nginx and
// Apache write for quotes and control bytes, so a client cannot forge a
// second line. A line whose remote host is a name rather than an address is
// skipped: nothing could be banned for it. With no logs configured, the
// usual nginx and Apache locations in DefaultLogs are used.
//
// # Families and levels
//
// Rules (rules.go) are grouped into families (families.go) that the operator
// arms separately: secret_files, traversal, exploits, webshells,
// admin_panels, scanner_tools, burst and traps, judged from the log, plus
// the maze (package maze), which only ever meets addresses that are already
// banned. Each log family has a level:
//
//   - learning: record what it would have caught, ban nothing;
//   - local: ban on this server only, for LocalBanFor (24 hours), and tell
//     nobody. Such detections carry LocalPrefix in AttackType;
//   - everywhere: ban and report, so the operator's other servers block the
//     address too;
//   - off: no detections at all.
//
// Families start in learning. Readiness is a clean streak per family: no
// false alarm of its own and nothing new about the site, measured towards
// ReadyDays of time and ReadyRequests of traffic, the weaker of the two
// deciding. Arming at local needs 30% of that, everywhere needs 100%, unless
// the operator forces it. A false alarm (an address that browses like a
// person tripping a rule) restarts the streak and steps the family down one
// level by itself: everywhere to local, local to learning.
//
// # What the guard learns about the site
//
// Many rules only fire where the site has never served the path: a WordPress
// site that serves /wp-admin/ is never "probed" for it. The guard therefore
// learns the paths the site serves (learn.go), folding IDs, hashes and tokens
// into placeholders. A path is only learned once a second address was served
// it, and never from an address that tripped a rule, so one client cannot
// teach the site. Secret files (.env, .git, .aws, key and dump files) fire
// even on a path the site serves. The learned state is saved to
// webguard-state.json in the data directory, capped in size, and the running
// guard writes a fresher webguard-status.json for the CLI (snapshot.go).
//
// # Addresses that are never banned on a verdict
//
// An address that stands in for many clients must not be banned for one of
// them. CDN edges (embedded ranges in cdnranges/, cdn.go), trusted_proxies
// from the configuration and loopback or private hops are never banned.
// A public proxy nobody declared looks like one very busy visitor; edge.go
// watches such addresses over days and, at most, reports them as suspected
// proxies whose bans are withheld until the operator confirms them.
// Requests that claim to be a search engine crawler are verified the way the
// operators document it, reverse DNS into their domain and forward DNS back
// to the same address (crawler.go), off the tailing path and through a
// bounded queue; a DNS failure leaves the claim undecided rather than banning
// a real crawler. Commercial vulnerability scanners that companies run
// against their own sites under contract are recorded and marked
// AuthorizedScanner but not banned, unless ban_commercial_scanners is set.
//
// # Exceptions, deny rules and traps
//
// Exceptions (exceptions.go) are requests the operator taught are normal for
// this site, usually from a learning detection. One without a family never
// covers secret files. Deny rules (deny.go) are the mirror image: requests
// they match are banned at once and everywhere, whatever the families' state,
// under the reason deny:<id> so removing the rule can find and lift every
// ban it caused. A watchdog pauses a deny rule that bans several addresses
// browsing like people within an hour, and lifts those bans: such a rule was
// drawn too wide. Trap paths (honeylinks.go) are generated paths that look
// like forgotten parts of a site; Snippet prints robots.txt Disallow lines
// for half of them and hidden links for the other half, and any request to
// one that the site does not serve is a crawler ignoring robots.txt.
//
// # Concurrency
//
// Guard.Run owns the tailers and the burst scorer; mu guards the learned
// state, which the CLI changes by writing the state file with a bumped
// generation that Adopt picks up. Detections are passed to the agent's
// handler without the lock held.
package webguard
