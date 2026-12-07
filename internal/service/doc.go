// Package service implements the protocol emulators of the TarPit.pro agent:
// decoy servers that speak enough of a real protocol to hold a conversation
// with an attacker, record everything that is said and give away nothing.
//
// # Purpose
//
// The agent's default behaviour on a decoy port is to tarpit: accept the
// connection, send a plausible banner slowly and keep the client waiting.
// That costs an attacker time but learns little, because most attack tooling
// does nothing interesting until it has completed a handshake and logged in.
// On ports in collector mode the agent instead hands the connection to an
// emulator from this package. The emulator negotiates the protocol, accepts
// credentials, answers commands and receives files, so the record of the
// attack contains what the client actually wanted to do rather than only the
// fact that it connected.
//
// # Threat model
//
// Almost everything that reaches a decoy port is automated. Three groups
// account for nearly all of it:
//
//   - Internet-wide scanners and search engines that fingerprint services.
//     They read banners, complete TLS handshakes and record certificates, and
//     some probe specific paths or commands to classify the software. They
//     rarely log in, but they decide which addresses the other two groups
//     visit.
//   - Bruteforcers and worms working through credential lists against SSH,
//     Telnet, databases, mail and remote desktop protocols, typically opening
//     a new connection for every guess. Once in, they run a fixed script:
//     fingerprint the host, fetch a payload, make it persist.
//   - Exploit kits firing known vulnerabilities at whatever answers on a
//     port, for example deserialisation payloads at Java middleware or
//     injected commands at a message broker, with the next stage URL inside
//     the request.
//
// A small residue is a human operator following up on a host a bot reported.
//
// What these clients have in common is that they check very little.
// Scanners compare banner strings and handshake fields against known
// products; bots match on prompt text and on whether a login was accepted;
// exploit kits look for a response that resembles the vulnerable version. An
// emulator therefore aims for exactness in the few places clients look
// (banners, prompts, error codes, field layout of the first messages) and
// for consistency between protocols on the same host (one host name, one
// certificate, one operating system story), and does not attempt to
// implement the rest of the protocol.
//
// The emulators are also an attack surface in their own right. Every byte
// they parse is chosen by the adversary, so the design assumes malformed,
// truncated, oversized and deliberately hostile input on every read.
//
// # The invariant
//
// Nothing an attacker sends is ever executed, interpreted by a real
// interpreter or fetched. A shell command is matched against a table of
// canned outputs in package shell; an SQL statement is recorded and answered
// with a fixed result; a URL in a download command or an exploit payload is
// recorded as a destination with Session.AddDestination and never dialled;
// an uploaded file is held in memory as bytes and reported, never written
// anywhere executable or opened. The emulators make no outbound connections
// of their own. This is the property that makes it safe to run a collector
// on a production machine, and any new emulator must preserve it.
//
// # Design
//
// Registry. Each emulator is a Handler registered under a name with Register
// (streams) or RegisterUDP (datagrams), together with the ports it answers by
// default. Elsewhere in the agent and in this package an emulator is called a
// persona: the identity the port presents. A port's profile may name a
// persona explicitly; when it names none, DefaultPersona chooses by port.
// Two personas claiming the same default port is a programming error and
// panics at start-up, so which emulator answers a port never depends on
// package initialisation order. HTTP personas register through
// RegisterHTTPPersona and RegisterHTTPSPersona, which wrap a request and
// response interface in the shared HTTP engine (httpd.go).
//
// Admission. Serve and ServePacket are the only ways into an emulator. Before
// a handler runs, two checks apply: the persona must have a free slot under
// maxSessionsPerService, and the process-wide memory budget (memory.go) must
// not be exhausted. A connection that fails either check is closed at once,
// but its Session is still returned, so the source is reported and banned
// like any other; only the conversation is lost. This keeps a flood of
// handshakes on one port from starving the other emulators or the agent.
//
// Limits. A Session enforces its own Limits regardless of what the emulator
// does: an idle timeout, a total lifetime and a byte cap (MaxBytes) on what
// is kept from the client. Outbound traffic is bounded at maxOutboundFactor
// times MaxBytes, which caps any amplification an emulator's own logic might
// allow. Recorded commands, credentials, destinations, exploit names and
// files each have their own count and size caps, so a client cannot grow the
// record by sending many small items instead of one large one. When a limit
// is reached the connection is closed and everything captured so far is
// kept. Datagram sessions (packet.go) get tighter limits and, in addition, a
// reflection bound: a reply may not exceed what the source has sent until it
// has sent more than one datagram, and never exceeds twice that afterwards,
// so a decoy cannot be used to amplify traffic at a forged address.
//
// Memory budget. Captured files are held in memory until they are reported,
// and the per-session caps multiplied by the per-persona caps far exceed any
// machine's RAM. Every byte a session keeps is therefore charged to one
// counter shared by all sessions. SetMaxBytes sizes that budget to a share
// of physical memory at start-up. The budget is consulted at admission and
// again before every read, so sessions admitted together cannot overrun it
// jointly.
//
// Panic containment. A handler runs under a recover (run, with goSafe for
// goroutines it starts). A parser bug triggered by hostile input ends that
// one session, logs the stack and still returns the session with what it
// captured; it never takes down the agent.
//
// # What a Session records
//
// A Session is a net.Conn wrapper. Because emulators read and write only
// through it, and because it satisfies net.Conn, standard library servers
// (crypto/tls, net/http) and golang.org/x/crypto/ssh run on top of it
// unchanged and are subject to the same limits. It records:
//
//   - a transcript of reads and writes with timestamps, adjacent operations
//     in the same direction folded into one event;
//   - credentials (AddCredential), with the login attempt count kept both
//     per session and per source address across sessions (logins.go);
//   - commands or requests in the protocol's own terms (AddCommand);
//   - destinations the client asked the server to reach (AddDestination);
//   - files the client uploaded or wrote (AddFile);
//   - recognised exploits (AddExploit) and an attack type (SetAttackType).
//
// When the handler returns, the caller converts the session into one attack
// record with Session.Attack. The record carries the source, port, persona
// name, the first thing the emulator said (the banner) and the head of the
// transcript. Tiers that keep payloads also receive the credentials,
// commands, exploits and files. Small files travel inline in the record;
// larger ones and long transcripts are written to a spill directory with
// mode 0600 and uploaded separately, each identified by its SHA-256. A
// datagram session whose source never proved it could receive our replies
// (VerifiedSource) is reported but not banned, since its address may have
// been forged to get a third party blocked.
//
// # Writing a new emulator
//
//  1. Create a file in this package named after the protocol. Begin it with
//     a comment that names the specification, the messages implemented, what
//     clients check, what is captured and where the emulation stops.
//  2. Write a Handler. Read from and write to the *Session only; never keep
//     or use the underlying connection. Bound every length you read from the
//     wire before allocating, even though the session caps total bytes.
//  3. Record what matters with the Session methods. Let a login succeed only
//     once LoginAttempts reaches DefaultLoginAfter, so bots hand over several
//     pairs before they proceed and still reach the post-login stage.
//  4. Never execute, interpret or fetch anything the client sends. Answer
//     from fixed tables or templates.
//  5. Present the shared identity: use Hostname for any host name and
//     selfSignedTLS for any TLS server, so all protocols on the host agree.
//  6. Register the handler in an init function with its default ports, or
//     with nil ports if it should answer only where a profile names it.
//  7. Add a test that drives the handler over a net.Pipe or a loopback
//     listener with a real client library where one exists, and one that
//     feeds it truncated and oversized input.
//
// A minimal line-based emulator looks like this:
//
//	func init() {
//		Register("example", []int{4444}, serveExample)
//	}
//
//	func serveExample(ctx context.Context, s *Session) {
//		io.WriteString(s, "220 example ready\r\n")
//		sc := bufio.NewScanner(s)
//		// Bound one line; a longer one ends the session.
//		sc.Buffer(make([]byte, 0, 512), 4096)
//		for sc.Scan() {
//			f := strings.Fields(sc.Text())
//			switch {
//			case len(f) == 3 && f[0] == "LOGIN":
//				s.AddCredential(f[1], f[2])
//				if s.LoginAttempts() < DefaultLoginAfter {
//					io.WriteString(s, "530 login incorrect\r\n")
//					continue
//				}
//				io.WriteString(s, "230 logged in\r\n")
//			case len(f) > 0:
//				// Recorded, answered, never run.
//				s.AddCommand(sc.Text())
//				io.WriteString(s, "500 unknown command\r\n")
//			}
//		}
//	}
//
// The handler needs no timeout or size handling of its own: when the client
// goes quiet or sends too much, the Session closes the connection, Scan
// returns false and the handler returns.
//
// # Extension
//
// The commercial TarPit.pro build adds further personas through the same
// Register and RegisterHTTPPersona API: device and application identities
// such as network edge appliances, industrial control systems and
// deliberately attractive targets, each with protocol answers tuned to the
// product it imitates. They rely on exactly the session, limit and budget
// machinery described here; nothing in this package depends on them.
package service
