// Package testgen generates synthetic attacks for pipeline validation.
//
// # Purpose
//
// An operator who has just installed the agent on a quiet server may wait
// some time for the first real attack. A test run lets them confirm, from the
// dashboard, that the path from agent to platform to dashboard works: the
// agent receives a run_test command, generates a stream of attack records and
// sends them over its live connection, and the operator watches them arrive.
//
// # Design
//
// The records are fabricated, not captured. Source addresses come from the
// request (the platform supplies real attacker addresses so the map and
// geolocation render as they would for live data); target port and attack
// type are drawn at random from fixed lists. No payload is generated.
//
// Every record carries IsTest=true and WasBanned=false. Together these make a
// test run harmless:
//
//   - The agent sends test records straight to the stream connection,
//     bypassing local storage and the ban manager, so no firewall rule is
//     ever created for a test address.
//   - Local storage also refuses records with IsTest set, as a second guard.
//   - The platform treats them as transient: shown live, not stored.
//
// Records are spaced evenly over the requested duration (10 seconds when
// unset) and never closer than 50 ms apart, so a large count cannot flood the
// connection; a large count instead makes the run last longer. Run blocks for
// the whole run, so callers start it on its own goroutine.
//
// The generator uses math/rand. Nothing here needs unpredictability; the
// randomness only varies the display.
package testgen
