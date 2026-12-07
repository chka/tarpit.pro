package honeypot

import (
	"context"
	"fmt"
)

// This file implements port reservation. Normally the port profile decides
// which ports the honeypot listens on. A component that needs to serve a port
// itself (in the commercial build, an add-on that brings its own listener) can
// reserve it here. A reserved port lives in a separate set from the profile
// list, so a later profile push from the platform can neither tear down the
// reserving component's listener nor make the honeypot try to bind the same
// port a second time and fail with EADDRINUSE.
//
// This edition has no caller that reserves ports, so the set stays empty and
// every port is OwnerProfile. The hook is kept because listener.go consults it
// on every profile update and UDP decision.

// PortOwner says which side serves a port: the profile listeners in this
// package or a component that reserved the port.
type PortOwner int

const (
	OwnerProfile PortOwner = iota
	OwnerAttractor
)

// OwnerOf reports who serves port. A port not reserved belongs to the profile
// whether or not the profile lists it.
func (h *Honeypot) OwnerOf(port int) PortOwner {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.attractorPorts[port] {
		return OwnerAttractor
	}
	return OwnerProfile
}

// ClaimAttractorPorts reserves ports for an external owner. Profile listeners
// already on them close now, so the owner can bind, and later profile updates
// skip them. A port that previously failed to bind is cleared from the failure
// list because the honeypot no longer intends to serve it.
//
// The listeners are closed after h.mu is released because stopListenerForPort
// takes the same lock.
func (h *Honeypot) ClaimAttractorPorts(ports []int) {
	h.mu.Lock()
	if h.attractorPorts == nil {
		h.attractorPorts = make(map[int]bool)
	}
	var toStop []int
	for _, p := range ports {
		h.attractorPorts[p] = true
		delete(h.failedPorts, p)
		if _, ok := h.listeners[p]; ok {
			toStop = append(toStop, p)
		}
	}
	h.mu.Unlock()

	for _, p := range toStop {
		h.stopListenerForPort(p)
	}
	h.refreshActivePorts()
}

// ReleaseAttractorPorts returns reserved ports to the profile. Any the current
// profile lists start listening again; a bind failure here is recorded in
// failedPorts exactly as it would be at startup. Ports that were never
// reserved are ignored so a stray release cannot restart a listener twice.
func (h *Honeypot) ReleaseAttractorPorts(ports []int) {
	h.mu.Lock()
	inProfile := make(map[int]bool, len(h.config.Ports))
	for _, p := range h.config.Ports {
		inProfile[p] = true
	}
	var toStart []int
	for _, p := range ports {
		if !h.attractorPorts[p] {
			continue
		}
		delete(h.attractorPorts, p)
		if _, listening := h.listeners[p]; inProfile[p] && !listening {
			toStart = append(toStart, p)
		}
	}
	h.mu.Unlock()

	for _, p := range toStart {
		if err := h.startListener(context.Background(), p); err != nil {
			fmt.Printf("Warning: Failed to listen on port %d: %v\n", p, err)
			h.mu.Lock()
			h.failedPorts[p] = err.Error()
			h.mu.Unlock()
		}
	}
	h.refreshActivePorts()
}

// profilePortsLocked drops reserved ports from a profile list. Caller holds h.mu.
func (h *Honeypot) profilePortsLocked(ports []int) []int {
	if len(h.attractorPorts) == 0 {
		return ports
	}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if !h.attractorPorts[p] {
			out = append(out, p)
		}
	}
	return out
}

// refreshActivePorts recomputes Stats.ActivePorts from the live listener map.
// The two values sit under different locks, so they are read and written in
// sequence rather than under both at once.
func (h *Honeypot) refreshActivePorts() {
	h.mu.RLock()
	n := len(h.listeners)
	h.mu.RUnlock()
	h.statsMu.Lock()
	h.stats.ActivePorts = n
	h.statsMu.Unlock()
}
