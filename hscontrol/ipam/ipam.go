package ipam

import "net/netip"

// Allocator defines the minimal contract for allocating and managing node IPs.
// Implementations can be backed by the existing in-memory allocator or an
// external system like NetBox.
type Allocator interface {
	// Allocate returns new IPv4/IPv6 addresses when requested via the boolean
	// flags. Either address may be nil if not requested or not supported.
	Allocate(needV4, needV6 bool) (*netip.Addr, *netip.Addr, error)
	// Release frees the provided addresses (nil values are ignored).
	Release(v4, v6 *netip.Addr) error
	// Ensure makes the provided addresses reserved/known to the allocator
	// backend. Nil values are ignored.
	Ensure(v4, v6 *netip.Addr) error
	// SupportsV4 reports if the allocator can hand out IPv4 addresses.
	SupportsV4() bool
	// SupportsV6 reports if the allocator can hand out IPv6 addresses.
	SupportsV6() bool
}
