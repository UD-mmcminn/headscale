package db

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"sync"

	"github.com/juanfont/headscale/hscontrol/ipam"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"go4.org/netipx"
	"gorm.io/gorm"
	"tailscale.com/net/tsaddr"
)

var errGeneratedIPBytesInvalid = errors.New("generated ip bytes are invalid ip")

// IPAllocator is a singleton responsible for allocating
// IP addresses for nodes and making sure the same
// address is not handed out twice. There can only be one
// and it needs to be created before any other database
// writes occur.
type IPAllocator struct {
	mu sync.Mutex

	prefix4 *netip.Prefix
	prefix6 *netip.Prefix

	// Previous IPs handed out
	prev4 netip.Addr
	prev6 netip.Addr

	// strategy used for handing out IP addresses.
	strategy types.IPAllocationStrategy

	// Set of all IPs handed out.
	// This might not be in sync with the database,
	// but it is more conservative. If saves to the
	// database fails, the IP will be allocated here
	// until the next restart of Headscale.
	usedIPs netipx.IPSetBuilder
}

// NewIPAllocator returns a new IPAllocator singleton which
// can be used to hand out unique IP addresses within the
// provided IPv4 and IPv6 prefix. It needs to be created
// when headscale starts and needs to finish its read
// transaction before any writes to the database occur.
func NewIPAllocator(
	db *HSDatabase,
	prefix4, prefix6 *netip.Prefix,
	strategy types.IPAllocationStrategy,
) (*IPAllocator, error) {
	ret := IPAllocator{
		prefix4: prefix4,
		prefix6: prefix6,

		strategy: strategy,
	}

	var v4s []sql.NullString
	var v6s []sql.NullString

	if db != nil {
		err := db.Read(func(rx *gorm.DB) error {
			return rx.Model(&types.Node{}).Pluck("ipv4", &v4s).Error
		})
		if err != nil {
			return nil, fmt.Errorf("reading IPv4 addresses from database: %w", err)
		}

		err = db.Read(func(rx *gorm.DB) error {
			return rx.Model(&types.Node{}).Pluck("ipv6", &v6s).Error
		})
		if err != nil {
			return nil, fmt.Errorf("reading IPv6 addresses from database: %w", err)
		}
	}

	var ips netipx.IPSetBuilder

	// Add network and broadcast addrs to used pool so they
	// are not handed out to nodes.
	if prefix4 != nil {
		network4, broadcast4 := util.GetIPPrefixEndpoints(*prefix4)
		ips.Add(network4)
		ips.Add(broadcast4)

		// Use network as starting point, it will be used to call .Next()
		// TODO(kradalby): Could potentially take all the IPs loaded from
		// the database into account to start at a more "educated" location.
		ret.prev4 = network4
	}

	if prefix6 != nil {
		network6, broadcast6 := util.GetIPPrefixEndpoints(*prefix6)
		ips.Add(network6)
		ips.Add(broadcast6)

		ret.prev6 = network6
	}

	// Fetch all the IP Addresses currently handed out from the Database
	// and add them to the used IP set.
	for _, addrStr := range append(v4s, v6s...) {
		if addrStr.Valid {
			addr, err := netip.ParseAddr(addrStr.String)
			if err != nil {
				return nil, fmt.Errorf("parsing IP address from database: %w", err)
			}

			ips.Add(addr)
		}
	}

	// Build the initial IPSet to validate that we can use it.
	_, err := ips.IPSet()
	if err != nil {
		return nil, fmt.Errorf(
			"building initial IP Set: %w",
			err,
		)
	}

	ret.usedIPs = ips

	return &ret, nil
}

// SupportsV4 reports if IPv4 allocation is enabled.
func (i *IPAllocator) SupportsV4() bool {
	return i != nil && i.prefix4 != nil
}

// SupportsV6 reports if IPv6 allocation is enabled.
func (i *IPAllocator) SupportsV6() bool {
	return i != nil && i.prefix6 != nil
}

// Allocate hands out IPv4/IPv6 addresses depending on the requested families.
// Either address can be nil if not requested or unsupported.
func (i *IPAllocator) Allocate(needV4, needV6 bool) (*netip.Addr, *netip.Addr, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	var err error
	var ret4 *netip.Addr
	var ret6 *netip.Addr

	if needV4 {
		if i.prefix4 == nil {
			return nil, nil, fmt.Errorf("allocating IPv4 address: %w", ErrCouldNotAllocateIP)
		}

		ret4, err = i.next(i.prev4, i.prefix4)
		if err != nil {
			return nil, nil, fmt.Errorf("allocating IPv4 address: %w", err)
		}
		i.prev4 = *ret4
	}

	if needV6 {
		if i.prefix6 == nil {
			return nil, nil, fmt.Errorf("allocating IPv6 address: %w", ErrCouldNotAllocateIP)
		}

		ret6, err = i.next(i.prev6, i.prefix6)
		if err != nil {
			return nil, nil, fmt.Errorf("allocating IPv6 address: %w", err)
		}
		i.prev6 = *ret6
	}

	return ret4, ret6, nil
}

func (i *IPAllocator) Next() (*netip.Addr, *netip.Addr, error) {
	return i.Allocate(i.SupportsV4(), i.SupportsV6())
}

var ErrCouldNotAllocateIP = errors.New("failed to allocate IP")

func (i *IPAllocator) nextLocked(prev netip.Addr, prefix *netip.Prefix) (*netip.Addr, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	return i.next(prev, prefix)
}

func (i *IPAllocator) next(prev netip.Addr, prefix *netip.Prefix) (*netip.Addr, error) {
	var err error
	var ip netip.Addr

	switch i.strategy {
	case types.IPAllocationStrategySequential:
		// Get the first IP in our prefix
		ip = prev.Next()
	case types.IPAllocationStrategyRandom:
		ip, err = randomNext(*prefix)
		if err != nil {
			return nil, fmt.Errorf("getting random IP: %w", err)
		}
	}

	// TODO(kradalby): maybe this can be done less often.
	set, err := i.usedIPs.IPSet()
	if err != nil {
		return nil, err
	}

	for {
		if !prefix.Contains(ip) {
			return nil, ErrCouldNotAllocateIP
		}

		// Check if the IP has already been allocated
		// or if it is a IP reserved by Tailscale.
		if set.Contains(ip) || isTailscaleReservedIP(ip) {
			switch i.strategy {
			case types.IPAllocationStrategySequential:
				ip = ip.Next()
			case types.IPAllocationStrategyRandom:
				ip, err = randomNext(*prefix)
				if err != nil {
					return nil, fmt.Errorf("getting random IP: %w", err)
				}
			}

			continue
		}

		i.usedIPs.Add(ip)

		return &ip, nil
	}
}

func randomNext(pfx netip.Prefix) (netip.Addr, error) {
	rang := netipx.RangeOfPrefix(pfx)
	fromIP, toIP := rang.From(), rang.To()

	var from, to big.Int

	from.SetBytes(fromIP.AsSlice())
	to.SetBytes(toIP.AsSlice())

	// Find the max, this is how we can do "random range",
	// get the "max" as 0 -> to - from and then add back from
	// after.
	tempMax := big.NewInt(0).Sub(&to, &from)

	out, err := rand.Int(rand.Reader, tempMax)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("generating random IP: %w", err)
	}

	valInRange := big.NewInt(0).Add(&from, out)

	ip, ok := netip.AddrFromSlice(valInRange.Bytes())
	if !ok {
		return netip.Addr{}, errGeneratedIPBytesInvalid
	}

	if !pfx.Contains(ip) {
		return netip.Addr{}, fmt.Errorf(
			"generated ip(%s) not in prefix(%s)",
			ip.String(),
			pfx.String(),
		)
	}

	return ip, nil
}

func isTailscaleReservedIP(ip netip.Addr) bool {
	return tsaddr.ChromeOSVMRange().Contains(ip) ||
		tsaddr.TailscaleServiceIP() == ip ||
		tsaddr.TailscaleServiceIPv6() == ip
}

// Release frees the provided IPs from the allocator's used set.
func (i *IPAllocator) Release(v4, v6 *netip.Addr) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	if v4 != nil {
		i.usedIPs.Remove(*v4)
	}
	if v6 != nil {
		i.usedIPs.Remove(*v6)
	}

	return nil
}

// Ensure marks the provided IPs as in-use within the allocator.
func (i *IPAllocator) Ensure(v4, v6 *netip.Addr) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	if v4 != nil {
		i.usedIPs.Add(*v4)
	}
	if v6 != nil {
		i.usedIPs.Add(*v6)
	}

	return nil
}

// BackfillNodeIPs iterates through all nodes and aligns their IP assignments
// with the currently configured prefixes. It is intended to be an admin
// operation invoked via the CLI/gRPC endpoint. External IPAM calls are done
// outside of database transactions to avoid holding locks while waiting on
// remote systems. Each node is processed independently to limit lock scope.
func (db *HSDatabase) BackfillNodeIPs(alloc ipam.Allocator) ([]string, error) {
	if alloc == nil {
		return nil, errors.New("backfilling IPs: ip allocator was nil")
	}

	enableV4 := alloc.SupportsV4()
	enableV6 := alloc.SupportsV6()

	log.Trace().Caller().Msgf("starting to backfill IPs")

	nodes, err := db.ListNodes()
	if err != nil {
		return nil, fmt.Errorf("listing nodes to backfill IPs: %w", err)
	}

	var ret []string

	for _, node := range nodes {
		log.Trace().Caller().Uint64("node.id", node.ID.Uint64()).Str("node.name", node.Hostname).Msg("IP backfill check started because node found in database")

		needV4 := enableV4 && node.IPv4 == nil
		needV6 := enableV6 && node.IPv6 == nil
		removeV4 := !enableV4 && node.IPv4 != nil
		removeV6 := !enableV6 && node.IPv6 != nil

		// Ensure existing addresses that will remain are registered in the allocator.
		var ensureV4 *netip.Addr
		var ensureV6 *netip.Addr
		if enableV4 && node.IPv4 != nil && !needV4 {
			ensureV4 = node.IPv4
		}
		if enableV6 && node.IPv6 != nil && !needV6 {
			ensureV6 = node.IPv6
		}
		if ensureV4 != nil || ensureV6 != nil {
			if err := alloc.Ensure(ensureV4, ensureV6); err != nil {
				return ret, fmt.Errorf("ensuring existing IPs for node(%d): %w", node.ID, err)
			}
		}

		// No changes needed for this node.
		if !needV4 && !needV6 && !removeV4 && !removeV6 {
			continue
		}

		var newV4 *netip.Addr = node.IPv4
		var newV6 *netip.Addr = node.IPv6

		// Allocate outside of DB transaction.
		var allocatedV4, allocatedV6 *netip.Addr
		if needV4 || needV6 {
			allocatedV4, allocatedV6, err = alloc.Allocate(needV4, needV6)
			if err != nil {
				return ret, fmt.Errorf("allocating IPs for node(%d): %w", node.ID, err)
			}
			if needV4 {
				newV4 = allocatedV4
				ret = append(ret, fmt.Sprintf("assigned IPv4 %q to Node(%d) %q", allocatedV4.String(), node.ID, node.Hostname))
			}
			if needV6 {
				newV6 = allocatedV6
				ret = append(ret, fmt.Sprintf("assigned IPv6 %q to Node(%d) %q", allocatedV6.String(), node.ID, node.Hostname))
			}
		}

		// Apply removals in desired state.
		if removeV4 {
			newV4 = nil
			ret = append(ret, fmt.Sprintf("removing IPv4 %q from Node(%d) %q", node.IPv4.String(), node.ID, node.Hostname))
		}
		if removeV6 {
			newV6 = nil
			ret = append(ret, fmt.Sprintf("removing IPv6 %q from Node(%d) %q", node.IPv6.String(), node.ID, node.Hostname))
		}

		err = db.Write(func(tx *gorm.DB) error {
			if addrEqual(node.IPv4, newV4) && addrEqual(node.IPv6, newV6) {
				return nil
			}

			nodeCopy := *node
			nodeCopy.IPv4 = newV4
			nodeCopy.IPv6 = newV6

			// Only update if the IPs have not changed since planning.
			whereCond, whereArgs := addrWhere(node.IPv4, node.IPv6)

			result := tx.Model(node).
				Where(whereCond, whereArgs...).
				Select("ipv4", "ipv6").
				Updates(&nodeCopy)
			if result.Error != nil {
				return fmt.Errorf("saving node(%d) after backfilling IPs: %w", node.ID, result.Error)
			}
			if result.RowsAffected == 0 {
				return fmt.Errorf("backfill aborted: node(%d) IPs changed during backfill", node.ID)
			}

			return nil
		})
		if err != nil {
			// Roll back any addresses we allocated for this node.
			if needV4 || needV6 {
				if releaseErr := alloc.Release(allocatedV4, allocatedV6); releaseErr != nil {
					log.Warn().Err(releaseErr).Uint64("node.id", node.ID.Uint64()).Msg("failed to release allocated IPs during backfill rollback")
				}
			}

			return ret, err
		}

		// After DB success, release any IPs that should be removed.
		if removeV4 || removeV6 {
			if err := alloc.Release(func() *netip.Addr {
				if removeV4 {
					return node.IPv4
				}
				return nil
			}(), func() *netip.Addr {
				if removeV6 {
					return node.IPv6
				}
				return nil
			}()); err != nil {
				return ret, fmt.Errorf("releasing IPs for node(%d): %w", node.ID, err)
			}
		}
	}

	return ret, nil
}

func addrEqual(a, b *netip.Addr) bool {
	switch {
	case a == nil && b == nil:
		return true
	case a == nil || b == nil:
		return false
	default:
		return *a == *b
	}
}

func addrWhere(v4, v6 *netip.Addr) (string, []any) {
	conds := make([]string, 0, 2)
	args := make([]any, 0, 2)

	if v4 == nil {
		conds = append(conds, "ipv4 IS NULL")
	} else {
		conds = append(conds, "ipv4 = ?")
		args = append(args, v4.String())
	}

	if v6 == nil {
		conds = append(conds, "ipv6 IS NULL")
	} else {
		conds = append(conds, "ipv6 = ?")
		args = append(args, v6.String())
	}

	return strings.Join(conds, " AND "), args
}
