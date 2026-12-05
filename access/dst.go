package access

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

type AddressChecker interface {
	Contains(ip netip.Addr) bool
}

type DstAddrFilter struct {
	checker AddressChecker
	next    Filter
}

type ErrDestinationAddressNotAllowed struct {
	a netip.Addr
}

func (e ErrDestinationAddressNotAllowed) Error() string {
	return fmt.Sprintf("destination address %s is not allowed by destination address filter", e.a.String())
}

func NewDstAddrFilter(checker AddressChecker, next Filter) DstAddrFilter {
	return DstAddrFilter{
		checker: checker,
		next:    next,
	}
}

func (f DstAddrFilter) Access(ctx context.Context, req *http.Request, username, network, address string) error {
	host := address
	var err error
	switch network {
	case "tcp", "udp", "tcp4", "udp4", "tcp6", "udp6":
		// addr:port split required
		host, _, err = net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if host == "" {
			// special case for tcp*/udp* dials - empty host means unspecified address
			switch network {
			case "tcp4", "udp4":
				host = "0.0.0.0"
			default:
				host = "::"
			}
		}
		fallthrough
	default:
		// "ip*" network address family, singular address
		if addr, err := netip.ParseAddr(host); err == nil {
			// literal IP address
			if f.checker.Contains(addr.WithZone("").Unmap()) {
				return ErrDestinationAddressNotAllowed{addr}
			}
		}
	case "unix", "unixgram", "unixpacket":
		// IP addresses are out of question, skip
	}
	return f.next.Access(ctx, req, username, network, address)
}
