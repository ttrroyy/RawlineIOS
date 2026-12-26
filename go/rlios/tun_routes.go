package rlios

import "net/netip"

type Prefix struct {
	Address string `json:"address"`
	Prefix  int32  `json:"prefix"`
	Mask    string `json:"mask,omitempty"`
}

// withDNSRoutes adds the tunnel's own DNS servers to its routes when a whole config sends only some addresses through
// it: their queries would leave past the tunnel, to an address that does not exist there.
func withDNSRoutes(routes []Prefix, servers []string, v6 bool) []Prefix {
	if len(routes) == 0 {
		return routes
	}
servers:
	for _, server := range servers {
		ip, err := netip.ParseAddr(server)
		if err != nil || ip.Is6() != v6 {
			continue
		}
		for _, r := range routes {
			if at, err := netip.ParseAddr(r.Address); err == nil && netip.PrefixFrom(at, int(r.Prefix)).Contains(ip) {
				continue servers
			}
		}
		host := Prefix{Address: ip.String(), Prefix: int32(ip.BitLen())}
		if !v6 {
			host.Mask = "255.255.255.255"
		}
		routes = append(routes, host)
	}
	return routes
}
