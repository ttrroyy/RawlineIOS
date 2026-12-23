package rlios

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// tunnelResolvers are the servers of a WireGuard profile's "DNS =" (outbound "dns"), as in Rawline and RawlineMobile:
// they take the remote DNS server's place and are asked through the tunnel. The official clients do that too, and a
// router that sends sites past or into its own tunnels by name (Keenetic) has to see the question. IPv4 only, as there.
// In a chain it is the last server's, which the traffic leaves from.
func tunnelResolvers(p Profile) []string {
	if p.Type == "chain" && len(p.Members) > 0 {
		p = p.Members[len(p.Members)-1]
	}
	if p.Outbound == nil || p.Outbound["type"] != "wireguard" {
		return nil
	}
	var values []string
	switch list := p.Outbound["dns"].(type) {
	case string: // typed in the form before it was a list
		values = strings.Split(list, ",")
	case []string:
		values = list
	case []any:
		for _, v := range list {
			values = append(values, str(v))
		}
	}
	var out []string
	for _, v := range values {
		if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && addr.Is4() && !slices.Contains(out, addr.String()) {
			out = append(out, addr.String())
		}
	}
	return out
}

// orderResolvers asks a WireGuard profile's servers in their order: the next one's answer counts only when the one
// before it was silent for 2 seconds or failed. Raced, a public server on the same line would outrun the router.
func orderResolvers(dns map[string]any, resolvers []string, through string) error {
	if len(resolvers) == 0 {
		return nil
	}
	// A stale answer from the cache would keep the question from the router.
	delete(dns, "optimistic")
	if len(resolvers) == 1 || dns["final"] != tagDNSRemote {
		return nil
	}
	servers, _ := dns["servers"].([]any)
	rules, _ := dns["rules"].([]any)
	var answers []any
	for i, address := range resolvers {
		tag := tagDNSRemote
		if i > 0 {
			tag += "-" + strconv.Itoa(i+1)
			server, err := dnsServer(tag, address, through)
			if err != nil {
				return err
			}
			servers = append(servers, server)
		}
		ask := map[string]any{"action": "evaluate", "server": tag, "tag": "tunnel-" + strconv.Itoa(i)}
		if i < len(resolvers)-1 {
			ask["timeout"] = "2s"
		}
		rules = append(rules, ask)
		for _, rcode := range []string{"NOERROR", "NXDOMAIN"} {
			answers = append(answers, map[string]any{"match_response": ask["tag"], "response_rcode": rcode, "action": "respond"})
		}
	}
	dns["servers"], dns["rules"] = servers, append(rules, answers...)
	return nil
}
