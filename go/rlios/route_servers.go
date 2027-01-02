package rlios

import (
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
)

// RouteServer is a server a rule of the route profile sends its connections through (RawlineMobile's rule
// outbound "[group] server"), with the accounts its native transport runs on: they may differ from the
// selected server's.
type RouteServer struct {
	Profile    Profile     `json:"profile"`
	VKAccount  *VKAccount  `json:"vk_account,omitempty"`
	MAXAccount *MAXAccount `json:"max_account,omitempty"`
}

// RouteServerTag is the outbound tag of the n-th rule server (from 0), in the order the rules name them.
func RouteServerTag(n int) string { return "route-" + strconv.Itoa(n+1) }

// addRouteServers puts each server the rules in use name into the set, once however many rules name it, and
// marks the rules with its tag; names are theirs, in tag order. A rule whose server is gone stops the start: sent through another server
// instead, its traffic would leave where the user did not want it to.
func (s *proxySet) addRouteServers(main Profile, route *ProviderRoute, settings Settings) (names []string, err error) {
	tags := map[string]string{}
	running := []Profile{main}
	for i := range route.Rules {
		r := &route.Rules[i]
		if r.Server == "" || r.Disabled || r.empty() || r.Action == "direct" || r.Action == "block" {
			continue
		}
		if tag, ok := tags[r.Server]; ok {
			r.outbound = tag
			continue
		}
		server, ok := settings.RouteServers[r.Server]
		if !ok {
			return nil, fmt.Errorf("правило «%s»: его сервер удалён. Выберите другой в профиле маршрутизации", r.Name)
		}
		// A WARP that runs already, for everything or for a rule before: one identity cannot hold two sessions.
		// What comes after it in a chain dials through it as it runs.
		rest, via := pastRunningWarp(s.warps, server.Profile)
		if via != "" {
			if rest == nil {
				tags[r.Server], r.outbound = via, via
				continue
			}
			rest.Name = server.Profile.Name
			server.Profile = *rest
		}
		asked := settings.RouteServers[r.Server].Profile
		name := firstNonEmpty(server.Profile.Name, server.Profile.Type)
		for _, other := range running {
			if sharesSession(other, server.Profile) {
				return nil, fmt.Errorf("правило «%s»: сервер «%s» работает в той же сессии, что и «%s», вместе они не запустятся",
					r.Name, name, firstNonEmpty(other.Name, other.Type))
			}
		}
		// In a set of its own first, so its transports get this server's accounts and not the main one's.
		one := proxySet{running: maps.Clone(s.warps)}
		tag := RouteServerTag(len(names))
		if err := one.add(server.Profile, tag, via); err != nil {
			return nil, fmt.Errorf("правило «%s»: %w", r.Name, err)
		}
		own := settings
		own.VKAccount, own.MAXAccount = server.VKAccount, server.MAXAccount
		for n := range one.carriers {
			if err := bindAccount(&one.carriers[n], own); err != nil {
				return nil, fmt.Errorf("правило «%s»: %w", r.Name, err)
			}
		}
		s.outbounds = append(s.outbounds, one.outbounds...)
		s.endpoints = append(s.endpoints, one.endpoints...)
		s.xrayIn = append(s.xrayIn, one.xrayIn...)
		s.xrayOut = append(s.xrayOut, one.xrayOut...)
		s.xrayRules = append(s.xrayRules, one.xrayRules...)
		s.backIn, s.backRules = append(s.backIn, one.backIn...), append(s.backRules, one.backRules...)
		s.carriers = append(s.carriers, one.carriers...)
		s.running = one.running
		s.noteWarps(server.Profile, tag)
		s.running = nil
		s.noteTest(asked, tag)
		tags[r.Server], r.outbound = tag, tag
		running = append(running, server.Profile)
		names = append(names, name)
	}
	return names, nil
}

// sharesSession is SharesRemoteSession for two servers or groups: any member of one with any of the other.
func sharesSession(a, b Profile) bool {
	members := func(p Profile) []Profile {
		if len(p.Members) > 0 {
			return p.Members
		}
		return []Profile{p}
	}
	for _, x := range members(a) {
		for _, y := range members(b) {
			// Only one AIVPN session fits in a process (carrier_aivpn_core.go).
			if x.Type == "aivpn" && y.Type == "aivpn" {
				return true
			}
			if x.Carrier == nil || y.Carrier == nil || x.Type != y.Type {
				continue
			}
			i, _ := json.Marshal(x)
			j, _ := json.Marshal(y)
			if SharesRemoteSession(string(i), string(j)) {
				return true
			}
		}
	}
	return false
}
