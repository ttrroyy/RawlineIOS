package rlios

import "strings"

// frontHop is what a server's config names as the way to it: a server, or something that only passes traffic on
// (Xray's freedom that cuts the TLS hello, sing-box's direct), whose own way then counts.
type frontHop struct {
	profile Profile
	pass    bool
	next    string
}

// throughFront puts the servers p is reached through in front of it, as a chain. A way this app cannot follow
// makes p unsupported: dialled without it, the server would see the user's own address.
func throughFront(p Profile, first string, find func(tag string) (frontHop, bool)) Profile {
	hops, seen := []Profile{p}, map[string]bool{}
	for tag := first; tag != ""; {
		hop, ok := find(tag)
		if !ok || seen[tag] || !hop.pass && (!hop.profile.Supported || len(hop.profile.Members) > 0) {
			p.Supported = false
			p.Note = "Подключается через «" + tag + "», а этот узел не удалось импортировать. Напрямую сервер не запускается, чтобы не раскрыть ваш адрес."
			return p
		}
		seen[tag] = true
		if !hop.pass {
			hops = append([]Profile{hop.profile}, hops...)
		}
		tag = hop.next
	}
	if len(hops) == 1 {
		return p
	}
	return Profile{Name: p.Name, Type: "chain", Members: hops, Supported: true, Note: p.Note}
}

func isPassThrough(kind string) bool {
	kind = strings.ToLower(kind)
	return kind == "freedom" || kind == "direct"
}
