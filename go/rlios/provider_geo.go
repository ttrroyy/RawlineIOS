package rlios

// A provider's own geo files (the Geoipurl and Geositeurl of its routing profile): its categories, such as
// geoip:whitelist, are in no public catalogue. The app downloads the files and keeps only the lists the routing names,
// as rule-sets the tunnel reads (RawlineMobile's ProviderGeoAssets); the files themselves are too big to keep.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const providerGeoDir = "provider-geo"

// providerGeoSource is the address of the file that has the list, its kind and category.
func providerGeoSource(route *ProviderRoute, tag string) (link, kind, category string) {
	kind, category, _ = strings.Cut(tag, "-")
	switch {
	case category == "" || !geoTag(tag):
		return "", "", ""
	case kind == "geoip":
		return route.GeoIPURL, kind, category
	case kind == "geosite":
		return route.GeoSiteURL, kind, category
	}
	return "", "", ""
}

// providerGeoName is the list's file under the core's base path.
func providerGeoName(link, tag string) string {
	sum := sha256.Sum256([]byte(link + "\n" + tag))
	return providerGeoDir + "/" + hex.EncodeToString(sum[:12]) + ".srs"
}

// emptyGeoList: the file is the mark of a list the provider does not have, or a write cut short.
func emptyGeoList(path string, info os.FileInfo) bool {
	empty := emptyRuleSet()
	if info.Size() == 0 {
		return true
	}
	if info.Size() != int64(len(empty)) {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && bytes.Equal(data, empty)
}

// providerGeoSet is the list from the provider's file, nil when it names none, it has not been fetched yet or the
// provider does not have it: the public catalogue may.
func providerGeoSet(route *ProviderRoute, tag string) map[string]any {
	link, _, _ := providerGeoSource(route, tag)
	if link == "" || dataDir == "" {
		return nil
	}
	name := providerGeoName(link, tag)
	path := filepath.Join(dataDir, filepath.FromSlash(name))
	if info, err := os.Stat(path); err != nil || emptyGeoList(path, info) {
		return nil
	}
	return map[string]any{"type": "local", "tag": tag, "format": "binary", "path": name}
}

// lostList: the provider's file does not have the list the rule names, and no public catalogue does.
func lostList(route *ProviderRoute, tag string, bundled []string) bool {
	link, _, _ := providerGeoSource(route, tag)
	if link == "" || dataDir == "" {
		return false
	}
	path := filepath.Join(dataDir, filepath.FromSlash(providerGeoName(link, tag)))
	if info, err := os.Stat(path); err == nil && !emptyGeoList(path, info) {
		return false
	}
	return ruleSetLink(tag) == "" && !slices.Contains(bundled, tag)
}

// withoutLostLists takes the lists that cannot be had out of the rules (RawlineMobile's ProviderGeoAssets.dropLost). A
// rule left without sites and addresses goes, or it would match everything, and an inverted one goes whole. When
// sites meant for the server lost their list and the rest goes direct, the rest goes through the server too: they
// must not leave past it unnoticed.
func withoutLostLists(route *ProviderRoute, bundled []string) *ProviderRoute {
	out := *route
	out.Rules = nil
	proxy := false
	for _, r := range route.Rules {
		kept := make([]string, 0, len(r.RuleSet))
		for _, tag := range r.RuleSet {
			if r.Disabled || !lostList(route, tag, bundled) {
				kept = append(kept, tag)
			}
		}
		if len(kept) != len(r.RuleSet) {
			r.RuleSet = kept
			// Of "everything but this list goes direct" nothing is known now either.
			proxy = proxy || r.Action == "direct" && r.Invert || r.Action != "direct" && r.Action != "block"
			sites := len(r.Domain) + len(r.DomainSuffix) + len(r.DomainKeyword) + len(r.DomainRegex) + len(r.IPCIDR) + len(kept)
			if r.Invert || sites == 0 && !r.IPIsPrivate {
				continue
			}
		}
		out.Rules = append(out.Rules, r)
	}
	if proxy {
		out.GlobalProxy = true
	}
	return &out
}
