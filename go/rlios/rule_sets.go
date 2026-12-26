package rlios

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ruleSetList is RawlineMobile's rule-set catalogue (srslist.h of throneproj/routeprofiles): one name a line, with
// its address only when that is not MetaCubeX's own for the name. Kept as text and searched in place: a map of
// 2300 entries would stay in the extension's 50 MB.
//
//go:embed rulesets.txt
var ruleSetList string

// RuleSetNames lists the catalogue's names, one a line, for the app's picker.
func RuleSetNames() string {
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(ruleSetList), "\n") {
		name, _, _ := strings.Cut(line, " ")
		b.WriteString(name)
		b.WriteByte('\n')
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// ruleSetLink is the catalogue's address for a name, "" for one it does not have.
func ruleSetLink(name string) string {
	if name == "" || strings.ContainsAny(name, " \n") {
		return ""
	}
	i := 0
	if !strings.HasPrefix(ruleSetList, name+"\n") {
		if i = strings.Index(ruleSetList, "\n"+name+"\n"); i < 0 {
			if i = strings.Index(ruleSetList, "\n"+name+" "); i < 0 {
				return ""
			}
			line, _, _ := strings.Cut(ruleSetList[i+len(name)+2:], "\n")
			return line
		}
	}
	kind, rest, _ := strings.Cut(name, "-")
	return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/" + kind + "/" + rest + ".srs"
}

// mirrorLink is RawlineMobile's ruleset_mirror: a raw.githubusercontent.com address through one of jsDelivr's
// hosts; 0 is GitHub itself.
func mirrorLink(link string, mirror int) string {
	hosts := []string{"", "testingcf", "gcore", "quantil", "fastly", "cdn"}
	u, err := url.Parse(link)
	if err != nil || mirror <= 0 || mirror >= len(hosts) || u.Host != "raw.githubusercontent.com" {
		return link
	}
	parts := strings.SplitN(strings.TrimPrefix(u.EscapedPath(), "/"), "/", 4)
	if len(parts) < 4 {
		return link
	}
	return "https://" + hosts[mirror] + ".jsdelivr.net/gh/" + parts[0] + "/" + parts[1] + "@" + parts[2] + "/" + parts[3]
}

// MirrorLink is mirrorLink for the app's own downloads (remote route profiles).
func MirrorLink(link string, mirror int) string { return mirrorLink(link, mirror) }

const (
	adblockTag = "rawline-adblocksingbox"
	adblockURL = "https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs"
	// What a list that has never been downloaded starts as, in the core's base path (placeRuleSets).
	emptyRuleSetBinary = "empty-rule-set.srs"
	emptyRuleSetSource = "empty-rule-set.json"
	// The same for a list that must hold everything until then (matchUntilLoaded).
	matchRuleSetBinary = "match-rule-set.srs"
	matchRuleSetSource = "match-rule-set.json"
	// No host has it, so "not this word in the name" is everything.
	matchNothing = "rawline.invalid"
)

func emptyRuleSet() []byte { return binaryRuleSet([]byte{0}) }

// matchRuleSet has one rule: a default one (0) with a single domain keyword (item 3), then the end (255) and "invert".
func matchRuleSet() []byte {
	return binaryRuleSet(slices.Concat([]byte{1, 0, 3, 1, byte(len(matchNothing))}, []byte(matchNothing), []byte{255, 1}))
}

// MatchRuleSet is that list for the check against the core's own reader (go/rlcheck).
func MatchRuleSet() []byte { return matchRuleSet() }

func binaryRuleSet(rules []byte) []byte {
	var binary bytes.Buffer
	binary.WriteString("SRS\x01") // sing-box common/srs: the magic, version 1, then deflated: the number of rules and them
	w := zlib.NewWriter(&binary)
	w.Write(rules)
	w.Close()
	return binary.Bytes()
}

// writeEmptyRuleSets puts the lists to start with where remoteRuleSet's initial_path looks for them.
func writeEmptyRuleSets(dir string) error {
	for name, data := range map[string][]byte{
		emptyRuleSetBinary: emptyRuleSet(), emptyRuleSetSource: []byte(`{"version":1,"rules":[]}`),
		matchRuleSetBinary: matchRuleSet(), matchRuleSetSource: []byte(`{"version":1,"rules":[{"domain_keyword":["` + matchNothing + `"],"invert":true}]}`),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// placeRuleSets makes the lists' own files absolute: they lie in the base path, and the core looks for a relative
// name in its working path, where there are none. Every list then had to be downloaded before the connection, and
// one the provider or the mirror did not have (404) stopped it. A provider's list whose file is gone (local) becomes
// an empty one for the same reason.
func placeRuleSets(core map[string]any, dir string) {
	route, _ := core["route"].(map[string]any)
	list, _ := route["rule_set"].([]any)
	if dir == "" {
		return
	}
	for _, item := range list {
		rs, _ := item.(map[string]any)
		for _, key := range []string{"initial_path", "path"} {
			name := str(rs[key])
			if name == "" || filepath.IsAbs(name) {
				continue
			}
			path := filepath.Join(dir, filepath.FromSlash(name))
			if _, err := os.Stat(path); err != nil {
				empty := emptyRuleSetBinary
				if name == matchRuleSetBinary || name == matchRuleSetSource {
					empty = name
				} else if rs["format"] == "source" {
					empty = emptyRuleSetSource
				}
				path = filepath.Join(dir, empty)
				if _, err := os.Stat(path); err != nil {
					_ = writeEmptyRuleSets(dir) // the app checks a config before any tunnel has run
				}
			}
			rs[key] = path
		}
	}
}

// bundledRuleSetDir is where the app copies the lists it was built with (scripts/fetch_rulesets.sh), under the core's
// base path.
const bundledRuleSetDir = "rule-sets"

// startFromBundled gives each list that came with the app its copy to start from: the rules hold from the first
// start, before anything is downloaded. The core loads it only while it has no newer one of its own.
func startFromBundled(ruleSets []any, bundled []string) {
	for _, item := range ruleSets {
		rs := item.(map[string]any)
		if tag := str(rs["tag"]); rs["type"] == "remote" && rs["format"] == "binary" && slices.Contains(bundled, tag) {
			rs["initial_path"] = bundledRuleSetDir + "/" + tag + ".srs"
		}
	}
}

// pendingGuards are the lists that must match everything until they are downloaded: an empty one would send traffic
// meant for the server past it. These are the lists of a rule to a server while the rest goes direct, and of
// "everything but this list goes direct" (Rawline's protectPendingRuleSets). One that another rule needs as it is, a
// refusal among them, stays empty. final is "" when the rest is refused: a list to a server needs no guard then.
func pendingGuards(rules []any, final string) map[string]bool {
	guarded, plain := map[string]bool{}, map[string]bool{}
	for _, item := range rules {
		rule, _ := item.(map[string]any)
		to, inverted := str(rule["outbound"]), rule["invert"] == true
		for _, tag := range ruleSetTags(rule["rule_set"]) {
			switch {
			case to == tagDirect && inverted, to != "" && to != tagDirect && !inverted && final == tagDirect:
				guarded[tag] = true
			default:
				plain[tag] = true
			}
		}
	}
	for tag := range plain {
		delete(guarded, tag)
	}
	return guarded
}

// matchUntilLoaded gives the guarded lists that would start empty one that matches everything. The core replaces it
// by itself when the download is done, and does not read it when it has the list from an earlier one.
func matchUntilLoaded(ruleSets []any, guarded map[string]bool) {
	for _, item := range ruleSets {
		rs := item.(map[string]any)
		if !guarded[str(rs["tag"])] {
			continue
		}
		switch rs["initial_path"] {
		case emptyRuleSetBinary:
			rs["initial_path"] = matchRuleSetBinary
		case emptyRuleSetSource:
			rs["initial_path"] = matchRuleSetSource
		}
	}
}

// splitDirectDNSLists gives the DNS rules to the direct server lists of their own where the shared one matches
// everything until it is loaded: every name would be asked past the server until then.
func splitDirectDNSLists(ruleSets []any, dns map[string]any) []any {
	waiting := map[string]map[string]any{}
	for _, item := range ruleSets {
		rs := item.(map[string]any)
		if p := rs["initial_path"]; p == matchRuleSetBinary || p == matchRuleSetSource {
			waiting[str(rs["tag"])] = rs
		}
	}
	direct := map[string]bool{}
	servers, _ := dns["servers"].([]any)
	for _, item := range servers {
		if server, _ := item.(map[string]any); server != nil && server["type"] != "fakeip" && str(server["detour"]) == "" {
			direct[str(server["tag"])] = true
		}
	}
	rules, _ := dns["rules"].([]any)
	made := map[string]bool{}
	for i, item := range rules {
		rule, _ := item.(map[string]any)
		tags := ruleSetTags(rule["rule_set"])
		server := str(rule["server"])
		if server == "" && i+1 < len(rules) {
			// The AAAA guard of the rule after it (dnsRoute) goes by the same lists as that one.
			if next, _ := rules[i+1].(map[string]any); slices.Equal(tags, ruleSetTags(next["rule_set"])) {
				server = str(next["server"])
			}
		}
		if server != "" && !direct[server] {
			continue
		}
		own := make([]string, len(tags))
		for i, tag := range tags {
			own[i] = tag
			rs := waiting[tag]
			if rs == nil {
				continue
			}
			own[i] = tag + "-dns"
			if made[tag] {
				continue
			}
			made[tag] = true
			alone := copyMap(rs)
			alone["tag"], alone["initial_path"] = own[i], emptyRuleSetBinary
			if rs["initial_path"] == matchRuleSetSource {
				alone["initial_path"] = emptyRuleSetSource
			}
			ruleSets = append(ruleSets, alone)
		}
		if len(tags) > 0 {
			rule["rule_set"] = own
		}
	}
	return ruleSets
}

func ruleSetTags(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case string:
		return []string{list}
	case []any:
		var out []string
		for _, item := range list {
			out = append(out, str(item))
		}
		return out
	}
	return nil
}
