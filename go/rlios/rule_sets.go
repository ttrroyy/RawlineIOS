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
)

func emptyRuleSet() []byte {
	var binary bytes.Buffer
	binary.WriteString("SRS\x01") // sing-box common/srs: the magic, version 1, then deflated: no rules
	w := zlib.NewWriter(&binary)
	w.Write([]byte{0})
	w.Close()
	return binary.Bytes()
}

// writeEmptyRuleSets puts the empty lists where remoteRuleSet's initial_path looks for them.
func writeEmptyRuleSets(dir string) error {
	if err := os.WriteFile(filepath.Join(dir, emptyRuleSetBinary), emptyRuleSet(), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, emptyRuleSetSource), []byte(`{"version":1,"rules":[]}`), 0o644)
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
				if rs["format"] == "source" {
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
