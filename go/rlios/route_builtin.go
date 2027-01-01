package rlios

import (
	"embed"
	"strings"
)

const routeProfilesAddress = "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/"

// The ready-made route profiles as they were when this version was made, for networks where no mirror answers.
//
//go:embed routeprofiles/*.txt
var routeProfileFiles embed.FS

// BuiltinRouteProfile is the app's own copy of the ready-made profile, or list of them, at address; "" when it has none.
func BuiltinRouteProfile(address string) string {
	name, ok := strings.CutPrefix(address, routeProfilesAddress)
	if !ok || strings.Contains(name, "/") {
		return ""
	}
	text, err := routeProfileFiles.ReadFile("routeprofiles/" + name + ".txt")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(text))
}
