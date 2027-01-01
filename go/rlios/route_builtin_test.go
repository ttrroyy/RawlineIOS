package rlios

import "testing"

// Every ready-made collection opens without the network, and so does every profile it names.
func TestBuiltinRouteProfiles(t *testing.T) {
	for name, want := range map[string]int{"Profile_Russia": 2, "Profile_Iran": 1, "Profile_China": 2} {
		list, err := parseRouteShare(BuiltinRouteProfile(routeProfilesAddress+name), nil)
		if err != nil || len(list.Remote) != want {
			t.Fatalf("%s: %+v, %v", name, list, err)
		}
		for _, remote := range list.Remote {
			got, err := parseRouteShare(BuiltinRouteProfile(remote.URL), nil)
			if err != nil || got.Profile == nil || len(got.Profile.Rules) == 0 {
				t.Errorf("%s: %+v, %v", remote.URL, got, err)
			}
		}
	}
	if BuiltinRouteProfile("https://example.org/Profile_Russia") != "" || BuiltinRouteProfile(routeProfilesAddress+"../x") != "" {
		t.Error("another address has a built-in copy")
	}
}
