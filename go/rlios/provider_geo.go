package rlios

// A provider's own geo files (the Geoipurl and Geositeurl of its routing profile): its categories, such as
// geoip:whitelist, are in no public catalogue. The app downloads the files and keeps only the lists the routing names,
// as rule-sets the tunnel reads (RawlineMobile's ProviderGeoAssets); the files themselves are too big to keep.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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

// providerGeoSet is the list from the provider's file, nil when it names none or it has not been fetched yet.
func providerGeoSet(route *ProviderRoute, tag string) map[string]any {
	link, _, _ := providerGeoSource(route, tag)
	if link == "" || dataDir == "" {
		return nil
	}
	name := providerGeoName(link, tag)
	if _, err := os.Stat(filepath.Join(dataDir, filepath.FromSlash(name))); err != nil {
		return nil
	}
	return map[string]any{"type": "local", "tag": tag, "format": "binary", "path": name}
}
