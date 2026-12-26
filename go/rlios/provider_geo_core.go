//go:build rlios_core && darwin

package rlios

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"RawlineCore/internal/providergeo"
)

const providerGeoAge = 7 * 24 * time.Hour

var providerGeoFetch sync.Mutex

// FetchProviderGeo gets the lists a provider's routing (ParseProviderRouteJSON) takes from its own files, those
// missing or older than a week. For the app only: a file may be tens of megabytes. What is there stays on a failure.
func FetchProviderGeo(routeJSON string) error {
	var route ProviderRoute
	if err := json.Unmarshal([]byte(routeJSON), &route); err != nil {
		return err
	}
	if dataDir == "" {
		return errors.New("no data folder")
	}
	providerGeoFetch.Lock()
	defer providerGeoFetch.Unlock()
	need := map[string]map[string]string{} // address -> tag -> file
	for _, rule := range route.Rules {
		for _, tag := range rule.RuleSet {
			link, _, _ := providerGeoSource(&route, tag)
			if link == "" {
				continue
			}
			file := filepath.Join(dataDir, filepath.FromSlash(providerGeoName(link, tag)))
			if info, err := os.Stat(file); err == nil && info.Size() > 0 && time.Since(info.ModTime()) < providerGeoAge {
				continue
			}
			if need[link] == nil {
				need[link] = map[string]string{}
			}
			need[link][tag] = file
		}
	}
	if len(need) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dataDir, providerGeoDir), 0o755); err != nil {
		return err
	}
	var failed []error
	for link, lists := range need {
		if err := fetchGeoLists(link, lists); err != nil {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

func fetchGeoLists(link string, lists map[string]string) error {
	client := &http.Client{Timeout: 3 * time.Minute}
	response, err := client.Get(link)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("geo: HTTP %d", response.StatusCode)
	}
	file, err := os.CreateTemp(filepath.Join(dataDir, providerGeoDir), "geo-*.dat")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	size, err := io.Copy(file, io.LimitReader(response.Body, providergeo.MaxFileSize+1))
	if closed := file.Close(); err == nil {
		err = closed
	}
	if err == nil && size > providergeo.MaxFileSize {
		err = errors.New("geo: the file is too large")
	}
	if err == nil {
		err = providergeo.Validate(file.Name())
	}
	if err != nil {
		return err
	}
	var failed []error
	for tag, target := range lists {
		kind, category, _ := strings.Cut(tag, "-")
		if err := providergeo.Convert(file.Name(), target, kind, category); err != nil {
			// A category the provider's file does not have matches nothing; without a file of its own the whole
			// download would run again at every connection.
			if info, missing := os.Stat(target); missing != nil || info.Size() == 0 {
				_ = os.WriteFile(target, emptyRuleSet(), 0o644)
			} else {
				_ = os.Chtimes(target, time.Now(), time.Now())
			}
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}
