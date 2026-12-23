package rlios

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const subscriptionLimit = 64 << 20

// FetchUnverified loads one subscription without checking its site's certificate, for the switch in that subscription's
// settings: iOS's own loader refuses to. headersJSON is an object of request headers. Returns
// {"status", "headers", "body", "url"}, the URL being the last one after redirects; none may leave https.
func FetchUnverified(address, headersJSON string, timeoutSeconds int) (string, error) {
	if !strings.HasPrefix(strings.ToLower(address), "https://") {
		return "", errors.New("подписка без проверки сертификата загружается только по https")
	}
	var headers map[string]string
	if err := json.Unmarshal([]byte(headersJSON), &headers); err != nil {
		return "", fmt.Errorf("headers: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(min(max(timeoutSeconds, 5), 300))*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	// Its own transport: no other request of the app goes over these connections.
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if next.URL.Scheme != "https" {
			return errors.New("подписка перенаправляет с https на http")
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, subscriptionLimit+1))
	if err != nil {
		return "", err
	}
	if len(body) > subscriptionLimit {
		return "", errors.New("подписка больше 64 МБ")
	}
	got := map[string]string{}
	for k, v := range response.Header {
		got[k] = strings.Join(v, ", ")
	}
	out, err := json.Marshal(map[string]any{"status": response.StatusCode, "headers": got, "body": string(body), "url": response.Request.URL.String()})
	return string(out), err
}
