package rlios

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchUnverified(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("asked over http") }))
	defer plain.Close()
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/moved":
			http.Redirect(w, r, "/sub", http.StatusFound)
		case "/gone":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Header().Set("Profile-Title", "t")
			_, _ = w.Write([]byte("trojan://a@h:1#" + r.UserAgent()))
		}
	}))
	defer site.Close()
	if _, err := http.Get(site.URL); err == nil {
		t.Fatal("the certificate should not be valid")
	}
	text, err := FetchUnverified(site.URL+"/moved", `{"User-Agent":"me"}`, 30)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Status    int
		Headers   map[string]string
		Body, URL string
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil || got.Status != 200 || got.Headers["Profile-Title"] != "t" || got.Body != "trojan://a@h:1#me" || got.URL != site.URL+"/sub" {
		t.Errorf("%+v %v", got, err)
	}
	if text, err := FetchUnverified(site.URL+"/gone", "{}", 30); err != nil || !strings.Contains(text, `"status":404`) {
		t.Error(text, err)
	}
	for _, address := range []string{site.URL + "/down", plain.URL} {
		if _, err := FetchUnverified(address, "{}", 30); err == nil {
			t.Error("went to http: " + address)
		}
	}
	if _, err := http.Get(site.URL); err == nil {
		t.Error("the check is off for others too")
	}
}
