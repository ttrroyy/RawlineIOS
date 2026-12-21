package rlios

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestAdminAnswer(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		ok     bool
	}{{200, `{"a":1}`, true}, {200, "", true}, {200, "null", true}, {200, "<html>", false}, {200, `{"error":"нет"}`, false},
		{200, `{"a":`, false}, {500, "", false}} {
		out, err := adminAnswer(&http.Response{StatusCode: c.status, Body: io.NopCloser(strings.NewReader(c.body))})
		if (err == nil) != c.ok || (c.ok && out == nil) {
			t.Errorf("%d %q: %v %v", c.status, c.body, out, err)
		}
	}
}

func TestClipKeepsLetters(t *testing.T) {
	if s := clip(strings.Repeat("ж", 200), 361); !utf8.ValidString(s) || len(s) != 360 {
		t.Fatalf("%d bytes, valid %v", len(s), utf8.ValidString(s))
	}
}
