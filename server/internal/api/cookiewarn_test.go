package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// loginLog signs in twice through srv's handler, over https or not, and
// returns what the server logged.
func loginLog(t *testing.T, cookieSecure, https bool) string {
	t.Helper()
	srv, _ := newTestAPI(t, func(c *Config) { c.CookieSecure = cookieSecure })
	var buf bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&buf, nil))
	h := srv.Handler()
	body, _ := json.Marshal(map[string]string{"password": testPassword})
	for range 2 {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if https {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login: status %d", rec.Code)
		}
		for _, c := range rec.Result().Cookies() {
			if strings.Contains(buf.String(), c.Value) {
				t.Fatal("log contains the session cookie value")
			}
		}
	}
	if strings.Contains(buf.String(), testPassword) {
		t.Fatal("log contains the password")
	}
	return buf.String()
}

func TestSecureCookieOverHTTPWarnsOnce(t *testing.T) {
	cases := []struct {
		name                string
		cookieSecure, https bool
		want                int
	}{
		{"secure over http", true, false, 1},
		{"secure over https", true, true, 0},
		{"setting off over http", false, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := loginLog(t, tc.cookieSecure, tc.https)
			got := 0
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "level=WARN") && strings.Contains(line, "LABWARDEN_COOKIE_SECURE is on") {
					got++
				}
			}
			if got != tc.want {
				t.Fatalf("got %d warnings, want %d; log:\n%s", got, tc.want, out)
			}
		})
	}
}
