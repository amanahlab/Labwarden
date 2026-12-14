package api

import (
	"fmt"
	"net/http"
	"regexp"
	"time"
)

// Read-only api tokens (vxr_…) let a dashboard, scraper or CLI read the GET
// allowlist in requireRead without holding an admin session. They are
// created and revoked here, behind requireSession; the plaintext is shown
// once at creation and never logged.

// rejectedTokenEvery bounds the "rejected api token" events per client.
const rejectedTokenEvery = 10 * time.Minute

// apiTokenRe is the only bearer shape requireRead looks up in the store;
// anything else (vxa_, vxe_ or garbage) is refused without a query.
var apiTokenRe = regexp.MustCompile(`^vxr_[0-9a-f]{64}$`)

func (s *Server) listAPITokens(w http.ResponseWriter, r *http.Request) {
	out, err := s.st.ListAPITokens(r.Context())
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string `json:"name"`
		TTLHours *int   `json:"ttl_hours"` // 0: never expires; default 24
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ttl := 24
	if body.TTLHours != nil {
		ttl = *body.TTLHours
	}
	if ttl < 0 || ttl > 87600 {
		writeErr(w, http.StatusBadRequest, "ttl_hours must be 0-87600")
		return
	}
	t, plain, err := s.st.CreateAPIToken(r.Context(), body.Name, time.Duration(ttl)*time.Hour)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.event(r, "info", "auth", "", "", "api token created: "+t.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"token": t, "value": plain})
}

func (s *Server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.st.RevokeAPIToken(r.Context(), id); err != nil {
		s.storeErr(w, r, err)
		return
	}
	s.event(r, "warn", "auth", "", "", fmt.Sprintf("api token #%d revoked", id))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
