package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/coronas2k/labwarden/server/internal/metrics"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// metricsHandler serves the Prometheus text exposition. It sits on the root
// router (scrapers are not browsers), never accepts session cookies, and in
// "bearer" mode asks for Authorization: Bearer with either the dedicated
// LABWARDEN_METRICS_TOKEN or a read-only vxr_ api token.
func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.cfg.MetricsMode != "bearer" {
		// Plain text, not the SPA fallback: a scraper pointed at a disabled
		// endpoint must not get an HTML page with a 200 or a 404.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "metrics disabled\n")
		return
	}
	if !s.metricsAuthorized(w, r) {
		return
	}
	snap, err := s.st.MetricsSnapshot(r.Context())
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	qs, err := s.jobs.Stats(r.Context())
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	sc := s.scan.Status()
	in := metrics.Input{
		Version:         s.cfg.Version,
		Findings:        countsMap(snap.Findings),
		FindingsFixable: snap.Findings.Fixable,
		Vulnerabilities: countsMap(snap.Vulnerabilities),
		KEV:             snap.KEV,
		Hosts:           snap.Hosts,
		Targets:         snap.Targets,
		Images:          snap.Images,
		Queue: map[string]int{
			"queued":       qs.Queued,
			"running":      qs.Running,
			"image_checks": qs.ImageChecks,
		},
		GrypeDBAgeSeconds: -1,
	}
	for _, g := range snap.Groups {
		in.Groups = append(in.Groups, metrics.NameCount{Name: g.Name, Count: g.Count})
	}
	if t, err := time.Parse(time.RFC3339, sc.DBBuilt); err == nil {
		in.GrypeDBReady = true
		if age := int64(time.Since(t).Seconds()); age > 0 {
			in.GrypeDBAgeSeconds = age
		} else {
			in.GrypeDBAgeSeconds = 0
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	metrics.Render(w, in)
}

// metricsAuthorized checks the bearer credential for /metrics. A session
// cookie is never accepted: the endpoint is for scrapers, and a cookie is
// no proof the caller meant to expose the data to it. A configured
// LABWARDEN_METRICS_TOKEN is compared in constant time (on SHA-256 sums, so
// length leaks nothing either); otherwise a vxr_ api token goes through the
// same lookup and lockout as the read endpoints. The token is never logged.
func (s *Server) metricsAuthorized(w http.ResponseWriter, r *http.Request) bool {
	deny := func(code int, msg string) bool {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, msg+"\n")
		return false
	}
	ip := s.clientIP(r)
	tok, ok := strictBearer(r)
	if ok && s.cfg.MetricsToken != "" && !apiTokenRe.MatchString(tok) && s.tokenLimiter.blocked(ip) == 0 {
		a := sha256.Sum256([]byte(tok))
		b := sha256.Sum256([]byte(s.cfg.MetricsToken))
		if subtle.ConstantTimeCompare(a[:], b[:]) == 1 {
			return true
		}
	}
	valid, throttled, err := s.validAPIToken(r)
	if err != nil {
		s.log.Error("verify metrics token", "path", r.URL.Path, "err", err)
		return deny(http.StatusInternalServerError, "internal error")
	}
	if throttled {
		wait := s.tokenLimiter.blocked(ip)
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		return deny(http.StatusTooManyRequests, "too many failed attempts, try again later")
	}
	if !valid {
		return deny(http.StatusUnauthorized, "a bearer token is required")
	}
	return true
}

// countsMap turns a store.Counts into the severity-keyed map the renderer
// wants.
func countsMap(c store.Counts) map[string]int {
	return map[string]int{
		"Critical": c.Critical, "High": c.High, "Medium": c.Medium,
		"Low": c.Low, "Negligible": c.Negligible, "Unknown": c.Unknown,
	}
}
