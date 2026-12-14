package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// exportSBOM streams a target's stored Syft JSON SBOM as a download. It is
// session-only (see the route): a raw SBOM is the target's full package
// inventory, which read-only vxr_ tokens must not see. The stream is
// decompressed on the fly with a bounded size cap, so a corrupt or hostile
// file fails instead of filling memory.
func (s *Server) exportSBOM(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	info, err := s.st.TargetSBOMExport(r.Context(), id)
	if err != nil {
		s.storeErr(w, r, err)
		return
	}
	if info.Retired {
		writeErr(w, http.StatusNotFound, "target is retired")
		return
	}
	if info.SHA256 == "" || s.cfg.SBOMs == nil {
		writeErr(w, http.StatusNotFound, "no SBOM stored for this target")
		return
	}
	rc, err := s.cfg.SBOMs.Open(info.SHA256, s.cfg.MaxReportMB*4<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "no SBOM stored for this target")
			return
		}
		s.log.Error("open sbom", "path", r.URL.Path, "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer rc.Close()
	name := fmt.Sprintf("labwarden-%s-%s.syft.json", slug(info.HostName, "host"), slug(info.TargetName, "target"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if _, err := io.Copy(w, rc); err != nil {
		// Headers are already sent: abort the HTTP stream so the client sees a
		// failed transfer instead of a clean EOF on a truncated JSON body.
		s.log.Warn("sbom export interrupted", "path", r.URL.Path, "err", err)
		panic(http.ErrAbortHandler)
	}
}

var slugBad = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// slug makes a host or target name safe for a Content-Disposition filename:
// anything outside [A-Za-z0-9._-] becomes a dash (so no quotes, spaces or
// CRLF can break the header), ".." collapses (no path tricks), the result
// is trimmed and capped, and an empty one falls back to def.
func slug(s, def string) string {
	s = slugBad.ReplaceAllString(s, "-")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", "-")
	}
	s = strings.Trim(s, ".-")
	if len(s) > 64 {
		s = strings.Trim(s[:64], ".-")
	}
	if s == "" {
		return def
	}
	return s
}
