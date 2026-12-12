// Package metrics renders the /metrics endpoint in the Prometheus text
// exposition format (version 0.0.4). It is hand-written on purpose: the
// label sets are fixed and small, so pulling in a client library would add
// a dependency for a few dozen lines of output.
//
// Cardinality is kept low by contract: every label value comes from a
// fixed list (severities, host and image statuses, queue states) or from
// host group names, which are the only dynamic label and are bounded by
// the fleet itself. No host names, target names, image names or
// vulnerability IDs ever become label values.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Severities is the fixed label set of labwarden_findings and
// labwarden_vulnerabilities: each one is always emitted, 0 included.
var Severities = []string{"Critical", "High", "Medium", "Low", "Negligible", "Unknown"}

// ImageStatuses is the fixed label set of labwarden_images. It mirrors
// store.ImageStatuses; the api layer counts with the same status SQL as
// the Images page, so the values stay in step.
var ImageStatuses = []string{"local", "pinned", "unchecked", "current", "outdated", "not_found", "error"}

// HostStatuses is the fixed label set of labwarden_hosts.
var HostStatuses = []string{"ok", "stale", "failing"}

// QueueStates is the label set of labwarden_queue_jobs: jobs waiting, jobs
// running, and image update checks queued or running.
var QueueStates = []string{"queued", "running", "image_checks"}

// NameCount is one labwarden_group_findings sample.
type NameCount struct {
	Name  string
	Count int
}

// Input is everything one render needs. The api layer gathers it from the
// store, the job queue and the scanner so the renderer stays pure.
type Input struct {
	Version string

	Findings        map[string]int // active findings by severity
	FindingsFixable int            // active findings with a released fix

	Vulnerabilities map[string]int // active unique vulnerabilities by severity
	KEV             int            // active unique known-exploited vulnerabilities

	Groups []NameCount // active findings per host group; sorted on render

	Hosts   map[string]int // by status: ok, stale, failing
	Targets int            // active (non-retired) targets
	Images  map[string]int // running images by check status

	GrypeDBReady      bool  // a vulnerability DB is in place
	GrypeDBAgeSeconds int64 // age of that DB; negative: not emitted

	Queue map[string]int // jobs by state
}

// escLabel escapes a label value for the 0.0.4 format: backslash, double
// quote and newline.
var escLabel = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func head(w io.Writer, name, help string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
}

func sample(w io.Writer, name, labels string, v int64) {
	if labels != "" {
		fmt.Fprintf(w, "%s{%s} %d\n", name, labels, v)
		return
	}
	fmt.Fprintf(w, "%s %d\n", name, v)
}

func gauge(w io.Writer, name, help string, v int64) {
	head(w, name, help)
	sample(w, name, "", v)
}

// Render writes the exposition in a deterministic order, with the fixed
// label sets emitted in full so an empty fleet still produces every series.
func Render(w io.Writer, in Input) {
	head(w, "labwarden_info", "LabWarden build information.")
	sample(w, "labwarden_info", fmt.Sprintf(`version="%s"`, escLabel.Replace(in.Version)), 1)

	head(w, "labwarden_findings", "Active findings (status open or acknowledged) by severity.")
	for _, sev := range Severities {
		sample(w, "labwarden_findings", fmt.Sprintf(`severity="%s"`, sev), int64(in.Findings[sev]))
	}
	gauge(w, "labwarden_findings_fixable", "Active findings with a released fix.", int64(in.FindingsFixable))

	head(w, "labwarden_vulnerabilities", "Active unique vulnerabilities by severity.")
	for _, sev := range Severities {
		sample(w, "labwarden_vulnerabilities", fmt.Sprintf(`severity="%s"`, sev), int64(in.Vulnerabilities[sev]))
	}
	gauge(w, "labwarden_kev_vulnerabilities", "Active unique vulnerabilities on the CISA KEV list.", int64(in.KEV))

	if len(in.Groups) > 0 {
		head(w, "labwarden_group_findings", "Active findings per host group.")
		groups := append([]NameCount{}, in.Groups...)
		sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
		for _, g := range groups {
			sample(w, "labwarden_group_findings", fmt.Sprintf(`group="%s"`, escLabel.Replace(g.Name)), int64(g.Count))
		}
	}

	head(w, "labwarden_hosts", "Hosts by health status.")
	for _, st := range HostStatuses {
		sample(w, "labwarden_hosts", fmt.Sprintf(`status="%s"`, st), int64(in.Hosts[st]))
	}
	gauge(w, "labwarden_targets", "Active (non-retired) scan targets.", int64(in.Targets))

	head(w, "labwarden_images", "Running container images by upstream check status.")
	for _, st := range ImageStatuses {
		sample(w, "labwarden_images", fmt.Sprintf(`status="%s"`, st), int64(in.Images[st]))
	}

	ready := int64(0)
	if in.GrypeDBReady {
		ready = 1
	}
	gauge(w, "labwarden_grype_db_ready", "Whether a Grype vulnerability database is in place.", ready)
	if in.GrypeDBAgeSeconds >= 0 {
		gauge(w, "labwarden_grype_db_age_seconds", "Age of the Grype vulnerability database in seconds.", in.GrypeDBAgeSeconds)
	}

	head(w, "labwarden_queue_jobs", "Background jobs by state.")
	for _, st := range QueueStates {
		sample(w, "labwarden_queue_jobs", fmt.Sprintf(`state="%s"`, st), int64(in.Queue[st]))
	}
}
