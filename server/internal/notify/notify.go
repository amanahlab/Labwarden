// Package notify sends webhook alerts when scans turn up new serious findings.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// Formats: "json" posts {title, text, content, message, ...}, which Slack,
// Discord, Mattermost, Gotify and generic receivers accept; "ntfy" posts plain
// text with ntfy's Title/Priority/Tags headers.
var Formats = map[string]bool{"json": true, "ntfy": true}

type Config struct {
	URL         string // webhook URL; empty disables notifications. Never logged: it often embeds a secret.
	Format      string // json | ntfy
	MinSeverity string // Critical | High | Medium | Low
	KEV         bool   // also alert on known-exploited findings below MinSeverity
	PublicURL   string // dashboard base URL for links, optional
	Groups      []string // host group allowlist; empty alerts on every group
	FixableOnly bool     // only alert on findings with a released fix
	Window      time.Duration // alert coalescing window (default 60s, at least 30s)
	Operational bool     // also alert on stale/failing hosts, outdated vulnerable images and DB update failures
	Digest      string   // off | daily | weekly (Monday), default off
	DigestAt    string   // digest send time "HH:MM" in the server's TZ, default 07:30
}

type Notifier struct {
	cfg    Config
	st     *store.Store
	log    *slog.Logger
	client *http.Client
}

func New(cfg Config, st *store.Store, log *slog.Logger) (*Notifier, error) {
	if cfg.Format == "" {
		cfg.Format = "json"
	}
	if !Formats[cfg.Format] {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_FORMAT must be json or ntfy")
	}
	if cfg.MinSeverity == "" {
		cfg.MinSeverity = "Critical"
	}
	cfg.MinSeverity = grype.NormalizeSeverity(cfg.MinSeverity)
	if grype.SeverityRank(cfg.MinSeverity) < grype.SeverityRank("Low") {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_MIN_SEVERITY must be Critical, High, Medium or Low")
	}
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("LABWARDEN_NOTIFY_URL must be an http(s) URL")
		}
	}
	if cfg.Window == 0 {
		cfg.Window = 60 * time.Second
	} else if cfg.Window < 30*time.Second {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_WINDOW must be at least 30s")
	}
	switch cfg.Digest {
	case "":
		cfg.Digest = "off"
	case "off", "daily", "weekly":
	default:
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_DIGEST must be off, daily or weekly")
	}
	if cfg.DigestAt == "" {
		cfg.DigestAt = "07:30"
	}
	if _, err := time.Parse("15:04", cfg.DigestAt); err != nil {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_DIGEST_AT must be HH:MM")
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	return &Notifier{cfg: cfg, st: st, log: log, client: &http.Client{Timeout: 15 * time.Second}}, nil
}

func (n *Notifier) Enabled() bool { return n.cfg.URL != "" }

// Accessors the job scheduler needs.
func (n *Notifier) Window() time.Duration { return n.cfg.Window }
func (n *Notifier) Operational() bool     { return n.cfg.Operational }
func (n *Notifier) Digest() string        { return n.cfg.Digest }
func (n *Notifier) DigestAt() string      { return n.cfg.DigestAt }

// Status is safe to show in the UI: it never includes the URL.
func (n *Notifier) Status() map[string]any {
	groups := n.cfg.Groups
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{
		"enabled":      n.Enabled(),
		"format":       n.cfg.Format,
		"min_severity": n.cfg.MinSeverity,
		"kev":          n.cfg.KEV,
		"fixable_only": n.cfg.FixableOnly,
		"groups":       groups,
		"window_sec":   int(n.cfg.Window.Seconds()),
		"operational":  n.cfg.Operational,
		"digest":       n.cfg.Digest,
		"digest_at":    n.cfg.DigestAt,
	}
}

// Message is one alert.
type Message struct {
	Title    string
	Lines    []string
	Link     string
	Priority int // 1..5 (ntfy scale)
	Host     string
	Target   string
	Findings []store.NewFinding
}

const maxLines = 10

// flushLimit bounds one flush; a bigger backlog drains over the next windows.
const flushLimit = 5000

// maxDeliveries is how often a pending alert is retried before it is dropped.
const maxDeliveries = 5

// FlushPending delivers the alerts IngestReport queued since the last run.
// Everything in the window is coalesced: re-match findings become one
// message, scan findings one message per host.
func (n *Notifier) FlushPending(ctx context.Context) (sent int, err error) {
	rows, err := n.st.ListPendingAlerts(ctx, flushLimit)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	if !n.Enabled() { // drain the queue anyway so it never grows unbounded
		return 0, n.st.DeletePendingAlerts(ctx, idsOf(rows))
	}

	groups := map[string]bool{}
	for _, g := range n.cfg.Groups {
		groups[g] = true
	}
	minRank := grype.SeverityRank(n.cfg.MinSeverity)
	suppCache := map[[2]int64]map[string]bool{}
	var keep, drop []store.PendingAlert
	var dropIDs []int64
	for _, r := range rows {
		switch {
		case len(groups) > 0 && !groups[r.Group]:
		case n.cfg.FixableOnly && r.FixState != "fixed":
		case grype.SeverityRank(r.Severity) < minRank && !(n.cfg.KEV && r.KEV):
		default:
			k := [2]int64{r.HostID, r.TargetID}
			sup, ok := suppCache[k]
			if !ok {
				var serr error
				sup, serr = n.st.SuppressedVulnsForTarget(ctx, r.HostID, r.TargetID)
				if serr != nil {
					n.log.Warn("notification: read triage", "err", serr)
					sup = nil
				}
				suppCache[k] = sup
			}
			if !sup[r.VulnID] {
				keep = append(keep, r)
				continue
			}
		}
		dropIDs = append(dropIDs, r.ID)
	}
	// An upload and a re-match can both queue the same vulnerability on one
	// target; alert on it once.
	type vulnKey struct {
		v string
		t int64
	}
	seen := map[vulnKey]bool{}
	for _, r := range keep {
		k := vulnKey{r.VulnID, r.TargetID}
		if seen[k] {
			dropIDs = append(dropIDs, r.ID)
			continue
		}
		seen[k] = true
		drop = append(drop, r)
	}
	if err := n.st.DeletePendingAlerts(ctx, dropIDs); err != nil {
		return 0, err
	}

	var rematch []store.PendingAlert
	var hostOrder []int64
	byHost := map[int64][]store.PendingAlert{}
	hostName := map[int64]string{}
	for _, r := range drop {
		if r.Kind == "rematch" {
			rematch = append(rematch, r)
			continue
		}
		if _, ok := byHost[r.HostID]; !ok {
			hostOrder = append(hostOrder, r.HostID)
		}
		byHost[r.HostID] = append(byHost[r.HostID], r)
		hostName[r.HostID] = r.Host
	}
	type pendingMsg struct {
		msg Message
		ids []int64
	}
	var msgs []pendingMsg
	if len(rematch) > 0 {
		msgs = append(msgs, pendingMsg{n.rematchMessage(rematch), idsOf(rematch)})
	}
	for _, id := range hostOrder {
		rs := byHost[id]
		msgs = append(msgs, pendingMsg{n.scanMessage(hostName[id], id, rs), idsOf(rs)})
	}
	for _, p := range msgs {
		if err := n.Send(ctx, p.msg); err != nil {
			dropped, berr := n.st.BumpPendingAlertAttempts(ctx, p.ids, maxDeliveries)
			if berr != nil {
				n.log.Warn("notification: bump attempts", "err", berr)
			}
			n.log.Warn("notification failed", "host", p.msg.Host, "err", err, "dropped", dropped)
			_ = n.st.AddEvent(ctx, store.Event{Level: "warn", Source: "system", Host: p.msg.Host,
				Message: "notification failed: " + err.Error()})
			continue
		}
		if err := n.st.DeletePendingAlerts(ctx, p.ids); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func idsOf(rows []store.PendingAlert) []int64 {
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return ids
}

func sortPending(rows []store.PendingAlert) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].KEV != rows[j].KEV {
			return rows[i].KEV
		}
		if grype.SeverityRank(rows[i].Severity) != grype.SeverityRank(rows[j].Severity) {
			return grype.SeverityRank(rows[i].Severity) > grype.SeverityRank(rows[j].Severity)
		}
		return rows[i].VulnID < rows[j].VulnID
	})
}

func pline(r store.PendingAlert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s", r.VulnID, r.Severity)
	if r.KEV {
		b.WriteString(", known exploited")
	}
	fmt.Fprintf(&b, ") in %s %s", r.PkgName, r.PkgVersion)
	if r.FixVersions != "" {
		b.WriteString(", fixed in " + r.FixVersions)
	}
	return b.String()
}

func priority(rows []store.PendingAlert) int {
	for _, r := range rows {
		if r.KEV || r.Severity == "Critical" {
			return 5
		}
	}
	return 4
}

func noun(n int) string {
	if n == 1 {
		return "vulnerability"
	}
	return "vulnerabilities"
}

// rematchMessage coalesces every re-match finding of the window into one
// alert, across hosts and targets.
func (n *Notifier) rematchMessage(rows []store.PendingAlert) Message {
	sortPending(rows)
	hosts := map[string]bool{}
	for _, r := range rows {
		hosts[r.Host] = true
	}
	msg := Message{
		Title:    fmt.Sprintf("%d new %s after the DB re-match (%d hosts)", len(rows), noun(len(rows)), len(hosts)),
		Priority: priority(rows),
	}
	for i, r := range rows {
		if i == maxLines {
			msg.Lines = append(msg.Lines, fmt.Sprintf("…and %d more", len(rows)-maxLines))
			break
		}
		msg.Lines = append(msg.Lines, pline(r)+" — "+r.Host+" "+r.Target)
	}
	if n.cfg.PublicURL != "" {
		msg.Link = n.cfg.PublicURL
	}
	return msg
}

// scanMessage groups the scan findings of one host, one alert per host.
func (n *Notifier) scanMessage(host string, hostID int64, rows []store.PendingAlert) Message {
	sortPending(rows)
	msg := Message{
		Title:    fmt.Sprintf("%d new %s on %s", len(rows), noun(len(rows)), host),
		Host:     host,
		Priority: priority(rows),
	}
	var target string
	for i, r := range rows {
		if i == maxLines {
			msg.Lines = append(msg.Lines, fmt.Sprintf("…and %d more", len(rows)-maxLines))
			break
		}
		if r.Target != target {
			target = r.Target
			msg.Lines = append(msg.Lines, "Target: "+target)
		}
		msg.Lines = append(msg.Lines, pline(r))
	}
	if n.cfg.PublicURL != "" {
		msg.Link = fmt.Sprintf("%s/hosts/%d", n.cfg.PublicURL, hostID)
	}
	return msg
}

// CheckOperational sends host-health and outdated-vulnerable-image alerts,
// each only when the situation changed (notify_op_state).
func (n *Notifier) CheckOperational(ctx context.Context) (sent int, err error) {
	if !n.Enabled() || !n.cfg.Operational {
		return 0, nil
	}
	hostStates, err := n.st.ListOpState(ctx, "host")
	if err != nil {
		return 0, err
	}
	imageStates, err := n.st.ListOpState(ctx, "image")
	if err != nil {
		return 0, err
	}
	groups := map[string]bool{}
	for _, g := range n.cfg.Groups {
		groups[g] = true
	}
	hosts, err := n.st.HostStatuses(ctx)
	if err != nil {
		return sent, err
	}
	for _, h := range hosts {
		if len(groups) > 0 && !groups[h.Group] {
			continue
		}
		prev := hostStates[h.Name]
		switch h.Status {
		case "stale", "failing":
			if prev == h.Status {
				continue
			}
			text := "has not reported in"
			if h.Status == "failing" {
				text = "last reported a failed run"
			}
			msg := Message{Title: fmt.Sprintf("Host %s is %s", h.Name, h.Status), Host: h.Name,
				Priority: 4, Lines: []string{fmt.Sprintf("Host %s (%s): %s.", h.Name, h.Group, text)}}
			if err := n.sendOp(ctx, msg); err != nil {
				continue
			}
			if err := n.st.SetOpState(ctx, "host", h.Name, h.Status); err != nil {
				return sent, err
			}
			sent++
		default: // ok again: reset so the next outage alerts
			if prev != "" {
				if err := n.st.DeleteOpState(ctx, "host", h.Name); err != nil {
					return sent, err
				}
			}
		}
	}
	imgs, err := n.st.OutdatedVulnerableImages(ctx)
	if err != nil {
		return sent, err
	}
	for _, im := range imgs {
		subject := im.Repository + ":" + im.Tag
		state := im.UpstreamDigest
		if state == "" {
			state = im.NewestTag
		}
		if state == "" || imageStates[subject] == state {
			continue
		}
		var what string
		switch {
		case im.UpstreamDigest != "" && im.NewestTag != "":
			what = fmt.Sprintf("a rebuild upstream and a newer tag %s", im.NewestTag)
		case im.UpstreamDigest != "":
			what = "a rebuild upstream"
		default:
			what = "a newer tag " + im.NewestTag
		}
		msg := Message{Title: fmt.Sprintf("Outdated vulnerable image %s", subject),
			Priority: 4,
			Lines: []string{
				fmt.Sprintf("%s (%s) has %s and %d critical, %d known-exploited vulnerabilities.",
					im.Repository+":"+im.Tag, strings.Join(im.Hosts, ", "), what, im.Critical, im.KEV),
			}}
		if n.cfg.PublicURL != "" {
			msg.Link = n.cfg.PublicURL + "/images"
		}
		if err := n.sendOp(ctx, msg); err != nil {
			continue
		}
		if err := n.st.SetOpState(ctx, "image", subject, state); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// sendOp delivers an operational alert; failures are logged and recorded
// without a URL (Send strips it) and leave the op state unset for a retry.
func (n *Notifier) sendOp(ctx context.Context, msg Message) error {
	if err := n.Send(ctx, msg); err != nil {
		n.log.Warn("operational alert failed", "err", err)
		_ = n.st.AddEvent(ctx, store.Event{Level: "warn", Source: "system", Host: msg.Host,
			Message: "notification failed: " + err.Error()})
		return err
	}
	return nil
}

// AlertDBFailure alerts once while the vulnerability DB update keeps failing.
func (n *Notifier) AlertDBFailure(ctx context.Context, errMsg string) {
	if !n.Enabled() || !n.cfg.Operational {
		return
	}
	prev, ok, err := n.st.GetOpState(ctx, "db_update", "grype-db")
	if err != nil {
		n.log.Warn("op state read", "err", err)
		return
	}
	if ok && prev == "failing" {
		return
	}
	if len(errMsg) > 500 {
		errMsg = errMsg[:500] + "…"
	}
	msg := Message{Title: "Vulnerability DB update is failing", Priority: 4,
		Lines: []string{"The daily Grype DB update keeps failing; scans use the previous DB.", errMsg}}
	if err := n.sendOp(ctx, msg); err != nil {
		return
	}
	if err := n.st.SetOpState(ctx, "db_update", "grype-db", "failing"); err != nil {
		n.log.Warn("op state write", "err", err)
	}
}

// ClearDBFailure resets the failure state after a successful DB update.
func (n *Notifier) ClearDBFailure(ctx context.Context) {
	if !n.Enabled() || !n.cfg.Operational {
		return
	}
	if _, ok, err := n.st.GetOpState(ctx, "db_update", "grype-db"); err == nil && ok {
		if err := n.st.DeleteOpState(ctx, "db_update", "grype-db"); err != nil {
			n.log.Warn("op state delete", "err", err)
		}
	}
}

// SendDigest posts the daily or weekly summary.
func (n *Notifier) SendDigest(ctx context.Context) error {
	if !n.Enabled() || n.cfg.Digest == "off" {
		return nil
	}
	days := 1
	if n.cfg.Digest == "weekly" {
		days = 7
	}
	d, err := n.st.DigestSummary(ctx, days)
	if err != nil {
		return err
	}
	msg := Message{
		Title:    fmt.Sprintf("LabWarden %s digest", n.cfg.Digest),
		Priority: 3,
		Lines: []string{
			fmt.Sprintf("Last %d day(s): %d new findings, %d fixed.", d.Days, d.NewFindings, d.FixedFindings),
			fmt.Sprintf("Open now: %d critical, %d high, %d known-exploited.", d.OpenCritical, d.OpenHigh, d.OpenKEV),
			fmt.Sprintf("%d outdated images, %d stale hosts, %d failing hosts.", d.OutdatedImages, d.StaleHosts, d.FailingHosts),
		},
	}
	if d.EOLUnavailable {
		n.log.Warn("digest: end-of-life data unavailable")
		msg.Lines = append(msg.Lines, "End of life (EOL): unavailable.")
	} else if d.EOLHosts > 0 || d.EOLTargets > 0 {
		msg.Lines = append(msg.Lines, fmt.Sprintf("End of life (EOL): %d hosts, %d targets.", d.EOLHosts, d.EOLTargets))
	}
	if n.cfg.PublicURL != "" {
		msg.Link = n.cfg.PublicURL
	}
	return n.Send(ctx, msg)
}

// Alerting returns the findings worth an alert: at or above MinSeverity, or
// known-exploited when KEV is on, minus anything triaged away. Each
// vulnerability appears once.
func (n *Notifier) Alerting(found []store.NewFinding, suppressed map[string]bool) []store.NewFinding {
	minRank := grype.SeverityRank(n.cfg.MinSeverity)
	seen := map[string]bool{}
	var out []store.NewFinding
	for _, f := range found {
		if seen[f.VulnID] || suppressed[f.VulnID] {
			continue
		}
		if grype.SeverityRank(f.Severity) >= minRank || (n.cfg.KEV && f.KEV) {
			seen[f.VulnID] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		return grype.SeverityRank(out[i].Severity) > grype.SeverityRank(out[j].Severity)
	})
	return out
}

// Test sends a sample alert so the configuration can be checked from the UI.
func (n *Notifier) Test(ctx context.Context) error {
	if !n.Enabled() {
		return errors.New("notifications are not configured (set LABWARDEN_NOTIFY_URL)")
	}
	msg := Message{Title: "LabWarden test notification", Priority: 3,
		Lines: []string{"Notifications are working. You will be alerted about new " + n.cfg.MinSeverity + "+ findings" + map[bool]string{true: " and known-exploited ones.", false: "."}[n.cfg.KEV]}}
	if n.cfg.PublicURL != "" {
		msg.Link = n.cfg.PublicURL
	}
	return n.Send(ctx, msg)
}

// Send delivers one message. Errors never contain the webhook URL.
func (n *Notifier) Send(ctx context.Context, msg Message) error {
	text := strings.Join(msg.Lines, "\n")
	if msg.Link != "" {
		text += "\n" + msg.Link
	}
	var body []byte
	header := http.Header{}
	switch n.cfg.Format {
	case "ntfy":
		body = []byte(text)
		header.Set("Content-Type", "text/plain; charset=utf-8")
		header.Set("Title", msg.Title)
		header.Set("Priority", fmt.Sprint(msg.Priority))
		header.Set("Tags", "rotating_light")
		if msg.Link != "" {
			header.Set("Click", msg.Link)
		}
	default:
		full := "**" + msg.Title + "**\n" + text
		if len(full) > 1900 { // Discord rejects content over 2000 characters
			full = full[:1900] + "…"
		}
		payload := map[string]any{
			"title":   msg.Title,
			"text":    full,
			"content": full,
			"message": text,
			"host":    msg.Host,
			"target":  msg.Target,
			"link":    msg.Link,
		}
		if msg.Findings != nil {
			payload["findings"] = msg.Findings
		}
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return err
		}
		header.Set("Content-Type", "application/json")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request")
	}
	req.Header = header
	resp, err := n.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // strip the URL, which may embed a secret
			err = ue.Err
		}
		return fmt.Errorf("webhook request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}
