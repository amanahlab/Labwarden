package metrics

import (
	"fmt"
	"strings"
	"testing"
)

func render(t *testing.T, in Input) string {
	t.Helper()
	var b strings.Builder
	Render(&b, in)
	return b.String()
}

// families lists every metric name Render can emit.
var families = []string{
	"labwarden_info", "labwarden_findings", "labwarden_findings_fixable",
	"labwarden_vulnerabilities", "labwarden_kev_vulnerabilities",
	"labwarden_hosts", "labwarden_targets", "labwarden_images",
	"labwarden_grype_db_ready", "labwarden_queue_jobs",
}

// TestEmptyFleetEmitsZeros checks that a bare Input still produces every
// fixed series with 0, each with HELP and TYPE headers.
func TestEmptyFleetEmitsZeros(t *testing.T) {
	out := render(t, Input{Version: "test", GrypeDBAgeSeconds: -1})
	for _, name := range families {
		if !strings.Contains(out, "# HELP "+name+" ") || !strings.Contains(out, "# TYPE "+name+" gauge\n") {
			t.Errorf("missing HELP/TYPE for %s", name)
		}
	}
	for _, sev := range Severities {
		for _, m := range []string{"labwarden_findings", "labwarden_vulnerabilities"} {
			want := fmt.Sprintf("%s{severity=\"%s\"} 0\n", m, sev)
			if !strings.Contains(out, want) {
				t.Errorf("missing %q", want)
			}
		}
	}
	for _, st := range HostStatuses {
		if !strings.Contains(out, fmt.Sprintf("labwarden_hosts{status=\"%s\"} 0\n", st)) {
			t.Errorf("missing hosts status %s", st)
		}
	}
	for _, st := range ImageStatuses {
		if !strings.Contains(out, fmt.Sprintf("labwarden_images{status=\"%s\"} 0\n", st)) {
			t.Errorf("missing images status %s", st)
		}
	}
	for _, st := range QueueStates {
		if !strings.Contains(out, fmt.Sprintf("labwarden_queue_jobs{state=\"%s\"} 0\n", st)) {
			t.Errorf("missing queue state %s", st)
		}
	}
	if !strings.Contains(out, `labwarden_info{version="test"} 1`+"\n") {
		t.Error("missing labwarden_info")
	}
	if strings.Contains(out, "labwarden_grype_db_age_seconds ") {
		t.Error("db age emitted without a parsed DBBuilt")
	}
	if strings.Contains(out, "labwarden_group_findings") {
		t.Error("group series emitted with no groups")
	}
}

// TestSampleLinesHaveValidSyntax walks every sample line and checks the
// 0.0.4 shape: name, optional {labels}, integer value.
func TestSampleLinesHaveValidSyntax(t *testing.T) {
	in := Input{
		Version:           "0.6.0",
		Findings:          map[string]int{"Critical": 3},
		FindingsFixable:   2,
		Vulnerabilities:   map[string]int{"High": 4},
		KEV:               1,
		Groups:            []NameCount{{Name: "b", Count: 1}, {Name: "a", Count: 2}},
		Hosts:             map[string]int{"ok": 5, "stale": 1},
		Targets:           7,
		Images:            map[string]int{"outdated": 2},
		GrypeDBReady:      true,
		GrypeDBAgeSeconds: 600,
		Queue:             map[string]int{"queued": 1},
	}
	out := render(t, in)
	seenSamples := 0
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			if !strings.HasSuffix(line, " gauge") && strings.HasPrefix(line, "# TYPE ") {
				t.Errorf("non-gauge TYPE: %q", line)
			}
			continue
		}
		if strings.HasPrefix(line, "#") || line == "" {
			t.Errorf("unexpected line %q", line)
			continue
		}
		seenSamples++
		// name{labels} value   or   name value
		sp := strings.LastIndexByte(line, ' ')
		if sp <= 0 {
			t.Fatalf("no value in %q", line)
		}
		if line[sp+1:] == "" {
			t.Errorf("empty value in %q", line)
		}
		head := line[:sp]
		if i := strings.IndexByte(head, '{'); i >= 0 {
			if !strings.HasSuffix(head, "}") || !strings.Contains(head[i:], `="`) {
				t.Errorf("malformed labels in %q", line)
			}
		}
	}
	if seenSamples == 0 {
		t.Fatal("no samples rendered")
	}
	// Groups come out sorted by name.
	ia := strings.Index(out, `labwarden_group_findings{group="a"}`)
	ib := strings.Index(out, `labwarden_group_findings{group="b"}`)
	if ia < 0 || ib < 0 || ia > ib {
		t.Errorf("groups not sorted:\n%s", out)
	}
	if !strings.Contains(out, "labwarden_grype_db_age_seconds 600\n") {
		t.Error("db age missing")
	}
}

// TestLabelEscaping checks quote, backslash and newline in a group name.
func TestLabelEscaping(t *testing.T) {
	in := Input{Groups: []NameCount{{Name: "a\"b\\c\nd", Count: 1}}}
	out := render(t, in)
	want := `labwarden_group_findings{group="a\"b\\c\nd"} 1`
	if !strings.Contains(out, want) {
		t.Fatalf("escaped label missing:\nwant %q\ngot:\n%s", want, out)
	}
	// The raw newline must not split the sample line.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "d\"") {
			t.Fatalf("unescaped newline split the sample: %q", line)
		}
	}
}
