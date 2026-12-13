package eol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	yes, no := true, false
	for _, tc := range []struct {
		days int
		flag *bool
		want string
	}{
		{-1, &no, "eol"}, {0, nil, "approaching"}, {90, nil, "approaching"},
		{91, &no, "ok"}, {91, &yes, "eol"},
	} {
		c := Cycle{Product: "debian", Cycle: "12", IsEOL: tc.flag, EOLFrom: now.AddDate(0, 0, tc.days).Format(time.DateOnly)}
		info := Evaluate(c, now)
		if info == nil || info.State != tc.want || info.DaysLeft == nil || *info.DaysLeft != tc.days || info.EOLFrom != c.EOLFrom {
			t.Errorf("%+v => %+v, want %s (%d days)", c, info, tc.want, tc.days)
		}
	}
	info := Evaluate(Cycle{EOLFrom: "2026-12-12"}, now.Add(time.Minute))
	if info == nil || info.State != "eol" || *info.DaysLeft != -1 {
		t.Fatalf("partial negative day: %+v", info)
	}
	for flag, want := range map[*bool]string{&yes: "eol", &no: "ok"} {
		if got := Evaluate(Cycle{IsEOL: flag}, now); got == nil || got.State != want || got.DaysLeft != nil {
			t.Errorf("undated %s: %+v", want, got)
		}
	}
	if Evaluate(Cycle{}, now) != nil || Evaluate(Cycle{EOLFrom: "not a date"}, now) != nil {
		t.Fatal("classified an unknown release")
	}
}

func TestNormalize(t *testing.T) {
	embedded, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	have := make(map[string]Cycle, len(embedded))
	for _, c := range embedded {
		have[c.Product+"|"+c.Cycle] = c
	}
	for _, tc := range []struct{ distro, host, product, cycle string }{
		{"debian:12", "Debian GNU/Linux 12 (bookworm)", "debian", "12"},
		{"debian:12.5", "Debian 12", "debian", "12"},
		{"debian:3.1", "Debian GNU/Linux 3.1", "debian", "3.1"},
		{"ubuntu:22.04", "Ubuntu 22.04 LTS", "ubuntu", "22.04"},
		{"ubuntu 24.04.1", "Ubuntu 24.04.1 LTS", "ubuntu", "24.04"},
		{"alpine:3.18.4", "Alpine Linux v3.18", "alpine-linux", "3.18"},
		{"alpine:3.24", "Alpine Linux v3.24", "alpine-linux", "3.24"},
		{"rhel:8.9", "Red Hat Enterprise Linux 8.9", "rhel", "8"},
		{"rhel 9.2", "Red Hat Enterprise Linux 9.2", "rhel", "9"},
		{"redhat 9.2", "Red Hat Enterprise Linux 9.2", "rhel", "9"},
		{"rocky:9.4", "Rocky Linux 9.4 (Blue Onyx)", "rocky-linux", "9"},
		{"rockylinux 9.4", "Rocky Linux 9.4", "rocky-linux", "9"},
		{"almalinux:9.3", "AlmaLinux 9.3", "almalinux", "9"},
		{"fedora:40", "Fedora Linux 40 (Server Edition)", "fedora", "40"},
		{"centos:7", "CentOS Linux 7 (Core)", "centos", "7"},
		{"centos:9", "CentOS Stream 9", "centos", "9"},
		{"amzn:2", "Amazon Linux 2", "amazon-linux", "2"},
		{"amzn:2018.03", "Amazon Linux 2018.03", "amazon-linux", "2018.03"},
		{"amazonlinux 2023", "Amazon Linux 2023", "amazon-linux", "2023"},
		{"amzn:2023", "Amazon Linux 2023", "amazon-linux", "2023"},
		{"opensuse-leap:15.5", "openSUSE Leap 15.5", "opensuse", "15.5"},
		{"opensuseleap 15.6", "openSUSE Leap 15.6", "opensuse", "15.6"},
		{"sles:15.5", "SUSE Linux Enterprise Server 15 SP5", "sles", "15.5"},
		{"sles 15", "SUSE Linux Enterprise Server 15", "sles", "15.0"},
		{"ol:8.9", "Oracle Linux Server 8.9", "oracle-linux", "8"},
		{"oraclelinux 9.4", "Oracle Linux Server 9.4", "oracle-linux", "9"},
		{"raspbian:11", "Raspbian GNU/Linux 11 (bullseye)", "raspbian", "11"},
		{"alpine:edge", "Debian GNU/Linux sid", "", ""},
		{"ubuntu:24", "Ubuntu 24", "", ""},
		{"debian:12rc", "not Debian 12", "", ""},
		{"unknown:12", "Custom Linux 9", "", ""},
		{"", "", "", ""},
	} {
		if p, c := NormalizeDistro(tc.distro); p != tc.product || c != tc.cycle {
			t.Errorf("distro %q: got %q %q, want %q %q", tc.distro, p, c, tc.product, tc.cycle)
		} else if p != "" {
			if _, ok := have[p+"|"+c]; !ok {
				t.Errorf("distro %q normalized to %s|%s, missing from embedded snapshot", tc.distro, p, c)
			}
		}
		if p, c := NormalizeHostOS(tc.host); p != tc.product || c != tc.cycle {
			t.Errorf("OS %q: got %q %q, want %q %q", tc.host, p, c, tc.product, tc.cycle)
		} else if p != "" {
			if _, ok := have[p+"|"+c]; !ok {
				t.Errorf("OS %q normalized to %s|%s, missing from embedded snapshot", tc.host, p, c)
			}
		}
	}
}

func testFetcher(t *testing.T, handler http.HandlerFunc) *Fetcher {
	t.Helper()
	t.Setenv("LABWARDEN_EOL_CHECK", "")
	f, err := NewFetcher()
	if err != nil || f == nil {
		t.Fatalf("default fetcher: %v", err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	f.baseURL = srv.URL + "/"
	return f
}

func TestFetchV1(t *testing.T) {
	// Debian 13 from /api/v1/products/debian, plus undated release variants.
	f := testFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"schema_version":"1.0.0","generated_at":"2026-12-12T13:05:48+00:00",
		"result":{"name":"debian","releases":[
		{"name":"13","codename":"Trixie","label":"13 (Trixie)","releaseDate":"2025-08-09","isLts":false,"ltsFrom":null,
		"isEoas":false,"eoasFrom":"2028-08-09","isEol":false,"eolFrom":"2030-06-30","isEoes":false,"eoesFrom":"2035-06-30",
		"isMaintained":true,"latest":{"name":"13.8","date":"2026-11-21","link":"https://www.debian.org/News/2026/20261121"},"custom":null},
		{"name":"12","isLts":true,"isEol":true,"eolFrom":null,"latest":null},
		{"name":"11","isEol":null,"eolFrom":null,"latest":null}]}}`)
	})
	rows, err := f.fetch(t.Context(), "debian", "2026-12-12T16:00:00Z")
	if err != nil || len(rows) != 3 {
		t.Fatalf("fetch: %v, %v", rows, err)
	}
	if rows[0].Product != "debian" || rows[0].Cycle != "13" || rows[0].Latest != "13.8" ||
		rows[0].IsEOL == nil || *rows[0].IsEOL || rows[0].EOLFrom != "2030-06-30" || rows[0].EOASFrom != "2028-08-09" ||
		!rows[1].IsLTS || rows[1].IsEOL == nil || !*rows[1].IsEOL || rows[1].EOLFrom != "" || rows[1].Latest != "" ||
		rows[2].IsEOL != nil {
		t.Fatalf("parsed cycles: %+v", rows)
	}
}

func TestFetchBoundaries(t *testing.T) {
	var hits atomic.Int32
	f := testFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ubuntu":
			http.Redirect(w, r, "/debian", http.StatusFound)
		case "/fedora":
			fmt.Fprint(w, `{"result":{"releases":[{"name":"44","eolFrom":"bogus"}]}}`)
		case "/centos":
			fmt.Fprint(w, `{"result":{"releases":[{"name":"7","isEol":true}]}}`, strings.Repeat(" ", 16<<20))
		default:
			fmt.Fprint(w, `{"result":{"releases":[{"name":"12","isEol":false}]}}`)
		}
	})
	if _, err := f.fetch(t.Context(), "../ubuntu", ""); err == nil || hits.Load() != 0 {
		t.Fatal("non-allowlisted product reached the network")
	}
	if rows, err := f.Fetch(t.Context()); err == nil || rows != nil || hits.Load() != 2 {
		t.Fatalf("partial data or followed redirect: %v, %v, hits=%d", rows, err, hits.Load())
	}
	for _, p := range []string{"fedora", "centos"} {
		if _, err := f.fetch(t.Context(), p, ""); err == nil {
			t.Errorf("accepted invalid %s response", p)
		}
	}
}

func TestOfflineZeroDials(t *testing.T) {
	t.Setenv("LABWARDEN_EOL_CHECK", "false")
	var dials atomic.Int32
	original := http.DefaultTransport
	http.DefaultTransport = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected connection")
	}}
	t.Cleanup(func() { http.DefaultTransport = original })
	f, err := NewFetcher()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := f.Fetch(t.Context())
	if err != nil || rows != nil || f != nil || dials.Load() != 0 {
		t.Fatalf("offline refresh: %v, %d dials", err, dials.Load())
	}
	seed, err := Embedded()
	if err != nil || len(seed) == 0 || dials.Load() != 0 {
		t.Fatalf("offline snapshot: %v, %d dials", err, dials.Load())
	}
}
