// Package eol matches reported OS versions against endoflife.date release cycles.
package eol

import (
	"math"
	"regexp"
	"strings"
	"time"
)

var Products = []string{
	"debian", "ubuntu", "alpine-linux", "rhel", "rocky-linux", "almalinux", "fedora",
	"centos", "amazon-linux", "opensuse", "sles", "oracle-linux", "raspbian",
}

type Cycle struct {
	Product, Cycle    string
	IsEOL             *bool
	EOLFrom, EOASFrom string
	IsLTS             bool
	Latest, FetchedAt string
}

type Info struct {
	State    string `json:"state"`
	Product  string `json:"product"`
	Cycle    string `json:"cycle"`
	EOLFrom  string `json:"eol_from,omitempty"`
	DaysLeft *int   `json:"days_left,omitempty"`
}

func Evaluate(c Cycle, now time.Time) *Info {
	info := &Info{Product: c.Product, Cycle: c.Cycle, EOLFrom: c.EOLFrom, State: "ok"}
	if c.EOLFrom != "" {
		end, err := time.Parse(time.DateOnly, c.EOLFrom)
		if err != nil {
			return nil
		}
		days := int(math.Floor(end.Sub(now.UTC()).Hours() / 24))
		info.DaysLeft = &days
		if days < 0 {
			info.State = "eol"
		} else if days <= 90 {
			info.State = "approaching"
		}
	} else if c.IsEOL == nil {
		return nil
	}
	if c.IsEOL != nil && *c.IsEOL {
		info.State = "eol"
	}
	return info
}

// Grype reports are stored as "name version"; also accept "name:version".
var distroVersion = regexp.MustCompile(`^([a-z-]+)[: ]([0-9]+(?:\.[0-9]+)*)$`)

func NormalizeDistro(distro string) (product, cycle string) {
	m := distroVersion.FindStringSubmatch(strings.ToLower(strings.TrimSpace(distro)))
	if m == nil {
		return "", ""
	}
	switch m[1] {
	case "debian", "ubuntu", "rhel", "almalinux", "fedora", "centos", "sles", "raspbian":
		product = m[1]
	case "redhat":
		product = "rhel"
	case "alpine", "alpine-linux":
		product = "alpine-linux"
	case "rocky", "rockylinux", "rocky-linux":
		product = "rocky-linux"
	case "amzn", "amazonlinux", "amazon-linux":
		product = "amazon-linux"
	case "opensuse-leap", "opensuseleap", "opensuse":
		product = "opensuse"
	case "ol", "oraclelinux", "oracle-linux":
		product = "oracle-linux"
	default:
		return "", ""
	}
	return normalizeVersion(product, m[2])
}

var hostProducts = map[string]string{
	"debian gnu/linux": "debian", "debian": "debian", "ubuntu": "ubuntu",
	"alpine linux": "alpine-linux", "red hat enterprise linux": "rhel",
	"rocky linux": "rocky-linux", "almalinux": "almalinux", "almalinux linux": "almalinux",
	"fedora linux": "fedora", "fedora": "fedora", "centos linux": "centos", "centos": "centos",
	"amazon linux": "amazon-linux", "opensuse leap": "opensuse", "suse linux enterprise server": "sles",
	"oracle linux server": "oracle-linux", "oracle linux": "oracle-linux",
	"raspbian gnu/linux": "raspbian", "raspberry pi os": "raspbian",
}

var hostVersion = regexp.MustCompile(`^([a-z/ ]+) v?([0-9]+(?:\.[0-9]+)*)(?: lts| sp([0-9]+))?(?: \([^()]*\))?$`)

func NormalizeHostOS(osStr string) (product, cycle string) {
	m := hostVersion.FindStringSubmatch(strings.ToLower(strings.TrimSpace(osStr)))
	if m == nil {
		return "", ""
	}
	if m[1] == "centos stream" && m[2] == "9" {
		return "centos", "9"
	}
	product = hostProducts[m[1]]
	if product == "" || (m[3] != "" && product != "sles") {
		return "", ""
	}
	if m[3] != "" {
		m[2] += "." + m[3]
	}
	return normalizeVersion(product, m[2])
}

func normalizeVersion(product, version string) (string, string) {
	major, rest, dotted := strings.Cut(version, ".")
	switch product {
	case "ubuntu", "alpine-linux", "opensuse":
		if !dotted {
			return "", ""
		}
	case "sles":
		if !dotted {
			return product, major + ".0"
		}
	case "amazon-linux":
		if !dotted || len(major) != 4 || !strings.HasPrefix(major, "201") {
			return product, major
		}
	case "debian":
		if !dotted || (major != "1" && major != "2" && major != "3") {
			return product, major
		}
	default:
		return product, major
	}
	minor, _, _ := strings.Cut(rest, ".")
	return product, major + "." + minor
}
