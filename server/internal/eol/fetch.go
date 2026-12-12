package eol

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"time"
)

//go:embed data/endoflife.json
var snapshot []byte

type release struct {
	Name     string `json:"name"`
	IsEOL    *bool  `json:"isEol"`
	EOLFrom  string `json:"eolFrom"`
	EOASFrom string `json:"eoasFrom"`
	IsLTS    bool   `json:"isLts"`
	Latest   *struct {
		Name string `json:"name"`
	} `json:"latest"`
}

var cycleName = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*$`)

func cycles(product, fetched string, releases []release) ([]Cycle, error) {
	if len(releases) == 0 {
		return nil, fmt.Errorf("%s: missing releases", product)
	}
	out := make([]Cycle, 0, len(releases))
	seen := make(map[string]bool)
	for _, r := range releases {
		if !cycleName.MatchString(r.Name) || seen[r.Name] {
			return nil, fmt.Errorf("%s: invalid or duplicate cycle", product)
		}
		seen[r.Name] = true
		for _, date := range []string{r.EOLFrom, r.EOASFrom} {
			if _, err := time.Parse(time.DateOnly, date); date != "" && err != nil {
				return nil, fmt.Errorf("%s: invalid lifecycle date", product)
			}
		}
		c := Cycle{Product: product, Cycle: r.Name, IsEOL: r.IsEOL, EOLFrom: r.EOLFrom,
			EOASFrom: r.EOASFrom, IsLTS: r.IsLTS, FetchedAt: fetched}
		if r.Latest != nil {
			c.Latest = r.Latest.Name
		}
		out = append(out, c)
	}
	return out, nil
}

func Embedded() ([]Cycle, error) {
	var data struct {
		GeneratedAt time.Time            `json:"generated_at"`
		Products    map[string][]release `json:"products"`
	}
	if err := json.Unmarshal(snapshot, &data); err != nil {
		return nil, err
	}
	if data.GeneratedAt.IsZero() {
		return nil, errors.New("missing EOL snapshot timestamp")
	}
	var all []Cycle
	for _, p := range Products {
		rows, err := cycles(p, data.GeneratedAt.UTC().Format(time.RFC3339), data.Products[p])
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
	}
	return all, nil
}

type Fetcher struct {
	baseURL string
	client  http.Client
}

// NewFetcher returns nil for offline installations. There is no configurable
// endpoint: neither the operator nor an agent supplies a URL.
func NewFetcher() (*Fetcher, error) {
	if v := os.Getenv("LABWARDEN_EOL_CHECK"); v != "" {
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("LABWARDEN_EOL_CHECK: expected true or false")
		}
		if !enabled {
			return nil, nil
		}
	}
	return &Fetcher{
		baseURL: "https://endoflife.date/api/v1/products/",
		client: http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (f *Fetcher) fetch(ctx context.Context, product, fetched string) ([]Cycle, error) {
	if !slices.Contains(Products, product) {
		return nil, errors.New("unsupported EOL product")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.baseURL+product, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: lifecycle request failed", product)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: lifecycle HTTP %d", product, resp.StatusCode)
	}
	const limit = 16 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil, fmt.Errorf("%s: unreadable or oversized response", product)
	}
	var data struct {
		Result struct {
			Name     string    `json:"name"`
			Releases []release `json:"releases"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &data); err != nil || (data.Result.Name != "" && data.Result.Name != product) {
		return nil, fmt.Errorf("%s: invalid lifecycle response", product)
	}
	return cycles(product, fetched, data.Result.Releases)
}

// Fetch returns one complete refresh or no changes. The CentOS Stream 9
// supplement remains in the embedded seed (not a separately allowed product).
func (f *Fetcher) Fetch(ctx context.Context) ([]Cycle, error) {
	if f == nil {
		return nil, nil
	}
	fetched := time.Now().UTC().Format(time.RFC3339)
	var all []Cycle
	for _, p := range Products {
		if p == "raspbian" {
			continue // no separate v1 feed; Raspberry Pi OS follows Debian LTS
		}
		rows, err := f.fetch(ctx, p, fetched)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
		for _, c := range rows {
			switch {
			case p == "debian" && (c.Cycle == "10" || c.Cycle == "11" || c.Cycle == "12" || c.Cycle == "13"):
				c.Product, c.Latest = "raspbian", ""
			case p == "sles" && (c.Cycle == "12.5" || c.Cycle == "15.7"):
				c.Cycle = c.Cycle[:2]
			default:
				continue
			}
			all = append(all, c)
		}
	}
	return all, nil
}
