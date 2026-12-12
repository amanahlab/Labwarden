// Package packages reads the inventory fields from Syft JSON.
package packages

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const MaxArtifacts = 50000

type Package struct {
	Name, Version, Type, PURL, Location string
}

// Parse decodes one artifact at a time. Count even unnamed and duplicate
// artifacts against the limit, before retaining any of their fields.
func Parse(r io.Reader) ([]Package, error) {
	d := json.NewDecoder(r)
	d.UseNumber()
	if err := delimiter(d, '{'); err != nil {
		return nil, err
	}
	var out []Package
	seen := make(map[[4]string]bool)
	found := false
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, err
		}
		if key != "artifacts" {
			if err := skipValue(d); err != nil {
				return nil, err
			}
			continue
		}
		if found {
			return nil, errors.New("duplicate artifacts array")
		}
		found = true
		if err := delimiter(d, '['); err != nil {
			return nil, err
		}
		for n := 0; d.More(); n++ {
			if n >= MaxArtifacts {
				return nil, fmt.Errorf("SBOM exceeds %d artifacts", MaxArtifacts)
			}
			var a struct {
				Name, Version, Type, PURL string
				Locations                 [1]struct{ Path string }
			}
			if err := d.Decode(&a); err != nil {
				return nil, err
			}
			path := a.Locations[0].Path
			k := [4]string{a.Name, a.Version, a.Type, path}
			if a.Name == "" || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, Package{a.Name, a.Version, a.Type, a.PURL, path})
		}
		if err := delimiter(d, ']'); err != nil {
			return nil, err
		}
	}
	if err := delimiter(d, '}'); err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("missing artifacts array")
	}
	// Read through EOF to catch trailing data and decompression errors.
	if _, err := d.Token(); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected data after SBOM")
		}
		return nil, err
	}
	return out, nil
}

func delimiter(d *json.Decoder, want json.Delim) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return fmt.Errorf("expected %c in Syft JSON", want)
	}
	return nil
}

// Other top-level arrays (notably files and relationships) can be as
// large as artifacts. Walk their tokens instead of buffering a RawMessage.
func skipValue(d *json.Decoder) error {
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}
