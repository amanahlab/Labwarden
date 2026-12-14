package packages

import (
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParse(t *testing.T) {
	const doc = `{"source":{"artifacts":[{"name":"not a package"}]},"artifacts":[
		{"name":"lib","version":"1","type":"deb","purl":"pkg:deb/lib@1","locations":[{"path":"/a"},{"path":"/b"}]},
		{"name":"lib","version":"1","type":"deb","purl":"another","locations":[{"path":"/a"}]},
		{"name":"lib","version":"1","type":"deb","locations":[{"path":"/b"}]},
		{"name":"lib","version":"2","type":"deb","locations":[]},
		{"name":"lib","version":"2","type":"rpm"},
		{"name":"","version":"1"}
	],"files":[{"metadata":{"size":42}}],"schema":"syft"}`
	got, err := Parse(iotest.OneByteReader(strings.NewReader(doc)))
	want := []Package{
		{"lib", "1", "deb", "pkg:deb/lib@1", "/a"},
		{"lib", "1", "deb", "", "/b"},
		{"lib", "2", "deb", "", ""},
		{"lib", "2", "rpm", "", ""},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Parse = %+v, %v; want %+v", got, err, want)
	}
}

func TestParseArtifactLimit(t *testing.T) {
	prefix := `{"artifacts":[` + strings.Repeat(`{},`, MaxArtifacts-1) + `{"name":"last"}`
	if got, err := Parse(strings.NewReader(prefix + `]}`)); err != nil || len(got) != 1 {
		t.Fatalf("at limit: %v, %v", got, err)
	}
	if _, err := Parse(strings.NewReader(prefix + `,{"name":"last"}]}`)); err == nil || !strings.Contains(err.Error(), "50000") {
		t.Fatalf("over limit: %v", err)
	}
}

func TestParseRejectsInvalidSBOM(t *testing.T) {
	for _, doc := range []string{`{}`, `{"artifacts":{}}`, `{"artifacts":[`, `{"artifacts":[]}[]`,
		`{"artifacts":[],"artifacts":[]}`, `{"artifacts":[],"files":[{`} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
}

func TestParseKeepsFirstRepresentativeLocation(t *testing.T) {
	const doc = `{"artifacts":[{"name":"openssl","version":"3.0","type":"deb","locations":[{"path":"/usr/lib/ssl"},{"path":"/etc/ssl"}]}]}`
	got, err := Parse(strings.NewReader(doc))
	want := []Package{{"openssl", "3.0", "deb", "", "/usr/lib/ssl"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("Parse = %+v, %v; want %+v", got, err, want)
	}
}
