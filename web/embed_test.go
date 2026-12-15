package web

import (
	"io/fs"
	"testing"
)

func TestFS(t *testing.T) {
	f := FS()
	if f == nil {
		t.Fatal("FS() returned nil")
	}
	entries, err := fs.ReadDir(f, ".")
	if err != nil || len(entries) == 0 {
		t.Fatalf("ReadDir(.) = %v, %v; want embedded dist entries", entries, err)
	}
}
