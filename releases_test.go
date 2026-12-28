package main

import (
	"bytes"
	"context"
	"google.golang.org/protobuf/encoding/protowire"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseDomains(t *testing.T) {
	field := func(n protowire.Number, b []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, n, 2), b)
	}
	group := func(code, name string) []byte {
		return field(1, append(field(1, []byte(code)), field(2, append([]byte{8, 2}, field(2, []byte(name))...))...))
	}
	data := append(group("RUSSIA-OUTSIDE", "other.test"), group("RUSSIA-INSIDE", "inside.test")...)
	names, _, err := parseSource(insideURL, bytes.NewReader(data))
	if err != nil || len(names) != 1 || names[0] != "inside.test" {
		t.Fatal(names, err)
	}
	if _, _, err = parseSource(insideURL, bytes.NewReader(data[:len(data)-1])); err == nil {
		t.Fatal("truncation")
	}
	rf, _, err := parseSource(blockedURL, strings.NewReader("domain:blocked.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := runtimeState{feeds: []feed{{names: names}, {names: rf}}}
	for name, want := range map[string]bool{"sub.inside.test.": true, "blocked.test": true, "other.test": false, "notblocked.test": false} {
		if _, ok := s.classify(name, policy{}, false); ok != want {
			t.Fatal(name)
		}
	}
}
func TestLiveReleases(t *testing.T) {
	if os.Getenv("TEST_RELEASES") == "" {
		t.Skip()
	}
	for _, src := range []string{insideURL, blockedURL} {
		f, e := download(context.Background(), feed{source: src, path: filepath.Join(t.TempDir(), "cache")})
		if e != nil {
			t.Fatal(src, e)
		}
		t.Log(f.Tag, f.Count, f.Skipped)
		file, e := os.Open(f.path)
		if e != nil {
			t.Fatal(e)
		}
		names, _, e := parseSource(src, file)
		file.Close()
		if e != nil || len(names) != f.Count {
			t.Fatal("cache")
		}
	}
}
