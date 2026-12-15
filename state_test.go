package main

import (
	"context"
	"github.com/miekg/dns"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFeedFailurePreservesCache(t *testing.T) {
	body := "one.example\ntwo.example\nthree.example\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	old := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	defer func() { http.DefaultTransport = old }()
	f, err := download(context.Background(), feed{source: srv.URL, path: filepath.Join(t.TempDir(), "cache")})
	if err != nil || f.Count != 3 {
		t.Fatal(f.Count, err)
	}
	original := body
	body = "one.example\n"
	next, err := download(context.Background(), f)
	if err == nil || next.Count != 3 {
		t.Fatal("accepted truncated subscription")
	}
	data, err := os.ReadFile(f.path)
	if err != nil || string(data) != original {
		t.Fatal("lost cache", err)
	}
}

func TestHints(t *testing.T) {
	m := new(dns.Msg)
	for _, line := range []string{"a.test. 50 IN CNAME alias.test.", "alias.test. 20 IN HTTPS 1 . ipv4hint=8.8.8.8,10.0.0.1", "alias.test. 12 IN SVCB 1 . ipv4hint=9.9.9.9", "bad.test. 15 IN HTTPS 1 . ipv4hint=1.1.1.1"} {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	got := answers("a.test.", m)
	if len(got) != 2 || got[netip.MustParseAddr("8.8.8.8")] != 20 || got[netip.MustParseAddr("9.9.9.9")] != 12 {
		t.Fatal(got)
	}
}

func TestRecovery(t *testing.T) {
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("SUBSCRIPTIONS", "")
	lab, err := newState()
	if err != nil {
		t.Fatal(err)
	}
	c := &controller{routes: map[netip.Addr]lease{}, lab: lab}
	for ip, d := range map[string]time.Duration{"8.8.4.4": time.Hour, "9.9.9.9": -time.Hour, "192.168.1.1": time.Hour} {
		if err := c.learn(netip.MustParseAddr(ip), lease{Domain: "example.org", Until: time.Now().Add(d)}); err != nil {
			t.Fatal(err)
		}
	}
	c.save()
	c.routes = map[netip.Addr]lease{}
	if err := c.restore(); err != nil {
		t.Fatal(err)
	}
	if len(c.routes) != 1 || c.routes[netip.MustParseAddr("8.8.4.4")].Domain != "example.org" {
		t.Fatal(c.routes)
	}
}
func TestPolicy(t *testing.T) {
	if suffix("Пример.РФ.") != "xn--e1afmkfd.xn--p1ai" {
		t.Fatal("IDNA")
	}
	names, _, err := parseFeed(strings.NewReader("*.Example.org\nexample.org\n# comment\n"))
	if err != nil || len(names) != 1 {
		t.Fatal(names, err)
	}
	if _, _, err = parseFeed(strings.NewReader("<html>error</html>")); err == nil {
		t.Fatal("accepted HTML")
	}
	s := &runtimeState{dir: t.TempDir(), feeds: []feed{{names: names}}}
	if _, ok := s.classify("sub.example.org.", policy{}, false); !ok {
		t.Fatal("missing suffix")
	}
	if _, ok := s.classify("otherexample.org.", policy{}, false); ok {
		t.Fatal("bad suffix")
	}
	if err := s.custom("0s DIRECT sub.example.org"); err != nil {
		t.Fatal(err)
	}
	if err := s.custom("invalid"); err == nil {
		t.Fatal("accepted malformed policy")
	}
	if _, ok := s.classify("sub.example.org.", policy{}, true); ok {
		t.Fatal("lost override")
	}
}
func TestExternalFeed(t *testing.T) {
	path := os.Getenv("TEST_FEED")
	if path == "" {
		t.Skip("no external fixture")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	names, skipped, err := parseFeed(f)
	if err != nil || len(names) < 1000000 {
		t.Fatal(len(names), err)
	}
	t.Logf("unique %d skipped %d", len(names), skipped)
}
