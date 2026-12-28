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
func TestURLHosts(t *testing.T) {
	n, b, e := parseFeed(strings.NewReader(strings.Repeat("https://EXAMPLE.org:443/x?q=2\nhttp://example.org/a\n", 15) + "ftp://test.org/a\nhttps://user@example.net/\nhttps://127.0.0.1/x\n"))
	if e != nil || b != 3 || len(n) != 1 || n[0] != "example.org" {
		t.Fatal(n, b, e)
	}
	d := t.TempDir()
	m, e := newIPs(d)
	if e != nil || len(m.feeds) != 1 || !m.feeds[0].Disabled || m.feeds[0].URL != afBase+"ip.lst" {
		t.Fatal(e)
	}
	t.Setenv("SUBSCRIPTIONS", "")
	os.Unsetenv("SUBSCRIPTIONS")
	if len(subscriptions(d)) != 2 || len(subscriptions("")) != 0 {
		t.Fatal("defaults")
	}
	t.Setenv("SUBSCRIPTIONS", "")
	if len(subscriptions(d)) != 0 {
		t.Fatal("empty override")
	}
}
func TestAFLists(t *testing.T) {
	dir := os.Getenv("TEST_AF")
	if dir == "" {
		t.Skip()
	}
	for _, k := range []string{"urls", "ip"} {
		f, e := os.Open(dir + "/" + k + ".lst")
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if k == "urls" {
			n, b, e := parseFeed(f)
			t.Log(len(n), b, e)
			if e != nil {
				t.Fatal(e)
			}
		} else {
			m := ipManager{}
			n, b, e := m.parse(f)
			t.Log(len(n), b, e)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
}
func TestSinkhole(t *testing.T) {
	m := new(dns.Msg)
	for _, s := range []string{"ad.test. 30 IN A 0.0.0.0", "ad.test. 30 IN HTTPS 1 . ipv4hint=0.0.0.0", "ad.test. 30 IN SVCB 1 . ipv4hint=0.0.0.0"} {
		rr, e := dns.NewRR(s)
		if e != nil {
			t.Fatal(e)
		}
		m.Answer = append(m.Answer, rr)
	}
	if len(answers("ad.test.", m)) != 0 {
		t.Fatal("sinkhole")
	}
	c := &controller{ips: &ipManager{deny: []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}}, routes: map[netip.Addr]lease{}}
	for _, ip := range []string{"0.0.0.0", "9.9.9.9", "127.0.0.1"} {
		if e := c.learn(netip.MustParseAddr(ip), lease{}); e != nil || len(c.routes) != 0 {
			t.Fatal(ip)
		}
	}
	for _, p := range []string{"0.0.0.0/0", "0.0.0.0/32", "8.8.0.0/15", "10.0.0.0/16"} {
		if new(speaker).set(netip.MustParsePrefix(p), ipCommunity) == nil {
			t.Fatal(p)
		}
	}
	if new(speaker).set(netip.MustParsePrefix("8.8.0.0/16"), category("X")) == nil {
		t.Fatal("DNS subnet")
	}
}
