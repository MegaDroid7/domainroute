package main

import (
	"context"
	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIPSubscriptions(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IP_EXCLUDE", "9.9.9.9")
	t.Setenv("IP_ROUTE_LIMIT", "2")
	m, e := newIPs(dir)
	if e != nil {
		t.Fatal(e)
	}
	ps, n, e := m.parse(strings.NewReader("8.8.8.8 # host\n8.8.8.8/32\n1.1.1.0/24\n9.9.9.0/24\n192.168.1.1\n0.0.0.0/0"))
	if e != nil || n != 4 || len(ps) != 2 {
		t.Fatal(ps, n, e)
	}
	for _, s := range []string{"", "8.8.8.8\ninvalid", "1.1.1.1/24", "::1"} {
		if _, _, e = m.parse(strings.NewReader(s)); e == nil {
			t.Fatal(s)
		}
	}
	a := ipFeed{URL: "https://example.org/a", Minutes: 10, Prefixes: ps}
	b := a
	b.URL += "b"
	b.Prefixes = ps[:1]
	if e = m.commit([]ipFeed{a, b}); e != nil || len(m.want) != 2 {
		t.Fatal(e)
	}
	b.Prefixes = []netip.Prefix{netip.MustParsePrefix("8.8.4.4/32")}
	if m.commit([]ipFeed{a, b}) == nil {
		t.Fatal("limit")
	}
	m, e = newIPs(dir)
	if e != nil || len(m.want) != 2 {
		t.Fatal(e)
	}
	if e = m.edit(url.Values{"op": {"toggle"}, "id": {a.URL}}); e != nil || len(m.want) != 1 || !m.want[ps[0]] {
		t.Fatal(m.want, e)
	}
	if e = m.edit(url.Values{"op": {"delete"}, "id": {b.URL}}); e != nil || len(m.want) != 0 {
		t.Fatal(m.want, e)
	}
}
func TestIPBGP(t *testing.T) {
	ctx := context.Background()
	s := server.NewBgpServer()
	go s.Serve()
	defer s.Stop()
	local := "10.0.0.1"
	if e := s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: 65010, RouterId: local, ListenPort: -1}}); e != nil {
		t.Fatal(e)
	}
	c := &controller{bgp: &speaker{s, local}, routes: map[netip.Addr]lease{}, pinned: map[netip.Prefix]bool{}}
	host := netip.MustParsePrefix("8.8.8.8/32")
	network := netip.MustParsePrefix("1.1.1.0/24")
	both := map[netip.Prefix]bool{host: true, network: true}
	check := func(want map[string]uint32) {
		t.Helper()
		count := 0
		e := s.ListPath(ctx, &api.ListPathRequest{Family: family, TableType: api.TableType_GLOBAL}, func(d *api.Destination) {
			for _, p := range d.Paths {
				count++
				var got uint32
				for _, a := range p.Pattrs {
					var tags api.CommunitiesAttribute
					if a.UnmarshalTo(&tags) == nil && len(tags.Communities) == 2 {
						got = tags.Communities[1]
					}
				}
				if got == 0 || want[d.Prefix] != got {
					t.Errorf("unexpected %s %d", d.Prefix, got)
				}
			}
		})
		if e != nil || count != len(want) {
			t.Fatalf("%d paths: %v", count, e)
		}
	}
	if e := c.syncIPs(ctx, both); e != nil {
		t.Fatal(e)
	}
	if e := c.learn(host.Addr(), lease{Group: "X", Until: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	check(map[string]uint32{host.String(): ipCommunity, network.String(): ipCommunity})
	if e := c.syncIPs(ctx, nil); e != nil {
		t.Fatal(e)
	}
	check(map[string]uint32{host.String(): category("X")})
	if e := c.syncIPs(ctx, both); e != nil {
		t.Fatal(e)
	}
	c.expire(time.Now().Add(2 * time.Hour))
	check(map[string]uint32{host.String(): ipCommunity, network.String(): ipCommunity})
	if e := c.syncIPs(ctx, nil); e != nil {
		t.Fatal(e)
	}
	check(nil)
}

func TestMixedCIDR(t *testing.T) {
	m := &ipManager{}
	ps, n, err := m.parse(strings.NewReader("91.108.4.0/22\n2001:b28:f23d::/48\n149.154.160.0/20"))
	if err != nil || n != 1 || len(ps) != 2 || ps[0].String() != "91.108.4.0/22" || ps[1].String() != "149.154.160.0/20" {
		t.Fatal(ps, n, err)
	}
	for _, s := range []string{"2001:b28:f23d::/48", "8.8.8.8\n2001:xyz::/48", "8.8.8.8\n2001:db8::1/48"} {
		if _, _, err := m.parse(strings.NewReader(s)); err == nil {
			t.Fatal(s)
		}
	}
}
