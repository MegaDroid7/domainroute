package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"
)

func TestDNS(t *testing.T) {
	r := rules{}
	if err := r.load("domains.txt", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.match("notchatgpt.com."); ok {
		t.Fatal("suffix boundary")
	}
	if p, ok := r.match("Video.TWIMG.com."); !ok || p.extra != 3*time.Hour {
		t.Fatal(p)
	}
	sock, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := &dns.Server{PacketConn: sock, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		for _, s := range []string{"video.twimg.com. 30 IN CNAME test.example.", "test.example. 40 IN A 8.8.8.8", "test.example. 40 IN A 10.1.1.1", "other.example. 40 IN A 1.1.1.1"} {
			rr, _ := dns.NewRR(s)
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})}
	go up.ActivateAndServe()
	defer up.Shutdown()
	clients, err := allowedClient("127.0.0.1, 10.0.0.2")
	if err != nil || len(clients) != 2 {
		t.Fatal(err, clients)
	}
	if _, err := allowedClient("127.0.0.1, bad"); err == nil {
		t.Fatal("invalid client accepted")
	}
	c := &controller{routes: map[netip.Addr]lease{}}
	for _, network := range []string{"tcp", "udp"} {
		s := &dns.Server{Handler: proxy(r, c, clients, sock.LocalAddr().String())}
		var address string
		if network == "tcp" {
			s.Listener, err = net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address = s.Listener.Addr().String()
		} else {
			s.PacketConn, err = net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address = s.PacketConn.LocalAddr().String()
		}
		go s.ActivateAndServe()
		defer s.Shutdown()
		for name, code := range map[string]int{"video.twimg.com.": 0, "other.example.": dns.RcodeRefused} {
			reply, _, e := (&dns.Client{Net: network}).Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), address)
			if e != nil || reply.Rcode != code {
				t.Fatal(network, name, e, reply)
			}
		}
		if network != "udp" {
			continue
		}
		client := &dns.Client{Net: network}
		normal := &controller{routes: map[netip.Addr]lease{}, lab: &runtimeState{normal: sock.LocalAddr().String()}}
		// A separate listener avoids changing the handler while the server is running.
		p, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyServer := &dns.Server{PacketConn: p, Handler: proxy(r, normal, clients, "127.0.0.1:1")}
		go proxyServer.ActivateAndServe()
		reply, _, err := client.Exchange(new(dns.Msg).SetQuestion("other.example.", dns.TypeA), p.LocalAddr().String())
		proxyServer.Shutdown()
		if err != nil || reply.Rcode != dns.RcodeSuccess || len(normal.routes) != 0 {
			t.Fatal("unmatched should pass without BGP", reply, err)
		}
	}
	c.Lock()
	defer c.Unlock()
	if len(c.routes) != 1 || time.Until(c.routes[netip.MustParseAddr("8.8.8.8")].Until) < 3*time.Hour {
		t.Fatal(c.routes)
	}
}

func TestLocalBGP(t *testing.T) {
	b := &speaker{server.NewBgpServer(), "10.0.0.2"}
	go b.s.Serve()
	defer b.s.Stop()
	ctx := context.Background()
	if err := b.s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: 65010, RouterId: b.local, ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	c := &controller{routes: map[netip.Addr]lease{}, bgp: b}
	ip := netip.MustParseAddr("8.8.4.4")
	now := time.Now()
	for i, d := range []time.Duration{time.Hour, 3 * time.Hour, 2 * time.Hour} {
		if err := c.learn(ip, lease{Group: []string{"Реестр", "X", "OpenAI"}[i], Until: now.Add(d)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, hours := range []int{2, 4} {
		c.expire(now.Add(time.Duration(hours) * time.Hour))
		n := 0
		err := b.s.ListPath(ctx, &api.ListPathRequest{Family: family}, func(d *api.Destination) {
			if d.Prefix == "8.8.4.4/32" {
				if len(d.Paths) != 1 {
					t.Errorf("path count %d", len(d.Paths))
					return
				}
				var tags api.CommunitiesAttribute
				for _, attr := range d.Paths[0].Pattrs {
					if attr.MessageIs(&tags) {
						_ = attr.UnmarshalTo(&tags)
					}
				}
				if len(tags.Communities) != 2 || tags.Communities[0] != 65010<<16|100 || tags.Communities[1] != 65010<<16|102 {
					t.Errorf("communities %v", tags.Communities)
				}
				n++
			}
		})
		if err != nil || (hours == 2 && n != 1) || (hours == 4 && n != 0) {
			t.Fatal(hours, n, err)
		}
	}
}
