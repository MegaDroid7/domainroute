package main

import (
	"bufio"
	"context"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type policy struct {
	group string
	extra time.Duration
}
type rules map[string]policy

func (r rules) load(path string, registry bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		p := policy{"Реестр", 30 * time.Minute}
		if !registry {
			if len(fields) < 3 {
				return fmt.Errorf("invalid policy: %s", line)
			}
			p.extra, err = time.ParseDuration(fields[0])
			if err != nil {
				return err
			}
			p.group = fields[1]
			fields = fields[2:]
		} else if len(fields) != 1 {
			return fmt.Errorf("expected one domain per line")
		}
		for _, d := range fields {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(d, "*."), "."))
			if _, ok := dns.IsDomainName(d); !ok || !strings.Contains(d, ".") || net.ParseIP(d) != nil {
				return fmt.Errorf("invalid suffix %q", d)
			}
			r[d] = p
		}
	}
	return s.Err()
}
func (r rules) match(name string) (policy, bool) {
	for d := strings.ToLower(strings.TrimSuffix(name, ".")); d != ""; {
		if p, ok := r[d]; ok {
			return p, true
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return policy{}, false
}

// Only follow the requested name's CNAME chain, never unrelated answer or glue records.
func answers(q string, msg *dns.Msg) map[netip.Addr]uint32 {
	out := map[netip.Addr]uint32{}
	for depth := 0; depth < 16; depth++ {
		next := ""
		for _, rr := range msg.Answer {
			if !strings.EqualFold(q, rr.Header().Name) || rr.Header().Class != dns.ClassINET {
				continue
			}
			switch v := rr.(type) {
			case *dns.CNAME:
				next = v.Target
			case *dns.A:
				ip, ok := netip.AddrFromSlice(v.A.To4())
				if ok && public(ip) {
					out[ip] = v.Hdr.Ttl
				}
			}
		}
		if next == "" {
			break
		}
		q = next
	}
	return out
}

type lease struct {
	Domain, Group string
	Until         time.Time
	id            []byte
}
type controller struct {
	sync.Mutex
	routes map[netip.Addr]lease
	bgp    *speaker
}

func (c *controller) learn(ip netip.Addr, l lease) error {
	c.Lock()
	defer c.Unlock()
	old, ok := c.routes[ip]
	if ok && !l.Until.After(old.Until) {
		return nil
	}
	l.id = old.id
	if !ok {
		if len(c.routes) >= 10000 {
			return fmt.Errorf("route limit")
		}
		if c.bgp != nil {
			id, err := c.bgp.add(ip)
			if err != nil {
				return err
			}
			l.id = id
		}
	}
	c.routes[ip] = l
	return nil
}
func (c *controller) expire(now time.Time) {
	c.Lock()
	defer c.Unlock()
	for ip, l := range c.routes {
		if !now.Before(l.Until) {
			if c.bgp != nil {
				if err := c.bgp.remove(l.id); err != nil {
					log.Print(err)
					continue
				}
			}
			delete(c.routes, ip)
		}
	}
}
func proxy(r rules, c *controller, client netip.Addr, up string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, m *dns.Msg) {
		fail := func(code int) { w.WriteMsg(new(dns.Msg).SetRcode(m, code)) }
		from, err := netip.ParseAddrPort(w.RemoteAddr().String())
		if err != nil || from.Addr().Unmap() != client || len(m.Question) != 1 || m.Opcode != dns.OpcodeQuery || m.Response {
			fail(dns.RcodeRefused)
			return
		}
		q := m.Question[0]
		p, ok := r.match(q.Name)
		if !ok || q.Qclass != dns.ClassINET || q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
			fail(dns.RcodeRefused)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		reply, _, err := (&dns.Client{Net: "udp"}).ExchangeContext(ctx, m, up)
		if err == nil && reply.Truncated {
			reply, _, err = (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, m, up)
		}
		if err != nil || !reply.Response || len(reply.Question) != 1 || reply.Question[0] != q || reply.Truncated {
			fail(dns.RcodeServerFailure)
			return
		}
		if reply.Rcode == dns.RcodeSuccess && q.Qtype == dns.TypeA {
			for ip, ttl := range answers(q.Name, reply) {
				if err := c.learn(ip, lease{Domain: q.Name, Group: p.group, Until: time.Now().Add(time.Duration(ttl)*time.Second + p.extra)}); err != nil {
					log.Print(err)
					fail(dns.RcodeServerFailure)
					return
				}
			}
		}
		if w.RemoteAddr().Network() == "udp" {
			size := dns.MinMsgSize
			if opt := m.IsEdns0(); opt != nil {
				size = int(opt.UDPSize())
			}
			reply.Truncate(min(size, 1232))
		}
		w.WriteMsg(reply)
	}
}

var page = template.Must(template.New("ru").Parse(`<!doctype html><html lang="ru"><meta charset="utf-8"><title>DomainRoute</title>
<style>body{font:16px system-ui;margin:5%;background:#102131;color:#e3f2ff}td,th{padding:10px;text-align:left;border-bottom:1px solid #375166}h1{color:#58ddbf}</style>
<h1>DomainRoute · MikroTik</h1><p>{{if .BGP}}BGP включён · локальные маршруты, установка на MikroTik не проверена{{else}}Наблюдение · BGP выключен{{end}}</p>
<h2>Адресов: {{len .Rows}}</h2><table><tr><th>IPv4</th><th>Последнее продление</th><th>Политика</th><th>Действует до (UTC)</th></tr>
{{range $ip,$l:=.Rows}}<tr><td>{{$ip}}</td><td>{{$l.Domain}}</td><td>{{$l.Group}}</td><td>{{$l.Until.UTC.Format "02.01 15:04:05"}}</td></tr>{{end}}</table></html>`))

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
func main() {
	r := rules{}
	if path := os.Getenv("REGISTRY"); path != "" {
		if err := r.load(path, true); err != nil {
			log.Fatal(err)
		}
	}
	if err := r.load(env("POLICY", "domains.txt"), false); err != nil {
		log.Fatal(err)
	}
	c := &controller{routes: map[netip.Addr]lease{}}
	if peer := os.Getenv("BGP_PEER"); peer != "" {
		c.bgp = start(peer, os.Getenv("BGP_LOCAL"))
	}
	go func() {
		for now := range time.Tick(time.Second) {
			c.expire(now)
		}
	}()
	token := os.Getenv("UI_TOKEN")
	web := env("HTTP_ADDR", "127.0.0.1:8080")
	if token == "" && web != "127.0.0.1:8080" {
		log.Fatal("UI_TOKEN required")
	}
	go func() {
		h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, pass, ok := req.BasicAuth()
			if token != "" && (!ok || pass != token) {
				w.Header().Set("WWW-Authenticate", `Basic realm="DomainRoute"`)
				http.Error(w, "Нет доступа", 401)
				return
			}
			rows := map[string]lease{}
			c.Lock()
			for ip, l := range c.routes {
				rows[ip.String()] = l
			}
			c.Unlock()
			w.Header().Set("Cache-Control", "no-store")
			page.Execute(w, map[string]any{"Rows": rows, "BGP": c.bgp != nil})
		})
		srv := http.Server{Addr: web, Handler: h, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}()
	handler := proxy(r, c, netip.MustParseAddr(env("AGH_IP", "127.0.0.1")), env("UPSTREAM", "77.88.8.8:53"))
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: env("DNS_ADDR", "127.0.0.1:5353"), Net: network, Handler: handler}
		go func() { log.Fatal(srv.ListenAndServe()) }()
	}
	select {}
}
