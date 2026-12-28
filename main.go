package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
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
			d = suffix(d)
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
			case *dns.HTTPS:
				hints(&v.SVCB, out)
			case *dns.SVCB:
				hints(v, out)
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
func hints(record *dns.SVCB, out map[netip.Addr]uint32) {
	if record.Priority == 0 {
		return
	}
	for _, field := range record.Value {
		if hints, ok := field.(*dns.SVCBIPv4Hint); ok {
			for _, raw := range hints.Hint {
				if ip, valid := netip.AddrFromSlice(raw.To4()); valid && public(ip) {
					out[ip] = record.Hdr.Ttl
				}
			}
		}
	}
}

type lease struct {
	Domain, Group string
	Until         time.Time
}
type controller struct {
	sync.Mutex
	routes map[netip.Addr]lease
	bgp    *speaker
	lab    *runtimeState
	dirty  bool
	ips    *ipManager
	pinned map[netip.Prefix]bool
}

func (c *controller) learn(ip netip.Addr, l lease) error {
	if !c.allowed(ip) {
		return nil
	}
	c.Lock()
	defer c.Unlock()
	old, ok := c.routes[ip]
	if ok && !l.Until.After(old.Until) {
		return nil
	}
	p := netip.PrefixFrom(ip, 32)
	if !ok {
		if len(c.routes) >= routeLimit {
			return fmt.Errorf("route limit")
		}
	}
	if c.bgp != nil && !c.pinned[p] && (!ok || category(l.Group) != category(old.Group)) {
		err := c.bgp.set(p, category(l.Group))
		if err != nil {
			return err
		}
	}
	c.routes[ip] = l
	c.dirty = true
	return nil
}
func (c *controller) expire(now time.Time) {
	c.Lock()
	defer c.Unlock()
	for ip, l := range c.routes {
		if !now.Before(l.Until) {
			p := netip.PrefixFrom(ip, 32)
			if c.bgp != nil && !c.pinned[p] {
				if err := c.bgp.set(p, 0); err != nil {
					log.Print(err)
					continue
				}
			}
			delete(c.routes, ip)
			c.dirty = true
		}
	}
}
func allowedClient(raw string) (map[netip.Addr]struct{}, error) {
	out := map[netip.Addr]struct{}{}
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		ip, err := netip.ParseAddr(item)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("AGH_IP: %s", item)
		}
		out[ip.Unmap()] = struct{}{}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("AGH_IP is empty")
	}
	return out, nil
}
func proxy(r rules, c *controller, clients map[netip.Addr]struct{}, up string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, m *dns.Msg) {
		fail := func(code int) { w.WriteMsg(new(dns.Msg).SetRcode(m, code)) }
		from, err := netip.ParseAddrPort(w.RemoteAddr().String())
		_, allowed := clients[from.Addr().Unmap()]
		if err != nil || !allowed || len(m.Question) != 1 || m.Opcode != dns.OpcodeQuery || m.Response {
			fail(dns.RcodeRefused)
			return
		}
		q := m.Question[0]
		p, matched := r.match(q.Name)
		ev := event{At: time.Now().UTC(), Name: q.Name, Kind: dns.Type(q.Qtype).String(), Result: "Отказ"}
		if c.lab != nil {
			defer func() { c.lab.record(ev) }()
			p, matched = c.lab.classify(q.Name, p, matched)
			if !matched && c.lab.normal != "" {
				ev.Server = c.lab.normal
			}
		}
		if (!matched && ev.Server == "") || q.Qclass != dns.ClassINET || q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
			fail(dns.RcodeRefused)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if matched {
			ev.Server = up
			ev.Group = p.group
		} else {
			ev.Group = "Обычный DNS"
		}
		reply, err := exchange(ctx, m, ev.Server)
		ev.Result = "Ошибка upstream"
		if err != nil || !reply.Response || len(reply.Question) != 1 || reply.Question[0] != q || reply.Truncated {
			fail(dns.RcodeServerFailure)
			return
		}
		ev.Result = dns.RcodeToString[reply.Rcode]
		for _, rr := range reply.Answer {
			if cn, ok := rr.(*dns.CNAME); ok {
				ev.Aliases = append(ev.Aliases, cn.Target)
			}
		}
		if reply.Rcode == dns.RcodeSuccess && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB) {
			for ip, ttl := range answers(q.Name, reply) {
				if !c.allowed(ip) {
					ev.Result += " · исключён " + ip.String()
					continue
				}
				ev.IPs = append(ev.IPs, fmt.Sprintf("%s (%ds)", ip, ttl))
				if !matched {
					continue
				}
				if err := c.learn(ip, lease{Domain: q.Name, Group: p.group, Until: time.Now().Add(time.Duration(ttl)*time.Second + p.extra)}); err != nil {
					ev.Result = "Ошибка маршрута: " + err.Error()
					log.Print(err)
					fail(dns.RcodeServerFailure)
					return
				}
			}
			if len(ev.IPs) == 0 {
				ev.Result += " · нет публичных IPv4"
			} else if matched {
				ev.Result += " · учтено в локальной таблице"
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

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

// Bind both sockets before dropping privileges. Serve only after initialization.
func bindDNS(addr string) ([]*dns.Server, error) {
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("bind DNS UDP: %w", err)
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("bind DNS TCP: %w", err)
	}
	return []*dns.Server{{PacketConn: udp, Net: "udp", Addr: addr}, {Listener: tcp, Net: "tcp", Addr: addr}}, nil
}

func main() {
	servers, err := bindDNS(env("DNS_ADDR", "127.0.0.1:5353"))
	if err != nil {
		log.Fatal(err)
	}
	// RouterOS can create a root-owned volume. Only initialize this fixed mount.
	if os.Geteuid() == 0 && os.Getenv("DATA_DIR") == "/data" {
		if err := os.Lchown("/data", 65532, 65532); err != nil {
			log.Fatal(err)
		}
		if err := syscall.Setgroups(nil); err != nil {
			log.Fatal(err)
		}
		if err := syscall.Setgid(65532); err != nil {
			log.Fatal(err)
		}
		if err := syscall.Setuid(65532); err != nil {
			log.Fatal(err)
		}
	}
	r := rules{}
	if path := os.Getenv("REGISTRY"); path != "" {
		if err := r.load(path, true); err != nil {
			log.Fatal(err)
		}
	}
	if err := r.load(env("POLICY", "domains.txt"), false); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	lab, err := newState()
	if err != nil {
		log.Fatal(err)
	}
	c := &controller{routes: map[netip.Addr]lease{}, lab: lab}
	if peer := os.Getenv("BGP_PEER"); peer != "" {
		c.bgp = start(peer, os.Getenv("BGP_LOCAL"))
	}
	c.ips, err = newIPs(lab.dir)
	if err != nil {
		log.Fatal(err)
	}

	if err := c.restore(); err != nil {
		log.Fatal(err)
	}
	c.pinned = make(map[netip.Prefix]bool)
	go c.ipLoop(ctx)
	go lab.updateLoop(ctx)
	token := os.Getenv("UI_TOKEN")
	web := env("HTTP_ADDR", "127.0.0.1:8080")
	if token == "" && web != "127.0.0.1:8080" {
		log.Fatal("UI_TOKEN required")
	}
	ui := c.serveUI(web, token, r)

	clients, err := allowedClient(env("AGH_IP", "127.0.0.1"))
	if err != nil {
		log.Fatal(err)
	}
	handler := proxy(r, c, clients, env("UPSTREAM", "77.88.8.8:53"))
	for _, srv := range servers {
		srv.Handler = handler
		go func() {
			if err := srv.ActivateAndServe(); err != nil && ctx.Err() == nil {
				log.Fatal(err)
			}
		}()
	}
	tick := time.NewTicker(time.Second)
	save := time.NewTicker(15 * time.Second)
	for {
		select {
		case now := <-tick.C:
			c.expire(now)
		case <-save.C:
			c.save()
		case <-ctx.Done():
			stop, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			for _, srv := range servers {
				_ = srv.ShutdownContext(stop)
			}
			_ = ui.Shutdown(stop)
			<-c.ips.done
			c.save()
			if c.bgp != nil {
				c.bgp.s.Stop()
			}
			return
		}
	}
}
func (c *controller) allowed(ip netip.Addr) bool {
	return public(ip) && (c.ips == nil || c.ips.safe(netip.PrefixFrom(ip, 32)))
}
