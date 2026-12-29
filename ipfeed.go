package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxIPs = 100000

type ipFeed struct {
	URL      string
	Minutes  int
	Disabled bool
	Updated  time.Time
	Changed  time.Time
	Hash     string
	Tag      string
	Prefixes []netip.Prefix
	Skipped  int
	status   string
	next     time.Time
}

func (f ipFeed) Status() string { return f.status }

// Freshness warns when upstream content or its release tag looks outdated.
func (f ipFeed) Freshness() string { return freshness(f.Tag, f.Changed) }

type ipManager struct {
	sync.Mutex
	path       string
	limit      int
	deny       []netip.Prefix
	feeds      []ipFeed
	want       map[netip.Prefix]bool
	wake, done chan struct{}
	problem    string
}

func newIPs(dir string) (*ipManager, error) {
	n, e := strconv.Atoi(env("IP_ROUTE_LIMIT", "800"))
	if e != nil || n < 0 || n > maxIPs {
		return nil, errors.New("IP_ROUTE_LIMIT: 0..100000")
	}
	m := &ipManager{limit: n, wake: make(chan struct{}, 1), done: make(chan struct{})}
	for _, s := range strings.Fields(os.Getenv("IP_EXCLUDE")) {
		p, e := prefix(s)
		if e != nil {
			return nil, e
		}
		m.deny = append(m.deny, p.Masked())
	}
	if dir == "" {
		return m, nil
	}
	m.path = filepath.Join(dir, "ip-feeds.json")
	data, e := os.ReadFile(m.path)
	if os.IsNotExist(e) {
		m.feeds = []ipFeed{{URL: afBase + "ip.lst", Minutes: 360, Disabled: true}}
		return m, nil
	}
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(data, &m.feeds); e != nil {
		return nil, e
	}
	for i, f := range m.feeds {
		if !validFeed(f) {
			return nil, errors.New("invalid IP subscription cache")
		}
		m.feeds[i].Prefixes = slices.DeleteFunc(f.Prefixes, func(p netip.Prefix) bool { return !m.safe(p) })
		m.feeds[i].status = "Кеш · ожидает проверки"
	}
	m.want, e = m.union(m.feeds)
	if e != nil {
		m.problem = e.Error()
	}
	return m, nil
}
func prefix(s string) (netip.Prefix, error) {
	if a, e := netip.ParseAddr(s); e == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), nil
	}
	p, e := netip.ParsePrefix(s)
	if e != nil || !p.Addr().Is4() {
		return netip.Prefix{}, errors.New("ожидается IPv4 или CIDR")
	}
	return p, nil
}
func (m *ipManager) safe(p netip.Prefix) bool {
	if p.Bits() < 16 || p.Masked() != p || !public(p.Addr()) {
		return false
	}
	for _, list := range [][]netip.Prefix{excluded, m.deny} {
		for _, x := range list {
			if x.Overlaps(p) {
				return false
			}
		}
	}
	return true
}
func (m *ipManager) parse(r io.Reader) ([]netip.Prefix, int, error) {
	lr := &io.LimitedReader{R: r, N: 8<<20 + 1}
	sc := bufio.NewScanner(lr)
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	skip := 0
	for sc.Scan() {
		s, _, _ := strings.Cut(sc.Text(), "#")
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "!") {
			continue
		}
		p, e := prefix(s)
		if e != nil || p != p.Masked() {
			if v, err := netip.ParsePrefix(s); err == nil && v.Addr().Is6() && v == v.Masked() {
				skip++
				continue
			}
			return nil, skip, errors.New("неверный формат IP/CIDR")
		}
		if !m.safe(p) || seen[p] {
			skip++
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) > maxIPs {
			return nil, skip, errors.New("более 100000 префиксов")
		}
	}
	if sc.Err() != nil || lr.N == 0 || len(out) == 0 {
		return nil, skip, errors.New("пустой, повреждённый или слишком большой список")
	}
	return out, skip, nil
}
func validFeed(f ipFeed) bool {
	u, e := url.Parse(f.URL)
	return e == nil && len(f.URL) <= 2048 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && (u.Port() == "" || u.Port() == "443") && f.Minutes >= 5 && f.Minutes <= 10080
}

// Check the selected socket address rather than a prior DNS lookup.
var ipClient = &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if len(via) > 4 || r.URL.Scheme != "https" || (r.URL.Port() != "" && r.URL.Port() != "443") {
		return http.ErrUseLastResponse
	}
	return nil
}, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
	d := net.Dialer{Control: publicSocket}
	return d.DialContext(ctx, "tcp4", addr)
}}}

func publicSocket(_, addr string, _ syscall.RawConn) error {
	a, e := netip.ParseAddrPort(addr)
	if e != nil || !public(a.Addr()) || a.Port() != 443 {
		return errors.New("non-public endpoint")
	}
	return nil
}
func (m *ipManager) fetch(ctx context.Context, f ipFeed) (ipFeed, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if e != nil {
		return f, errors.New("неверный URL")
	}
	res, e := ipClient.Do(req)
	if e != nil {
		return f, errors.New("ошибка HTTPS или недоступный адрес")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return f, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	oldCount := len(f.Prefixes)
	h := sha256.New()
	f.Prefixes, f.Skipped, e = m.parse(io.TeeReader(res.Body, h))
	if e == nil && 2*len(f.Prefixes) < oldCount {
		return f, errors.New("список сократился более чем вдвое")
	}
	if e != nil {
		return f, e
	}
	now := time.Now().UTC()
	if sum := hex.EncodeToString(h.Sum(nil)); sum != f.Hash {
		f.Hash, f.Changed = sum, now
	}
	f.Tag = releaseTag(res.Request.URL.Path)
	f.Updated = now
	f.status = "Обновлено"
	f.next = f.Updated.Add(time.Duration(f.Minutes) * time.Minute)
	return f, nil
}

const feedMaxAge = 48 * time.Hour

// releaseTag returns <tag> from a GitHub release asset URL /releases/download/<tag>/<file>.
func releaseTag(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == "releases" && parts[i+1] == "download" {
			return parts[i+2]
		}
	}
	return ""
}

// tagTime parses timestamp release tags such as 202612281700.
func tagTime(tag string) (time.Time, bool) {
	if len(tag) == 16 {
		t, e := time.Parse("2006-01-02_15-04", tag)
		return t, e == nil
	}
	if len(tag) == 12 {
		t, e := time.Parse("200601021504", tag)
		return t.UTC(), e == nil
	}
	return time.Time{}, false
}

func humanAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "меньше минуты"
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d ч", int(d.Hours()))
	default:
		return fmt.Sprintf("%d дн", int(d.Hours()/24))
	}
}

// freshness flags release tags older than 48h or content unchanged for 7 days.
func freshness(tag string, changed time.Time) string {
	if t, ok := tagTime(tag); ok {
		if age := time.Since(t); age > feedMaxAge {
			return fmt.Sprintf("релиз %s опубликован %s назад", tag, humanAge(age))
		}
		return ""
	}
	if !changed.IsZero() {
		if age := time.Since(changed); age > 7*24*time.Hour {
			return "содержимое не менялось " + humanAge(age)
		}
	}
	return ""
}

func (m *ipManager) union(fs []ipFeed) (map[netip.Prefix]bool, error) {
	want := map[netip.Prefix]bool{}
	for _, f := range fs {
		if !f.Disabled {
			for _, p := range f.Prefixes {
				want[p] = true
			}
		}
	}
	if len(want) > m.limit {
		return nil, fmt.Errorf("%d префиксов: лимит %d", len(want), m.limit)
	}
	return want, nil
}
