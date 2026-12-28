package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

// Headroom under the RouterOS input prefix limit of 5000.
const routeLimit = 4000
const feedLimit = 80 << 20

type feed struct {
	Next           time.Time
	Host, Status   string
	Updated        time.Time
	Changed        time.Time
	Hash, Tag      string
	Count, Skipped int
	source, path   string
	names          []string
}

// Freshness warns when upstream content or its release tag looks outdated.
func (f feed) Freshness() string { return freshness(f.Tag, f.Changed) }

type event struct {
	At                                time.Time
	Name, Kind, Group, Result, Server string
	IPs, Aliases                      []string
}
type runtimeState struct {
	sync.RWMutex
	dir, normal string
	feeds       []feed
	events      []event
	refresh     chan struct{}
	overrides   rules
}

const afBase = "https://antifilter.download/list/"

func subscriptions(dir string) []string {
	raw, set := os.LookupEnv("SUBSCRIPTIONS")
	if !set && dir != "" {
		return []string{afBase + "domains.lst", afBase + "urls.lst"}
	}
	return strings.Fields(raw)
}
func newState() (*runtimeState, error) {
	s := &runtimeState{dir: os.Getenv("DATA_DIR"), normal: os.Getenv("DEFAULT_UPSTREAM"), refresh: make(chan struct{}, 1), overrides: rules{}}
	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0700); err != nil {
			return nil, err
		}
		if err := atomicWrite(filepath.Join(s.dir, ".check"), nil); err != nil {
			return nil, err
		}
		path := filepath.Join(s.dir, "custom.txt")
		if err := s.overrides.load(path, false); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	for _, src := range subscriptions(s.dir) {
		u, err := url.Parse(src)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || s.dir == "" || len(s.feeds) >= 8 {
			return nil, fmt.Errorf("require DATA_DIR and up to 8 HTTPS subscriptions")
		}
		f := feed{Host: u.Hostname(), source: src, path: filepath.Join(s.dir, fmt.Sprintf("%x.lst", sha256.Sum256([]byte(src)))), Status: "Ожидание"}
		switch src {
		case insideURL:
			f.Host = "ITDog · Russia/inside-raw.lst"
		case blockedURL:
			f.Host = "RunetFreedom · ru-blocked.txt"
		}
		if src == afBase+"domains.lst" || src == afBase+"urls.lst" {
			f.Host = src[len("https://"):]
		}
		if file, err := os.Open(f.path); err == nil {
			info, _ := file.Stat()
			names, bad, e := parseSource(src, file)
			file.Close()
			if e == nil && info != nil {
				f.names = names
				f.Count = len(names)
				f.Skipped = bad
				f.Updated = info.ModTime().UTC()
				f.Status = "Из кеша"
			}
		}
		s.feeds = append(s.feeds, f)
	}
	return s, nil
}

func suffix(raw string) string {
	name := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(raw), "*."), ".")
	for _, ch := range name {
		if ch > 127 {
			ascii, err := idna.Lookup.ToASCII(name)
			if err != nil {
				return ""
			}
			return ascii
		}
	}
	return name
}

func parseFeed(r io.Reader) ([]string, int, error) {
	scan := bufio.NewScanner(r)
	names := []string{}
	bad := 0
	for scan.Scan() {
		raw, _, _ := strings.Cut(scan.Text(), "#")
		name := strings.TrimPrefix(strings.TrimSpace(raw), "domain:")
		if name == "" || strings.HasPrefix(name, "!") {
			continue
		}
		if strings.Contains(name, "://") {
			u, err := url.Parse(name)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
				bad++
				continue
			}
			name = strings.Clone(u.Hostname())
		}
		name = suffix(name)
		valid := len(name) <= 253 && strings.Contains(name, ".")
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				valid = false
				break
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
					valid = false
					break
				}
			}
		}
		if _, err := netip.ParseAddr(name); err == nil || !valid {
			bad++
			continue
		}
		names = append(names, name)
		if len(names) > 3500000 {
			return nil, bad, fmt.Errorf("too many domains")
		}
	}
	if err := scan.Err(); err != nil {
		return nil, bad, err
	}
	if len(names) == 0 || bad > len(names)/10 {
		return nil, bad, fmt.Errorf("invalid feed")
	}
	slices.Sort(names)
	return slices.Compact(names), bad, nil
}

func (s *runtimeState) classify(name string, p policy, matched bool) (policy, bool) {
	s.RLock()
	defer s.RUnlock()
	if x, ok := s.overrides.match(name); ok {
		return x, x.group != "DIRECT"
	}
	if matched {
		return p, true
	}
	for d := strings.ToLower(strings.TrimSuffix(name, ".")); d != ""; {
		for _, f := range s.feeds {
			if _, ok := slices.BinarySearch(f.names, d); ok {
				return policy{"Реестр", 30 * time.Minute}, true
			}
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return policy{}, false
}
func (s *runtimeState) record(e event) {
	s.Lock()
	defer s.Unlock()
	if len(s.events) == 200 {
		s.events = slices.Delete(s.events, 0, 1)
	}
	s.events = append(s.events, e)
}

func download(ctx context.Context, f feed) (feed, error) {
	var tag string
	client := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if t := releaseTag(r.URL.Path); t != "" && r.URL.Hostname() == "github.com" {
			tag = t
		}
		if len(via) > 4 || r.URL.Scheme != "https" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", f.source, nil)
	if err != nil {
		return f, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return f, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return f, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if tag == "" {
		tag = releaseTag(resp.Request.URL.Path)
	}
	if f.source == insideURL || f.source == blockedURL {
		current, ok := tagTime(tag)
		previous, known := tagTime(f.Tag)
		if !ok || time.Since(current) > 48*time.Hour || current.After(time.Now().Add(6*time.Hour)) || known && current.Before(previous) {
			return f, fmt.Errorf("invalid or stale release")
		}
	}
	temp, err := os.CreateTemp(filepath.Dir(f.path), ".feed-*")
	if err != nil {
		return f, err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(temp, h), io.LimitReader(resp.Body, feedLimit+1))
	if err != nil || n > feedLimit {
		return f, fmt.Errorf("feed download failed")
	}
	if _, err = temp.Seek(0, 0); err != nil {
		return f, err
	}
	names, bad, err := parseSource(f.source, temp)
	if err != nil || len(names)*2 < f.Count {
		return f, fmt.Errorf("invalid or truncated feed")
	}
	if err = temp.Sync(); err != nil {
		return f, err
	}
	if err = temp.Close(); err != nil {
		return f, err
	}
	if err = os.Rename(temp.Name(), f.path); err != nil {
		return f, err
	}
	f.names = names
	f.Count = len(names)
	f.Skipped = bad
	now := time.Now().UTC()
	if sum := hex.EncodeToString(h.Sum(nil)); sum != f.Hash {
		f.Hash, f.Changed = sum, now
	}
	f.Tag = tag
	f.Updated = now
	f.Status = "Готово"
	return f, nil
}
func (s *runtimeState) updateLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	force := true
	defer tick.Stop()
	for {
		for i, f := range s.feeds {
			if ctx.Err() != nil {
				return
			}
			if !force && time.Now().Before(f.Next) {
				continue
			}
			fresh, err := download(ctx, f)
			fresh.Next = time.Now().UTC().Add(time.Hour)
			if err != nil {
				fresh.Next = time.Now().UTC().Add(5 * time.Minute)
				fresh.Status = "Ошибка обновления"
				log.Printf("subscription %s: update failed (%T)", f.Host, err)
			}
			s.Lock()
			s.feeds[i] = fresh
			s.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			force = false
		case <-s.refresh:
			force = true
		}
	}
}
func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".write-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func (c *controller) save() {
	if c.lab.dir == "" {
		return
	}
	c.Lock()
	if !c.dirty {
		c.Unlock()
		return
	}
	data, err := json.Marshal(c.routes)
	c.dirty = false
	c.Unlock()
	if err == nil {
		err = atomicWrite(filepath.Join(c.lab.dir, "routes.json"), data)
	}
	if err != nil {
		log.Print(err)
		c.Lock()
		c.dirty = true
		c.Unlock()
	}
}
func (c *controller) restore() error {
	if c.lab.dir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(c.lab.dir, "routes.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved map[netip.Addr]lease
	if err = json.Unmarshal(data, &saved); err != nil {
		return err
	}
	for ip, l := range saved {
		if !c.allowed(ip) || !l.Until.After(time.Now()) {
			continue
		}
		if err = c.learn(ip, l); err != nil {
			return err
		}
	}
	return nil
}

func (f feed) Stale() bool { return f.Updated.IsZero() || time.Since(f.Updated) > 3*time.Hour }
