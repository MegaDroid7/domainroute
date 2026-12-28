package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Call under m.Lock. Published prefix slices and sets are immutable.
func (m *ipManager) commit(fs []ipFeed) error {
	want, e := m.union(fs)
	if e != nil {
		return e
	}
	data, e := json.Marshal(fs)
	if e != nil {
		return e
	}
	if e = atomicWrite(m.path, data); e != nil {
		return e
	}
	m.feeds, m.want, m.problem = fs, want, ""
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return nil
}
func (m *ipManager) edit(v url.Values) error {
	m.Lock()
	defer m.Unlock()
	fs := slices.Clone(m.feeds)
	i := slices.IndexFunc(fs, func(f ipFeed) bool { return f.URL == v.Get("id") })
	op := v.Get("op")
	if op == "add" {
		if len(fs) >= 8 {
			return errors.New("уже 8 подписок")
		}
		fs = append(fs, ipFeed{})
		i = len(fs) - 1
	} else if i < 0 {
		return errors.New("источник не найден")
	}
	f := &fs[i]
	switch op {
	case "add", "save":
		raw := strings.TrimSpace(v.Get("source"))
		if raw != f.URL {
			*f = ipFeed{URL: raw, Disabled: f.Disabled}
		}
		f.Minutes, _ = strconv.Atoi(v.Get("minutes"))
		if !validFeed(*f) {
			return errors.New("нужен HTTPS URL и интервал 5–10080 минут")
		}
		for j, x := range fs {
			if i != j && x.URL == raw {
				return errors.New("источник уже добавлен")
			}
		}
	case "toggle":
		f.Disabled = !f.Disabled
	case "delete":
		return m.commit(slices.Delete(fs, i, i+1))
	case "refresh":
		if f.Disabled {
			return errors.New("источник отключён")
		}
	default:
		return errors.New("неизвестная операция")
	}
	f.next = time.Time{}
	f.status = "В очереди"
	return m.commit(fs)
}
func (m *ipManager) update(ctx context.Context) {
	m.Lock()
	i := slices.IndexFunc(m.feeds, func(f ipFeed) bool { return !f.Disabled && !time.Now().Before(f.next) })
	if i < 0 {
		m.Unlock()
		return
	}
	stamp := time.Now()
	m.feeds[i].next = stamp
	m.feeds[i].status = "Загрузка…"
	f := m.feeds[i]
	m.Unlock()
	fresh, e := m.fetch(ctx, f)
	m.Lock()
	defer m.Unlock()
	if i >= len(m.feeds) || m.feeds[i].next != stamp {
		return
	}
	if e == nil {
		fs := slices.Clone(m.feeds)
		fs[i] = fresh
		e = m.commit(fs)
	}
	if e != nil {
		m.feeds[i].status = e.Error()
		m.feeds[i].next = time.Now().Add(5 * time.Minute)
	}
}

const ipCommunity = 65010<<16 | 106

// Static /32 owns the NLRI while present. DNS leases keep their own TTL.
func (c *controller) pin(p netip.Prefix, on bool) error {
	c.Lock()
	defer c.Unlock()
	if c.pinned[p] == on {
		return nil
	}
	var tag uint32 = ipCommunity
	if !on {
		tag = 0
		if l, ok := c.routes[p.Addr()]; ok && p.Bits() == 32 && time.Now().Before(l.Until) {
			tag = category(l.Group)
		}
	}
	if c.bgp != nil {
		if e := c.bgp.set(p, tag); e != nil {
			return e
		}
	}
	if on {
		c.pinned[p] = true
	} else {
		delete(c.pinned, p)
		if p.Bits() == 32 && tag == 0 {
			delete(c.routes, p.Addr())
			c.dirty = true
		}
	}
	return nil
}

// Only this worker mutates pinned. Remove obsolete routes first to respect peer limits.
func (c *controller) syncIPs(ctx context.Context, want map[netip.Prefix]bool) error {
	for p := range c.pinned {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !want[p] {
			if e := c.pin(p, false); e != nil {
				return e
			}
		}
	}
	for p := range want {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !c.pinned[p] {
			if e := c.pin(p, true); e != nil {
				return e
			}
		}
	}
	return nil
}
func (c *controller) ipLoop(ctx context.Context) {
	m := c.ips
	defer close(m.done)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for ctx.Err() == nil {
			m.update(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	for ctx.Err() == nil {
		m.Lock()
		want := m.want
		m.Unlock()
		e := c.syncIPs(ctx, want)
		var retry <-chan time.Time
		if e != nil {
			m.Lock()
			m.problem = "Ошибка BGP · повтор через 10 с"
			m.Unlock()
			retry = time.After(10 * time.Second)
		} else if want != nil {
			m.Lock()
			m.problem = ""
			m.Unlock()
		}
		select {
		case <-ctx.Done():
		case <-m.wake:
		case <-retry:
		}
	}
	<-stopped
}
