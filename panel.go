package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	api "github.com/osrg/gobgp/v3/api"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

//go:embed panel.html
var layout string
var page = template.Must(template.New("ru").Parse(layout))

func (c *controller) peerState() string {
	if c.bgp == nil {
		return "Наблюдение"
	}
	state := "Нет соседа"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := c.bgp.s.ListPeer(ctx, &api.ListPeerRequest{}, func(p *api.Peer) { state = p.GetState().GetSessionState().String() })
	if err != nil {
		return "Ошибка BGP"
	}
	return state
}
func (s *runtimeState) custom(text string) error {
	f, err := os.CreateTemp(s.dir, ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	r := rules{}
	if err = r.load(f.Name(), false); err != nil {
		return err
	}
	for _, p := range r {
		if p.extra < 0 || p.extra > 7*24*time.Hour {
			return os.ErrInvalid
		}
	}
	s.Lock()
	defer s.Unlock()
	if err = os.Rename(f.Name(), filepath.Join(s.dir, "custom.txt")); err != nil {
		return err
	}
	s.overrides = r
	return nil
}

func (c *controller) serveUI(web, token string, r rules) *http.Server {
	s := c.lab
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		user, pass, ok := req.BasicAuth()
		if token != "" && (!ok || user != "admin" || subtle.ConstantTimeCompare([]byte(pass), []byte(token)) != 1) {
			w.Header().Set("WWW-Authenticate", `Basic realm="DomainRoute"`)
			http.Error(w, "Нет доступа", 401)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
		if req.Method == "POST" {
			if token == "" || s.dir == "" || req.Header.Get("Origin") != "http://"+req.Host {
				http.Error(w, "Запись запрещена", 403)
				return
			}
			req.Body = http.MaxBytesReader(w, req.Body, 128<<10)
			if req.ParseForm() != nil {
				http.Error(w, "Ошибка формы", 400)
				return
			}
			switch req.URL.Path {
			case "/ips":
				if err := c.ips.edit(req.PostForm); err != nil {
					http.Error(w, err.Error(), 400)
					return
				}
				http.Redirect(w, req, "/#ips", 303)
				return
			case "/refresh":
				select {
				case s.refresh <- struct{}{}:
				default:
				}
			case "/custom":
				if err := s.custom(req.PostForm.Get("text")); err != nil {
					http.Error(w, "Проверьте политики и доступ к диску: "+err.Error(), 400)
					return
				}
			default:
				http.NotFound(w, req)
				return
			}
			http.Redirect(w, req, "/", 303)
			return
		}
		if req.URL.Path != "/" {
			http.NotFound(w, req)
			return
		}
		rows := map[string]lease{}
		var pinned int
		c.Lock()
		pinned = len(c.pinned)
		for ip, l := range c.routes {
			rows[ip.String()] = l
		}
		c.Unlock()
		s.RLock()
		events := slices.Clone(s.events)
		feeds := slices.Clone(s.feeds)
		s.RUnlock()
		slices.Reverse(events)
		var text []byte
		if s.dir != "" {
			text, _ = os.ReadFile(filepath.Join(s.dir, "custom.txt"))
		}
		name := suffix(req.URL.Query().Get("name"))
		p, match := r.match(name)
		p, match = s.classify(name, p, match)
		if !match {
			p.group = "Без маршрута"
		}
		data := map[string]any{"State": c.peerState(), "Limit": routeLimit, "Rows": rows, "Feeds": feeds, "Events": events, "Edit": s.dir != "" && token != "", "Text": string(text), "Name": name, "Policy": p.group, "Default": s.normal != ""}
		m := c.ips
		m.Lock()
		data["IPFeeds"] = slices.Clone(m.feeds)
		data["IPCount"] = len(m.want)
		data["IPLimit"] = m.limit
		data["Pinned"] = pinned
		data["IPError"] = m.problem
		m.Unlock()
		if err := page.Execute(w, data); err != nil {
			log.Print(err)
		}
	})
	srv := &http.Server{Addr: web, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	return srv
}
