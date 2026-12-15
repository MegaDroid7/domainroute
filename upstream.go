package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"github.com/miekg/dns"
	"io"
	"net/http"
	"strings"
)

var doh = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func exchange(ctx context.Context, m *dns.Msg, up string) (*dns.Msg, error) {
	if strings.HasPrefix(up, "https://") {
		query := m.Copy()
		query.Id = 0
		wire, err := query.Pack()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, "POST", up, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Content-Type", "application/dns-message")
		res, err := doh.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("DoH HTTP %d", res.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 65536))
		if err != nil || len(data) > 65535 {
			return nil, fmt.Errorf("invalid DoH response")
		}
		reply := new(dns.Msg)
		if err = reply.Unpack(data); err != nil {
			return nil, err
		}
		if reply.Id != 0 {
			return nil, dns.ErrId
		}
		reply.Id = m.Id
		return reply, nil
	}
	if target, ok := strings.CutPrefix(up, "tls://"); ok {
		reply, _, err := (&dns.Client{Net: "tcp-tls", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}).ExchangeContext(ctx, m, target)
		return reply, err
	}
	reply, _, err := (&dns.Client{Net: "udp"}).ExchangeContext(ctx, m, up)
	if err == nil && reply.Truncated {
		reply, _, err = (&dns.Client{Net: "tcp"}).ExchangeContext(ctx, m, up)
	}
	return reply, err
}
