package main

import (
	"bytes"
	"fmt"
	"google.golang.org/protobuf/encoding/protowire"
	"io"
)

const insideURL = "https://github.com/itdoginfo/allow-domains/releases/latest/download/geosite.dat"
const blockedURL = "https://github.com/runetfreedom/russia-blocked-geosite/releases/latest/download/ru-blocked.txt"

func parseSource(src string, r io.Reader) ([]string, int, error) {
	if src != insideURL {
		return parseFeed(r)
	}
	data, err := io.ReadAll(io.LimitReader(r, 4<<20+1))
	if err != nil || len(data) > 4<<20 {
		return nil, 0, fmt.Errorf("invalid ITDog size")
	}
	var out bytes.Buffer
	err = geoFields(data, func(k protowire.Number, v []byte) error {
		if k != 1 {
			return nil
		}
		var inside bool
		if e := geoFields(v, func(n protowire.Number, b []byte) error {
			if n == 1 {
				inside = string(b) == "RUSSIA-INSIDE"
			}
			return nil
		}); e != nil || !inside {
			return e
		}
		return geoFields(v, func(n protowire.Number, b []byte) error {
			if n != 2 {
				return nil
			}
			var root bool
			var name []byte
			if e := geoFields(b, func(field protowire.Number, val []byte) error {
				switch field {
				case 1:
					root = bytes.Equal(val, []byte{2})
				case 2:
					name = val
				}
				return nil
			}); e != nil {
				return e
			}
			// Only GeoSite Domain.RootDomain has suffix semantics.
			if !root || len(name) == 0 || bytes.ContainsAny(name, "\r\n\t /:#") {
				return fmt.Errorf("invalid ITDog domain")
			}
			out.Write(name)
			out.WriteByte('\n')
			return nil
		})
	})
	if err != nil {
		return nil, 0, err
	}
	return parseFeed(&out)
}

// Walk one protobuf level, skipping unknown fields without recursion.
func geoFields(b []byte, visit func(protowire.Number, []byte) error) error {
	for len(b) > 0 {
		n, t, h := protowire.ConsumeTag(b)
		if h < 0 {
			return protowire.ParseError(h)
		}
		b = b[h:]
		l := protowire.ConsumeFieldValue(n, t, b)
		if l < 0 {
			return protowire.ParseError(l)
		}
		v := b[:l]
		b = b[l:]
		if t == protowire.BytesType {
			v, _ = protowire.ConsumeBytes(v)
		} else if t != protowire.VarintType {
			continue
		}
		if err := visit(n, v); err != nil {
			return err
		}
	}
	return nil
}
