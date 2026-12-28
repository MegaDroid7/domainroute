package main

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"strings"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

var excluded = func() []netip.Prefix {
	var p []netip.Prefix
	for _, cidr := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4") {
		p = append(p, netip.MustParsePrefix(cidr))
	}
	return p
}()

func public(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range excluded {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type speaker struct {
	s     *server.BgpServer
	local string
}

var family = &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}

func start(peer, local string) *speaker {
	for _, s := range []string{peer, local} {
		if a := netip.MustParseAddr(s); !a.Is4() || !a.IsPrivate() {
			log.Fatal("BGP requires private IPv4 addresses")
		}
	}
	b := &speaker{server.NewBgpServer(), local}
	go b.s.Serve()
	ctx := context.Background()
	if err := b.s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: 65010, RouterId: local, ListenPort: -1}}); err != nil {
		log.Fatal(err)
	}
	cfg := &api.Peer{
		Conf:        &api.PeerConf{NeighborAddress: peer, PeerAsn: 65530},
		Transport:   &api.Transport{LocalAddress: local},
		AfiSafis:    []*api.AfiSafi{{Config: &api.AfiSafiConfig{Family: family, Enabled: true}}},
		ApplyPolicy: &api.ApplyPolicy{ImportPolicy: &api.PolicyAssignment{DefaultAction: api.RouteAction_REJECT}},
	}
	if err := b.s.AddPeer(ctx, &api.AddPeerRequest{Peer: cfg}); err != nil {
		log.Fatal(err)
	}
	return b
}
func pack(m proto.Message) *anypb.Any {
	v, err := anypb.New(m)
	if err != nil {
		panic(err)
	}
	return v
}
func category(group string) uint32 {
	const base = 65010 << 16
	switch group {
	case "YouTube":
		return base | 101
	case "X":
		return base | 102
	case "OpenAI":
		return base | 103
	case "Реестр":
		return base | 104
	default:
		return base | 105
	}
}

func (b *speaker) set(p netip.Prefix, community uint32) error {
	if community != 0 && (!new(ipManager).safe(p) || (p.Bits() != 32 && community != ipCommunity)) {
		return errors.New("unsafe BGP announcement")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	path := &api.Path{Family: family, Nlri: pack(&api.IPAddressPrefix{Prefix: p.Addr().String(), PrefixLen: uint32(p.Bits())}), Pattrs: []*anypb.Any{
		pack(&api.OriginAttribute{Origin: 0}), pack(&api.NextHopAttribute{NextHop: b.local}), pack(&api.CommunitiesAttribute{Communities: []uint32{65010<<16 | 100, community}}),
	}}
	// Delete by NLRI: UUID lookup scans all routes in GoBGP.
	if community == 0 {
		path.IsWithdraw = true
		return b.s.DeletePath(ctx, &api.DeletePathRequest{Family: family, Path: path})
	}
	_, err := b.s.AddPath(ctx, &api.AddPathRequest{Path: path})
	return err
}
