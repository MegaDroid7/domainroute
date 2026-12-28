package main

import (
	"net"
	"testing"
)

func TestBindDNSClosesUDPOnTCPFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	if _, err := bindDNS(addr); err == nil {
		t.Fatal("accepted occupied TCP port")
	}
	u, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	u.Close()
}
