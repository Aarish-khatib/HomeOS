//go:build linux

package appegress

import (
	"net/netip"
	"testing"
)

func TestParseProcIPv4RoutesSkipsDefaultAndUsesNetworkByteOrder(t *testing.T) {
	data := []byte("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"eth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0\n" +
		"br0 0000F40A 00000000 0001 0 0 0 00F0FFFF 0 0 0\n")
	routes, err := ParseProcIPv4Routes(data)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParsePrefix("10.244.0.0/20")
	if len(routes) != 1 || routes[0] != want {
		t.Fatalf("routes = %#v, want %s", routes, want)
	}
}

func TestParseProcIPv4RoutesRejectsNoncontiguousMask(t *testing.T) {
	data := []byte("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"br0 00000000 00000000 0001 0 0 0 00FF00FF 0 0 0\n")
	if _, err := ParseProcIPv4Routes(data); err == nil {
		t.Fatal("expected noncontiguous mask to be rejected")
	}
}

func TestParseProcIPv6Routes(t *testing.T) {
	data := []byte("00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00000001 lo\n" +
		"fd123456000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00000001 eth0\n")
	routes, err := ParseProcIPv6Routes(data)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParsePrefix("fd12:3456::/64")
	if len(routes) != 1 || routes[0] != want {
		t.Fatalf("routes = %#v, want %s", routes, want)
	}
}
