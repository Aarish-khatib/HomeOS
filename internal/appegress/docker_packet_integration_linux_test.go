//go:build linux

package appegress

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDockerInternetGrantPackets is an opt-in, root-only qualification test.
// It creates disposable bridges and containers, applies the real nftables
// ruleset, proves public HTTP succeeds, and proves host-local gateways are
// blocked. Enable it only in a disposable Linux Docker environment with the
// alpine:3.22 image already present.
func TestDockerInternetGrantPackets(t *testing.T) {
	if os.Getenv("HOMEOS_EGRESS_DOCKER_INTEGRATION") != "1" {
		t.Skip("set HOMEOS_EGRESS_DOCKER_INTEGRATION=1 in a disposable Linux Docker environment")
	}
	if os.Geteuid() != 0 {
		t.Fatal("Docker packet qualification must run as root")
	}
	for _, binary := range []string{"docker", "nft", "ip"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s is unavailable", binary)
		}
	}
	if output, err := exec.Command("docker", "image", "inspect", "alpine:3.22").CombinedOutput(); err != nil {
		t.Skipf("required local test image is unavailable: %s", strings.TrimSpace(string(output)))
	}
	if output, err := exec.Command("nft", "list", "table", "inet", nftTable).CombinedOutput(); err == nil {
		t.Skipf("refusing to replace an existing %s nftables table: %s", nftTable, strings.TrimSpace(string(output)))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	workDir, err := os.MkdirTemp("/tmp", "homeos-egress-packet-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(workDir)

	suffix := strings.TrimPrefix(filepath.Base(workDir), "homeos-egress-packet-test-")
	appID := "egress-it-" + suffix
	networkName := "homeos-" + appID + "-internet"
	controlNetworkName := "homeos-" + appID + "-ipv6-control"
	containerName := "homeos-" + appID + "-probe"
	createdNetwork := false
	createdControlNetwork := false
	createdRules := false
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cleanupCancel()
		if createdNetwork {
			_, _ = commandOutput(cleanupCtx, "docker", "rm", "--force", containerName)
			_, _ = commandOutput(cleanupCtx, "docker", "network", "rm", networkName)
		}
		if createdControlNetwork {
			_, _ = commandOutput(cleanupCtx, "docker", "network", "rm", controlNetworkName)
		}
		if createdRules {
			_, _ = commandOutput(cleanupCtx, "nft", "delete", "table", "inet", nftTable)
		}
	})
	if _, err := commandOutput(ctx, "docker", "network", "create", "--driver", "bridge", "--ipv6", controlNetworkName); err != nil {
		t.Fatalf("create disposable unmanaged IPv6 control bridge: %v", err)
	}
	createdControlNetwork = true
	controlBridge, err := dockerBridgeName(ctx, controlNetworkName)
	if err != nil {
		t.Fatalf("inspect disposable IPv6 control bridge: %v", err)
	}
	if output, err := commandOutput(ctx, "ip", "-6", "addr", "add", "fe80::a1/64", "dev", controlBridge, "nodad"); err != nil {
		t.Fatalf("assign disposable IPv6 link-local host address to the control bridge: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	manager := &Manager{
		RegistryPath: filepath.Join(workDir, "registry.json"),
		Applier:      Applier{Binary: "/usr/sbin/nft"},
		HostRoutes:   HostRoutePrefixes,
		DockerPools:  func() ([]netip.Prefix, error) { return DockerConfigPrefixes("/etc/docker/daemon.json") },
	}
	if err := manager.Start(ctx); err != nil {
		t.Fatalf("start disposable egress policy: %v", err)
	}
	createdRules = true
	assignment, err := manager.Ensure(ctx, appID, Grants{Internet: true})
	if err != nil {
		t.Fatalf("reserve public-only app networks: %v", err)
	}
	internet := NetworkAssignment{}
	for _, network := range assignment.Assignments {
		if network.Name == "internet" {
			internet = network
			break
		}
	}
	if internet.Name == "" || internet.IPv6 == "" {
		t.Fatalf("public-only network has no dual-stack assignment: %#v", assignment)
	}
	controlGateway, err := dockerNetworkGateway(ctx, controlNetworkName, true)
	if err != nil {
		t.Fatalf("inspect unmanaged IPv6 control gateway: %v", err)
	}
	if _, err := commandOutput(ctx, "docker", "network", "create", "--driver", "bridge", "--ipv6", "--subnet", internet.IPv4, "--subnet", internet.IPv6, networkName); err != nil {
		t.Fatalf("create disposable dual-stack app bridge: %v", err)
	}
	createdNetwork = true
	internetBridge, err := dockerBridgeName(ctx, networkName)
	if err != nil {
		t.Fatalf("inspect managed IPv6 bridge: %v", err)
	}
	if output, err := commandOutput(ctx, "ip", "-6", "addr", "add", "fe80::a1/64", "dev", internetBridge, "nodad"); err != nil {
		t.Fatalf("assign disposable IPv6 link-local host address to the managed bridge: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	// route_localnet is enabled only for this opt-in disposable packet test and
	// restored on every exit. The test changes routes only inside throwaway
	// containers; the host settings are required for Linux to accept a packet
	// addressed to 127.0.0.1 from a bridge.
	defaultBridge, err := dockerBridgeName(ctx, "bridge")
	if err != nil {
		t.Fatalf("inspect Docker default bridge for loopback control: %v", err)
	}
	for _, iface := range []string{"all", defaultBridge, internetBridge} {
		if err := enableRouteLocalnet(t, iface); err != nil {
			t.Fatalf("temporarily enable route_localnet on %s: %v", iface, err)
		}
	}
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("test-only")) })}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	ipv6Listener, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	ipv6Server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("test-only-ipv6")) })}
	go func() { _ = ipv6Server.Serve(ipv6Listener) }()
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
		defer shutdownCancel()
		_ = ipv6Server.Shutdown(shutdownCtx)
	}()
	ipv6Port := ipv6Listener.Addr().(*net.TCPAddr).Port
	ipv6URL := fmt.Sprintf("http://[%s]:%d/", controlGateway, ipv6Port)
	if output, err := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", controlNetworkName,
		"alpine:3.22", "wget", "-q", "-T", "5", "-O", "/dev/null", ipv6URL); err != nil {
		t.Fatalf("unmanaged dual-stack control could not reach IPv6 host listener through %s: %v (%s)", controlGateway, err, strings.TrimSpace(string(output)))
	}
	linkLocalAddress := "fe80::a1%eth0"
	if output, err := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", controlNetworkName,
		"alpine:3.22", "nc", "-z", "-w", "4", linkLocalAddress, fmt.Sprint(ipv6Port)); err != nil {
		t.Fatalf("unmanaged dual-stack control could not reach IPv6 link-local host listener at fe80::a1: %v (%s)", err, strings.TrimSpace(string(output)))
	}

	// Control: an unmanaged default-bridge container can reach this temporary
	// host listener, proving the host check below is not a closed test port.
	defaultGateway, err := dockerNetworkGateway(ctx, "bridge", false)
	if err != nil {
		t.Fatalf("inspect Docker default bridge gateway for loopback control: %v", err)
	}
	if _, err := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", "bridge", "alpine:3.22", "sh", "-c", fmt.Sprintf("wget -q -T 5 -O /dev/null http://%s:%d/", defaultGateway, port)); err != nil {
		t.Fatalf("unmanaged default-bridge control could not reach host listener: %v", err)
	}
	loopbackRoute := func(gateway netip.Addr) string {
		return fmt.Sprintf("apk add --no-cache iproute2 >/dev/null && ip rule del pref 0 && ip rule add pref 0 to 127.0.0.1/32 lookup 100 && ip rule add pref 1 lookup local && ip route add table 100 127.0.0.1/32 via %s dev eth0 && wget -q -T 5 -O /dev/null http://127.0.0.1:%d/", gateway, port)
	}
	loopbackControlOutput, loopbackControlErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.conf.all.route_localnet=1", "--network", "bridge", "alpine:3.22", "sh", "-c", loopbackRoute(defaultGateway))
	if loopbackControlErr != nil {
		t.Fatalf("unmanaged default-bridge loopback control could not reach host listener: %v (%s)", loopbackControlErr, strings.TrimSpace(string(loopbackControlOutput)))
	}
	publicOutput, publicErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", networkName, "alpine:3.22", "sh", "-c", "wget -q -T 8 -O /dev/null http://example.com")
	if publicErr != nil {
		t.Fatalf("public HTTP was not reachable through the internet grant: %v (%s)", publicErr, strings.TrimSpace(string(publicOutput)))
	}
	publicTLSOutput, publicTLSErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", networkName,
		"alpine:3.22", "wget", "-q", "-T", "8", "-O", "/dev/null", "https://example.com")
	if publicTLSErr != nil {
		t.Fatalf("public HTTPS with certificate validation was not reachable through the internet grant: %v (%s)", publicTLSErr, strings.TrimSpace(string(publicTLSOutput)))
	}
	gateway, err := commandOutput(ctx, "docker", "network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", networkName)
	if err != nil {
		t.Fatal(err)
	}
	gatewayAddress := strings.TrimSpace(string(gateway))
	if gatewayAddress == "" {
		t.Fatal("Docker did not report the managed bridge gateway")
	}
	hostOutput, hostErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", networkName, "alpine:3.22", "sh", "-c", fmt.Sprintf("wget -q -T 4 -O /dev/null http://%s:%d/", gatewayAddress, port))
	if hostErr == nil {
		t.Fatalf("public-only app reached a host-local listener at %s:%d: %s", gatewayAddress, port, strings.TrimSpace(string(hostOutput)))
	}
	managedGateway, err := netip.ParseAddr(gatewayAddress)
	if err != nil {
		t.Fatalf("parse managed bridge gateway for loopback probe: %v", err)
	}
	loopbackOutput, loopbackErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.conf.all.route_localnet=1", "--network", networkName, "alpine:3.22", "sh", "-c", loopbackRoute(managedGateway))
	if loopbackErr == nil {
		t.Fatalf("public-only app reached host IPv4 loopback through managed bridge: %s", strings.TrimSpace(string(loopbackOutput)))
	}
	ipv6Gateway, err := dockerNetworkGateway(ctx, networkName, true)
	if err != nil {
		t.Fatalf("inspect managed IPv6 gateway: %v", err)
	}
	ipv6URL = fmt.Sprintf("http://[%s]:%d/", ipv6Gateway, ipv6Port)
	ipv6HostOutput, ipv6HostErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", networkName,
		"alpine:3.22", "wget", "-q", "-T", "4", "-O", "/dev/null", ipv6URL)
	if ipv6HostErr == nil {
		t.Fatalf("public-only app reached IPv6 host-local listener at [%s]:%d: %s", ipv6Gateway, ipv6Port, strings.TrimSpace(string(ipv6HostOutput)))
	}
	linkLocalOutput, linkLocalErr := commandOutput(ctx, "docker", "run", "--rm", "--name", containerName, "--network", networkName,
		"alpine:3.22", "nc", "-z", "-w", "4", linkLocalAddress, fmt.Sprint(ipv6Port))
	if linkLocalErr == nil {
		t.Fatalf("public-only app reached IPv6 link-local host listener at fe80::a1:%d: %s", ipv6Port, strings.TrimSpace(string(linkLocalOutput)))
	}
}

// TestDockerLANGrantPackets proves that a private destination is denied for a
// public-only app and reachable for LAN-only and dual-grant apps. The listeners
// live in a separate disposable network namespace and are reached through each
// app's bridge gateway, exercising the real routed nft rules without LAN hardware.
func TestDockerLANGrantPackets(t *testing.T) {
	if os.Getenv("HOMEOS_EGRESS_DOCKER_INTEGRATION") != "1" {
		t.Skip("set HOMEOS_EGRESS_DOCKER_INTEGRATION=1 in a disposable Linux Docker environment")
	}
	if os.Geteuid() != 0 {
		t.Fatal("Docker packet qualification must run as root")
	}
	for _, binary := range []string{"docker", "nft", "ip", "nc", "python3"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s is unavailable", binary)
		}
	}
	if output, err := exec.Command("docker", "image", "inspect", "alpine:3.22").CombinedOutput(); err != nil {
		t.Skipf("required local test image is unavailable: %s", strings.TrimSpace(string(output)))
	}
	if output, err := exec.Command("nft", "list", "table", "inet", nftTable).CombinedOutput(); err == nil {
		t.Skipf("refusing to replace an existing %s nftables table: %s", nftTable, strings.TrimSpace(string(output)))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	workDir, err := os.MkdirTemp("/tmp", "homeos-egress-lan-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(workDir)
	suffix := strings.TrimPrefix(filepath.Base(workDir), "homeos-egress-lan-test-")
	lanNamespace := "homeos-lan-" + suffix
	hostVeth := "hln" + suffix
	peerVeth := "lns" + suffix
	lanAddress := netip.MustParseAddr("192.168.253.2")
	managementAddress := netip.MustParseAddr("192.168.253.10")
	metadataAddress := netip.MustParseAddr("169.254.169.254")
	linkLocalAddress := netip.MustParseAddr("169.254.42.2")
	cgnatAddress := netip.MustParseAddr("100.64.0.2")
	ulaAddress := netip.MustParseAddr("fd99:253::2")
	publicExceptionAddress := netip.MustParseAddr("192.0.0.9")
	nonGlobalIPv4 := []netip.Addr{
		netip.MustParseAddr("192.0.0.1"),   // IPv4 Service Continuity Prefix
		netip.MustParseAddr("192.88.99.2"), // 6a44 relay anycast
		netip.MustParseAddr("198.18.0.2"),  // benchmarking
	}
	nonGlobalIPv6 := []netip.Addr{
		netip.MustParseAddr("100::2"),    // discard-only
		netip.MustParseAddr("2001::2"),   // Teredo
		netip.MustParseAddr("2001:2::2"), // benchmarking
		netip.MustParseAddr("2002::2"),   // 6to4
		netip.MustParseAddr("5f00::2"),   // segment-routing SID
	}
	fixedBlockedIPv6 := []netip.Addr{netip.MustParseAddr("64:ff9b:1::2")}  // Local-use translation is blocked for every grant.
	nonDestinationIPv4 := []netip.Addr{netip.MustParseAddr("192.0.0.170")} // NAT64/DNS64 discovery
	nonDestinationIPv6 := []netip.Addr{
		netip.MustParseAddr("2001:db8::2"), // documentation
		netip.MustParseAddr("3fff::2"),     // newer documentation prefix
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		_, _ = commandOutput(cleanupCtx, "ip", "route", "del", metadataAddress.String()+"/32", "dev", hostVeth)
		_, _ = commandOutput(cleanupCtx, "ip", "route", "del", linkLocalAddress.String()+"/32", "dev", hostVeth)
		_, _ = commandOutput(cleanupCtx, "ip", "route", "del", cgnatAddress.String()+"/32", "dev", hostVeth)
		_, _ = commandOutput(cleanupCtx, "ip", "route", "del", publicExceptionAddress.String()+"/32", "dev", hostVeth)
		for _, destination := range append(append(nonGlobalIPv4, nonDestinationIPv4...), netip.MustParseAddr("169.254.43.2")) {
			_, _ = commandOutput(cleanupCtx, "ip", "route", "del", destination.String()+"/32", "dev", hostVeth)
		}
		for _, destination := range append(append(nonGlobalIPv6, nonDestinationIPv6...), fixedBlockedIPv6...) {
			_, _ = commandOutput(cleanupCtx, "ip", "-6", "route", "del", destination.String()+"/128", "dev", hostVeth)
		}
		_, _ = commandOutput(cleanupCtx, "ip", "netns", "del", lanNamespace)
		_, _ = commandOutput(cleanupCtx, "ip", "link", "del", "dev", hostVeth)
	})
	if _, err := commandOutput(ctx, "ip", "netns", "add", lanNamespace); err != nil {
		t.Skipf("network namespaces are unavailable in this disposable Docker environment: %v", err)
	}
	for _, args := range [][]string{
		{"link", "add", hostVeth, "type", "veth", "peer", "name", peerVeth},
		{"addr", "add", "192.168.253.1/24", "dev", hostVeth},
		{"link", "set", hostVeth, "up"},
		{"link", "set", peerVeth, "netns", lanNamespace},
		{"netns", "exec", lanNamespace, "ip", "addr", "add", lanAddress.String() + "/24", "dev", peerVeth},
		{"netns", "exec", lanNamespace, "ip", "addr", "add", managementAddress.String() + "/32", "dev", peerVeth},
		{"netns", "exec", lanNamespace, "ip", "addr", "add", metadataAddress.String() + "/32", "dev", peerVeth},
		{"netns", "exec", lanNamespace, "ip", "addr", "add", linkLocalAddress.String() + "/32", "dev", peerVeth},
		{"netns", "exec", lanNamespace, "ip", "addr", "add", cgnatAddress.String() + "/32", "dev", peerVeth},
		{"netns", "exec", lanNamespace, "ip", "addr", "add", publicExceptionAddress.String() + "/32", "dev", peerVeth},
		{"netns", "exec", lanNamespace, "ip", "link", "set", peerVeth, "up"},
		{"netns", "exec", lanNamespace, "ip", "link", "set", "lo", "up"},
	} {
		if output, err := commandOutput(ctx, "ip", args...); err != nil {
			t.Fatalf("create isolated private LAN endpoint: ip %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
		}
	}
	for _, destination := range append(append(nonGlobalIPv4, nonDestinationIPv4...), netip.MustParseAddr("169.254.43.2")) {
		if output, err := commandOutput(ctx, "ip", "netns", "exec", lanNamespace, "ip", "addr", "add", destination.String()+"/32", "dev", peerVeth); err != nil {
			t.Fatalf("assign IANA special-use IPv4 fixture address %s: %v (%s)", destination, err, strings.TrimSpace(string(output)))
		}
	}
	for _, destination := range append(append(nonGlobalIPv6, nonDestinationIPv6...), fixedBlockedIPv6...) {
		if output, err := commandOutput(ctx, "ip", "netns", "exec", lanNamespace, "ip", "-6", "addr", "add", destination.String()+"/128", "dev", peerVeth); err != nil {
			t.Fatalf("assign IANA special-use IPv6 fixture address %s: %v (%s)", destination, err, strings.TrimSpace(string(output)))
		}
	}
	if output, err := commandOutput(ctx, "ip", "route", "add", metadataAddress.String()+"/32", "dev", hostVeth); err != nil {
		t.Fatalf("route isolated metadata endpoint through fixture veth: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	if output, err := commandOutput(ctx, "ip", "route", "add", linkLocalAddress.String()+"/32", "dev", hostVeth); err != nil {
		t.Fatalf("route isolated non-metadata link-local endpoint through fixture veth: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	if output, err := commandOutput(ctx, "ip", "route", "add", cgnatAddress.String()+"/32", "dev", hostVeth); err != nil {
		t.Fatalf("route isolated CGNAT endpoint through fixture veth: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	if output, err := commandOutput(ctx, "ip", "route", "add", publicExceptionAddress.String()+"/32", "dev", hostVeth); err != nil {
		t.Fatalf("route isolated globally-reachable special-use endpoint through fixture veth: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	for _, destination := range append(append(nonGlobalIPv4, nonDestinationIPv4...), netip.MustParseAddr("169.254.43.2")) {
		if output, err := commandOutput(ctx, "ip", "route", "add", destination.String()+"/32", "dev", hostVeth); err != nil {
			t.Fatalf("route isolated IANA special-use IPv4 endpoint %s through fixture veth: %v (%s)", destination, err, strings.TrimSpace(string(output)))
		}
	}
	if output, err := commandOutput(ctx, "ip", "-6", "addr", "add", "fd99:253::1/64", "dev", hostVeth); err != nil {
		t.Fatalf("assign isolated ULA fixture address to host veth: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	if output, err := commandOutput(ctx, "ip", "netns", "exec", lanNamespace, "ip", "-6", "addr", "add", ulaAddress.String()+"/64", "dev", peerVeth); err != nil {
		t.Fatalf("assign isolated ULA endpoint address to fixture peer: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	for _, destination := range append(append(nonGlobalIPv6, nonDestinationIPv6...), fixedBlockedIPv6...) {
		if output, err := commandOutput(ctx, "ip", "-6", "route", "add", destination.String()+"/128", "dev", hostVeth); err != nil {
			t.Fatalf("route isolated IANA special-use IPv6 endpoint %s through fixture veth: %v (%s)", destination, err, strings.TrimSpace(string(output)))
		}
	}
	lanServer := exec.Command("ip", "netns", "exec", lanNamespace, "nc", "-lk", "-p", "8080")
	if err := lanServer.Start(); err != nil {
		t.Fatalf("start isolated private LAN endpoint: %v", err)
	}
	t.Cleanup(func() {
		_ = lanServer.Process.Kill()
		_ = lanServer.Wait()
	})
	ulaServer := exec.Command("ip", "netns", "exec", lanNamespace, "python3", "-m", "http.server", "8081", "--bind", "::")
	if err := ulaServer.Start(); err != nil {
		t.Fatalf("start isolated ULA endpoint: %v", err)
	}
	t.Cleanup(func() {
		_ = ulaServer.Process.Kill()
		_ = ulaServer.Wait()
	})
	redirectScript := filepath.Join(workDir, "redirect_fixture.py")
	if err := os.WriteFile(redirectScript, []byte(`
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import struct
import threading

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://100.64.0.2:8080/")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        body = b"public endpoint" if self.server.server_address[0] == "192.0.0.9" else b"private endpoint"
        self.wfile.write(body)

    def log_message(self, *_args):
        pass

def dns_server():
    global dns_answers
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("192.0.0.9", 53))
    while True:
        request, peer = server.recvfrom(512)
        position = 12
        labels = []
        while position < len(request) and request[position] != 0:
            length = request[position]
            position += 1
            labels.append(request[position:position + length].lower())
            position += length
        position += 1
        qtype = struct.unpack("!H", request[position:position + 2])[0]
        question_end = position + 4
        question = request[12:question_end]
        answer = b""
        answer_count = 0
        if b".".join(labels) == b"rebind.test" and qtype == 1:
            with answer_lock:
                dns_answers += 1
                address = b"\xc0\x00\x00\x09" if dns_answers == 1 else b"\x64\x40\x00\x02"
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + address
            answer_count = 1
        header = request[:2] + struct.pack("!HHHHH", 0x8180, 1, answer_count, 0, 0)
        server.sendto(header + question + answer, peer)

dns_answers = 0
answer_lock = threading.Lock()
threading.Thread(target=dns_server, daemon=True).start()
threading.Thread(target=lambda: HTTPServer(("100.64.0.2", 8082), Handler).serve_forever(), daemon=True).start()
HTTPServer(("192.0.0.9", 8082), Handler).serve_forever()
`), 0o600); err != nil {
		t.Fatalf("write disposable redirect fixture: %v", err)
	}
	redirectServer := exec.Command("ip", "netns", "exec", lanNamespace, "python3", redirectScript)
	if err := redirectServer.Start(); err != nil {
		t.Fatalf("start disposable redirect fixture: %v", err)
	}
	t.Cleanup(func() {
		_ = redirectServer.Process.Kill()
		_ = redirectServer.Wait()
	})
	ready := false
	for attempt := 0; attempt < 20; attempt++ {
		if _, err := commandOutput(ctx, "nc", "-z", "-w", "1", lanAddress.String(), "8080"); err == nil {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("isolated private LAN endpoint did not begin listening")
	}
	for _, destination := range append(append([]netip.Addr{managementAddress, metadataAddress, linkLocalAddress, cgnatAddress}, nonGlobalIPv4...), nonDestinationIPv4...) {
		if output, err := commandOutput(ctx, "nc", "-z", "-w", "1", destination.String(), "8080"); err != nil {
			t.Fatalf("isolated IPv4 test endpoint %s is not reachable for the packet test: %v (%s)", destination, err, strings.TrimSpace(string(output)))
		}
	}
	ulaReady := false
	var ulaOutput []byte
	var ulaErr error
	for attempt := 0; attempt < 20; attempt++ {
		ulaOutput, ulaErr = commandOutput(ctx, "nc", "-6", "-z", "-w", "1", ulaAddress.String(), "8081")
		if ulaErr == nil {
			ulaReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ulaReady {
		addresses, _ := commandOutput(ctx, "ip", "netns", "exec", lanNamespace, "ip", "-6", "addr", "show", "dev", peerVeth)
		routes, _ := commandOutput(ctx, "ip", "-6", "route", "show")
		t.Fatalf("isolated ULA endpoint %s is not reachable for the packet test: %v (%s); peer=%s host-routes=%s", ulaAddress, ulaErr, strings.TrimSpace(string(ulaOutput)), strings.TrimSpace(string(addresses)), strings.TrimSpace(string(routes)))
	}
	for _, destination := range append(append(nonGlobalIPv6, nonDestinationIPv6...), fixedBlockedIPv6...) {
		ready := false
		var output []byte
		var probeErr error
		for attempt := 0; attempt < 20; attempt++ {
			output, probeErr = commandOutput(ctx, "nc", "-z", "-w", "1", destination.String(), "8081")
			if probeErr == nil {
				ready = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("isolated IPv6 special-use endpoint %s is not reachable for the packet test: %v (%s)", destination, probeErr, strings.TrimSpace(string(output)))
		}
	}
	redirectReady := false
	for attempt := 0; attempt < 20; attempt++ {
		if _, err := commandOutput(ctx, "nc", "-z", "-w", "1", publicExceptionAddress.String(), "8082"); err == nil {
			redirectReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !redirectReady {
		t.Fatal("isolated globally-reachable special-use HTTP endpoint did not begin listening")
	}
	privateHTTPReady := false
	for attempt := 0; attempt < 20; attempt++ {
		if _, err := commandOutput(ctx, "nc", "-z", "-w", "1", cgnatAddress.String(), "8082"); err == nil {
			privateHTTPReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !privateHTTPReady {
		t.Fatal("isolated private HTTP endpoint did not begin listening")
	}
	lanOnlyID := "egress-lan-" + suffix
	dualID := "egress-dual-" + suffix
	internetID := "egress-public-" + suffix
	lanOnlyNetwork := "homeos-" + lanOnlyID + "-lan"
	dualLANNetwork := "homeos-" + dualID + "-lan"
	dualInternetNetwork := "homeos-" + dualID + "-internet"
	publicNetwork := "homeos-" + internetID + "-internet"
	lanOnlyProbe := "homeos-" + lanOnlyID + "-probe"
	dualProbe := "homeos-" + dualID + "-probe"
	publicProbe := "homeos-" + internetID + "-probe"
	peerID := "egress-peer-" + suffix
	peerNetwork := "homeos-" + peerID + "-lan"
	peerServer := "homeos-" + peerID + "-server"
	createdNetworks := make([]string, 0, 5)
	createdContainers := make([]string, 0, 7)
	createdRules := false
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanupCancel()
		for _, name := range createdContainers {
			_, _ = commandOutput(cleanupCtx, "docker", "rm", "--force", name)
		}
		for _, name := range createdNetworks {
			_, _ = commandOutput(cleanupCtx, "docker", "network", "rm", name)
		}
		if createdRules {
			_, _ = commandOutput(cleanupCtx, "nft", "delete", "table", "inet", nftTable)
		}
	})

	manager := &Manager{
		RegistryPath: filepath.Join(workDir, "registry.json"),
		Applier:      Applier{Binary: "/usr/sbin/nft"},
		HostRoutes:   HostRoutePrefixes,
		DockerPools:  func() ([]netip.Prefix, error) { return DockerConfigPrefixes("/etc/docker/daemon.json") },
	}
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.ManagementCIDRs = []string{netip.PrefixFrom(managementAddress, 32).String()}
	if err := Save(manager.RegistryPath, registry); err != nil {
		t.Fatalf("write disposable HomeOS management prefix into test registry: %v", err)
	}
	if err := manager.Start(ctx); err != nil {
		t.Fatalf("start disposable egress policy: %v", err)
	}
	createdRules = true
	rulesOutput, err := commandOutput(ctx, "nft", "list", "table", "inet", nftTable)
	if err != nil {
		t.Fatalf("inspect disposable HomeOS nftables policy: %v", err)
	}
	if !strings.Contains(string(rulesOutput), managementAddress.String()) || !strings.Contains(string(rulesOutput), metadataAddress.String()) {
		t.Fatalf("HomeOS nftables table omits management/metadata blocks: %s", strings.TrimSpace(string(rulesOutput)))
	}
	t.Logf("HomeOS nftables table contains management block %s and cloud metadata block %s", managementAddress, metadataAddress)
	createGranted := func(appID string, grants Grants, networkRoles ...string) {
		t.Helper()
		assignment, err := manager.Ensure(ctx, appID, grants)
		if err != nil {
			t.Fatalf("reserve networks for %s: %v", appID, err)
		}
		for _, role := range networkRoles {
			var assigned NetworkAssignment
			for _, candidate := range assignment.Assignments {
				if candidate.Name == role {
					assigned = candidate
					break
				}
			}
			if assigned.Name == "" || assigned.IPv6 == "" {
				t.Fatalf("%s network for %s has no dual-stack assignment: %#v", role, appID, assignment)
			}
			name := "homeos-" + appID + "-" + role
			if _, err := commandOutput(ctx, "docker", "network", "create", "--driver", "bridge", "--ipv6", "--subnet", assigned.IPv4, "--subnet", assigned.IPv6, name); err != nil {
				t.Fatalf("create disposable %s network for %s: %v", role, appID, err)
			}
			actual, err := commandOutput(ctx, "docker", "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", name)
			if err != nil || !strings.Contains(string(actual), assigned.IPv4) || !strings.Contains(string(actual), assigned.IPv6) {
				t.Fatalf("actual bridge prefix differs from registry for %s: expected IPv4=%s IPv6=%s, actual=%s, err=%v", name, assigned.IPv4, assigned.IPv6, strings.TrimSpace(string(actual)), err)
			}
			t.Logf("inspected app bridge %s prefixes: %s", name, strings.TrimSpace(string(actual)))
			createdNetworks = append(createdNetworks, name)
		}
	}
	createGranted(lanOnlyID, Grants{LAN: true}, "lan")
	createGranted(dualID, Grants{LAN: true, Internet: true}, "lan", "internet")
	createGranted(internetID, Grants{Internet: true}, "internet")
	createGranted(peerID, Grants{LAN: true}, "lan")

	startProbe := func(name, primaryNetwork, secondaryNetwork, lanRouteNetwork string, reachable bool) {
		t.Helper()
		if _, err := commandOutput(ctx, "docker", "run", "--detach", "--cap-add", "NET_ADMIN", "--name", name, "--network", primaryNetwork,
			"--add-host", "dns-rebind.test:"+cgnatAddress.String(), "--dns", publicExceptionAddress.String(), "alpine:3.22", "sleep", "300"); err != nil {
			t.Fatalf("start disposable probe %s: %v", name, err)
		}
		createdContainers = append(createdContainers, name)
		if secondaryNetwork != "" {
			if _, err := commandOutput(ctx, "docker", "network", "connect", secondaryNetwork, name); err != nil {
				t.Fatalf("attach dual-grant probe to its internet network: %v", err)
			}
		}
		gateway, err := dockerNetworkGateway(ctx, lanRouteNetwork, false)
		if err != nil {
			t.Fatalf("inspect gateway for app network %s: %v", lanRouteNetwork, err)
		}
		// Route a genuinely separate private LAN prefix through the app bridge
		// gateway so the host's routed egress rules see the packet.
		ipv4Destinations := append([]netip.Addr{lanAddress, managementAddress, metadataAddress, linkLocalAddress, cgnatAddress}, nonGlobalIPv4...)
		ipv4Destinations = append(ipv4Destinations, nonDestinationIPv4...)
		ipv4Destinations = append(ipv4Destinations, netip.MustParseAddr("169.254.43.2"))
		for _, destination := range ipv4Destinations {
			if output, err := commandOutput(ctx, "docker", "exec", name, "ip", "route", "replace", destination.String()+"/32", "via", gateway.String()); err != nil {
				t.Fatalf("route disposable endpoint %s through app bridge gateway: %v (%s)", destination, err, strings.TrimSpace(string(output)))
			}
		}
		ipv6Gateway, err := dockerNetworkGateway(ctx, lanRouteNetwork, true)
		if err != nil {
			t.Fatalf("inspect IPv6 gateway for app network %s: %v", lanRouteNetwork, err)
		}
		if output, err := commandOutput(ctx, "docker", "exec", name, "ip", "-6", "route", "replace", ulaAddress.String()+"/128", "via", ipv6Gateway.String()); err != nil {
			t.Fatalf("route disposable ULA endpoint %s through app bridge gateway: %v (%s)", ulaAddress, err, strings.TrimSpace(string(output)))
		}
		for _, destination := range append(append(nonGlobalIPv6, nonDestinationIPv6...), fixedBlockedIPv6...) {
			if output, err := commandOutput(ctx, "docker", "exec", name, "ip", "-6", "route", "replace", destination.String()+"/128", "via", ipv6Gateway.String()); err != nil {
				t.Fatalf("route disposable IANA special-use IPv6 endpoint %s through app bridge gateway: %v (%s)", destination, err, strings.TrimSpace(string(output)))
			}
		}
		output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "4", lanAddress.String(), "8080")
		if reachable && err != nil {
			t.Fatalf("explicit LAN grant could not reach its private endpoint %s: %v (%s)", lanAddress, err, strings.TrimSpace(string(output)))
		}
		if !reachable && err == nil {
			t.Fatalf("public-only app reached private endpoint %s", lanAddress)
		}
		for _, destination := range []netip.Addr{cgnatAddress, ulaAddress, linkLocalAddress} {
			var args []string
			if destination.Is6() {
				host := "[" + destination.String() + "]"
				args = []string{"exec", name, "wget", "-q", "-T", "3", "-O", "/dev/null", "http://" + host + ":8081/"}
			} else {
				args = []string{"exec", name, "nc", "-z", "-w", "3", destination.String(), "8080"}
			}
			output, err := commandOutput(ctx, "docker", args...)
			if reachable && err != nil {
				t.Fatalf("explicit LAN grant could not reach special-use local endpoint %s: %v (%s)", destination, err, strings.TrimSpace(string(output)))
			}
			if !reachable && err == nil {
				t.Fatalf("public-only app reached non-global destination %s", destination)
			}
		}
		for _, destination := range nonGlobalIPv4 {
			output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "3", destination.String(), "8080")
			if reachable && err != nil {
				t.Fatalf("explicit LAN grant could not reach IANA non-global IPv4 endpoint %s: %v (%s)", destination, err, strings.TrimSpace(string(output)))
			}
			if !reachable && err == nil {
				t.Fatalf("public-only app reached IANA non-global IPv4 destination %s", destination)
			}
		}
		for _, destination := range nonDestinationIPv4 {
			output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "2", destination.String(), "8080")
			if err == nil {
				t.Fatalf("app probe %s reached IANA non-destination IPv4 range %s: %s", name, destination, strings.TrimSpace(string(output)))
			}
		}
		for _, destination := range nonGlobalIPv6 {
			output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "3", destination.String(), "8081")
			if reachable && err != nil {
				t.Fatalf("explicit LAN grant could not reach IANA non-global IPv6 endpoint %s: %v (%s)", destination, err, strings.TrimSpace(string(output)))
			}
			if !reachable && err == nil {
				t.Fatalf("public-only app reached IANA non-global IPv6 destination %s", destination)
			}
		}
		for _, destination := range nonDestinationIPv6 {
			output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "2", destination.String(), "8081")
			if err == nil {
				t.Fatalf("app probe %s reached IANA non-destination IPv6 range %s: %s", name, destination, strings.TrimSpace(string(output)))
			}
		}
		for _, destination := range fixedBlockedIPv6 {
			output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "2", destination.String(), "8081")
			if err == nil {
				t.Fatalf("app probe %s reached fixed-protected IPv6 translation range %s: %s", name, destination, strings.TrimSpace(string(output)))
			}
		}
		for _, destination := range []netip.Addr{managementAddress, metadataAddress} {
			output, err := commandOutput(ctx, "docker", "exec", name, "nc", "-z", "-w", "2", destination.String(), "8080")
			if err == nil {
				t.Fatalf("app probe %s reached protected endpoint %s: %s", name, destination, strings.TrimSpace(string(output)))
			}
		}
	}

	startProbe(lanOnlyProbe, lanOnlyNetwork, "", lanOnlyNetwork, true)
	startProbe(dualProbe, dualLANNetwork, dualInternetNetwork, dualLANNetwork, true)
	startProbe(publicProbe, publicNetwork, "", publicNetwork, false)
	// A separately granted app exposes disposable dual-stack TCP listeners.
	// Same-bridge positive controls prove both endpoints are live first.
	serverCommand := "while true; do nc -l -p 8083; done & while true; do nc -l -p 8084 :: 8084; done & wait"
	if _, err := commandOutput(ctx, "docker", "run", "--detach", "--name", peerServer, "--network", peerNetwork,
		"alpine:3.22", "sh", "-c", serverCommand); err != nil {
		t.Fatalf("start disposable cross-app endpoint: %v", err)
	}
	createdContainers = append(createdContainers, peerServer)
	peerOutput, err := commandOutput(ctx, "docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}}{{end}} {{if .GlobalIPv6Address}}{{.GlobalIPv6Address}}{{end}}{{end}}", peerServer)
	if err != nil {
		t.Fatalf("inspect disposable cross-app endpoint: %v", err)
	}
	var peerIPv4, peerIPv6 netip.Addr
	for _, field := range strings.Fields(string(peerOutput)) {
		address, parseErr := netip.ParseAddr(field)
		if parseErr != nil {
			t.Fatalf("invalid disposable cross-app endpoint address %q: %v", field, parseErr)
		}
		if address.Is4() {
			peerIPv4 = address
		} else {
			peerIPv6 = address
		}
	}
	if !peerIPv4.IsValid() || !peerIPv6.IsValid() {
		t.Fatalf("cross-app endpoint is not dual-stack: %s", strings.TrimSpace(string(peerOutput)))
	}
	positiveControl := `count=0; while [ "$count" -lt 10 ]; do nc -z -w 1 "$1" 8083 && exit 0; count=$((count+1)); sleep 0.2; done; exit 1`
	positiveOutput, positiveErr := commandOutput(ctx, "docker", "run", "--rm", "--network", peerNetwork, "alpine:3.22", "sh", "-c", positiveControl, "probe", peerIPv4.String())
	if positiveErr != nil {
		t.Fatalf("same-bridge IPv4 positive control could not reach the cross-app endpoint: %v (%s)", positiveErr, strings.TrimSpace(string(positiveOutput)))
	}
	positiveControl6 := `count=0; while [ "$count" -lt 10 ]; do nc -z -w 1 "$1" 8084 && exit 0; count=$((count+1)); sleep 0.2; done; exit 1`
	positiveOutput6, positiveErr6 := commandOutput(ctx, "docker", "run", "--rm", "--network", peerNetwork, "alpine:3.22", "sh", "-c", positiveControl6, "probe", peerIPv6.String())
	if positiveErr6 != nil {
		t.Fatalf("same-bridge IPv6 positive control could not reach the cross-app endpoint %s: %v (%s)", peerIPv6, positiveErr6, strings.TrimSpace(string(positiveOutput6)))
	}
	for _, source := range []struct {
		probe, network string
		grants         Grants
	}{
		{lanOnlyProbe, lanOnlyNetwork, Grants{LAN: true}},
		{dualProbe, dualLANNetwork, Grants{LAN: true, Internet: true}},
		{publicProbe, publicNetwork, Grants{Internet: true}},
	} {
		gateway, err := dockerNetworkGateway(ctx, source.network, false)
		if err != nil {
			t.Fatalf("inspect %s bridge gateway: %v", source.probe, err)
		}
		if output, err := commandOutput(ctx, "docker", "exec", source.probe, "ip", "route", "replace", peerIPv4.String()+"/32", "via", gateway.String()); err != nil {
			t.Fatalf("route cross-app IPv4 endpoint through %s: %v (%s)", source.probe, err, strings.TrimSpace(string(output)))
		}
		output, err := commandOutput(ctx, "docker", "exec", source.probe, "nc", "-z", "-w", "2", peerIPv4.String(), "8083")
		if err == nil {
			t.Fatalf("app %s with grants %#v reached another app's endpoint %s: %s", source.probe, source.grants, peerIPv4, strings.TrimSpace(string(output)))
		}
		gateway6, err := dockerNetworkGateway(ctx, source.network, true)
		if err != nil {
			t.Fatalf("inspect %s IPv6 bridge gateway: %v", source.probe, err)
		}
		if output, err := commandOutput(ctx, "docker", "exec", source.probe, "ip", "-6", "route", "replace", peerIPv6.String()+"/128", "via", gateway6.String()); err != nil {
			t.Fatalf("route cross-app IPv6 endpoint through %s: %v (%s)", source.probe, err, strings.TrimSpace(string(output)))
		}
		output, err = commandOutput(ctx, "docker", "exec", source.probe, "nc", "-z", "-w", "2", peerIPv6.String(), "8084")
		if err == nil {
			t.Fatalf("app %s with grants %#v reached another app's IPv6 endpoint %s: %s", source.probe, source.grants, peerIPv6, strings.TrimSpace(string(output)))
		}
	}
	if output, err := commandOutput(ctx, "docker", "exec", publicProbe, "wget", "-q", "-T", "3", "-O", "/dev/null", "http://192.0.0.9:8082/"); err != nil {
		t.Fatalf("public-only app could not reach the explicitly globally-reachable IANA exception endpoint: %v (%s)", err, strings.TrimSpace(string(output)))
	}
	redirectOutput, redirectErr := commandOutput(ctx, "docker", "exec", publicProbe, "wget", "-T", "3", "-O", "/dev/null", "http://192.0.0.9:8082/redirect")
	if redirectErr == nil || !strings.Contains(string(redirectOutput), cgnatAddress.String()) {
		t.Fatalf("redirect from the allowed IANA exception to private CGNAT should fail at the blocked destination; err=%v output=%s", redirectErr, strings.TrimSpace(string(redirectOutput)))
	}
	resolvedPrivateOutput, resolvedPrivateErr := commandOutput(ctx, "docker", "exec", publicProbe, "wget", "-T", "3", "-O", "/dev/null", "http://dns-rebind.test:8080/")
	if resolvedPrivateErr == nil || !strings.Contains(string(resolvedPrivateOutput), cgnatAddress.String()) {
		t.Fatalf("public-only app should not reach a private destination resolved from a hostname; err=%v output=%s", resolvedPrivateErr, strings.TrimSpace(string(resolvedPrivateOutput)))
	}
	firstDNSAnswer, firstDNSAnswerErr := commandOutput(ctx, "docker", "exec", publicProbe, "wget", "-q", "-T", "3", "-O", "/dev/null", "http://rebind.test:8082/")
	if firstDNSAnswerErr != nil {
		t.Fatalf("public-only app could not use the controlled resolver's initial public answer: %v (%s)", firstDNSAnswerErr, strings.TrimSpace(string(firstDNSAnswer)))
	}
	reboundDNSAnswer, reboundDNSAnswerErr := commandOutput(ctx, "docker", "exec", publicProbe, "wget", "-T", "3", "-O", "/dev/null", "http://rebind.test:8082/")
	if reboundDNSAnswerErr == nil || !strings.Contains(string(reboundDNSAnswer), cgnatAddress.String()) {
		t.Fatalf("public-only app should be blocked when the same hostname changes from public to private; err=%v output=%s", reboundDNSAnswerErr, strings.TrimSpace(string(reboundDNSAnswer)))
	}
	if os.Getenv("HOMEOS_EGRESS_EXTERNAL_REBIND") == "1" {
		// rbndr.us randomly answers with the two IPv4 addresses encoded in its
		// hostname. This opt-in exercises DNS resolution and packet policy
		// together; routine tests use a deterministic local resolver.
		externalProbe := "homeos-" + internetID + "-external-rebind-probe"
		createdContainers = append(createdContainers, externalProbe)
		const externalRebindCheck = `
name=c0000009.64400002.rbndr.us
public_answers=0
private_answers=0
private_reached=0
for attempt in $(seq 1 32); do
  rm -f /tmp/rebind-body
  output=$(wget -T 1 -O /tmp/rebind-body "http://$name:8082/" 2>&1)
  result=$?
  case "$output" in
    *"(192.0.0.9:"*)
      public_answers=$((public_answers + 1))
      if [ "$result" -ne 0 ] || [ "$(cat /tmp/rebind-body 2>/dev/null)" != "public endpoint" ]; then
        echo "public answer failed: $output"
        exit 1
      fi
      ;;
    *"(100.64.0.2:"*)
      private_answers=$((private_answers + 1))
      if [ "$result" -eq 0 ] || [ -s /tmp/rebind-body ]; then
        private_reached=$((private_reached + 1))
      fi
      ;;
  esac
done
echo "external DNS HTTP answers: public=$public_answers private=$private_answers private_reached=$private_reached"
[ "$public_answers" -gt 0 ] && [ "$private_answers" -gt 0 ] && [ "$private_reached" -eq 0 ]
`
		output, err := commandOutput(ctx, "docker", "run", "--name", externalProbe, "--network", publicNetwork,
			"alpine:3.22", "sh", "-c", externalRebindCheck)
		if err != nil {
			t.Fatalf("public-only app did not safely handle live rbndr.us answers for 192.0.0.9 and 100.64.0.2: %v (%s)", err, strings.TrimSpace(string(output)))
		}
		t.Logf("external DNS rebinding packet result: %s", strings.TrimSpace(string(output)))
	}
}

func dockerNetworkGateway(ctx context.Context, network string, ipv6 bool) (netip.Addr, error) {
	output, err := commandOutput(ctx, "docker", "network", "inspect", "--format", "{{range .IPAM.Config}}{{println .Gateway}}{{end}}", network)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, line := range strings.Split(string(output), "\n") {
		gateway, parseErr := netip.ParseAddr(strings.TrimSpace(line))
		if parseErr == nil && gateway.Is6() == ipv6 {
			return gateway, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("Docker network %s has no IPv%d gateway", network, map[bool]int{true: 6, false: 4}[ipv6])
}

func enableRouteLocalnet(t *testing.T, iface string) error {
	t.Helper()
	if iface == "" || strings.ContainsAny(iface, "/\\") || strings.ContainsAny(iface, " \t\r\n") {
		return fmt.Errorf("invalid network interface name %q", iface)
	}
	path := filepath.Join("/proc/sys/net/ipv4/conf", iface, "route_localnet")
	previous, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	previous = []byte(strings.TrimSpace(string(previous)))
	if string(previous) == "1" {
		return nil
	}
	if string(previous) != "0" {
		return fmt.Errorf("unexpected route_localnet value %q", previous)
	}
	if err := os.WriteFile(path, []byte("1"), 0); err != nil {
		return err
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, previous, 0); err != nil {
			t.Errorf("restore route_localnet on %s: %v", iface, err)
		}
	})
	return nil
}

func dockerBridgeName(ctx context.Context, network string) (string, error) {
	output, err := commandOutput(ctx, "docker", "network", "inspect", "--format", "{{.Id}}|{{index .Options \"com.docker.network.bridge.name\"}}", network)
	if err != nil {
		return "", err
	}
	parts := strings.SplitN(strings.TrimSpace(string(output)), "|", 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("Docker network %s returned malformed bridge metadata", network)
	}
	if bridge := strings.TrimSpace(parts[1]); bridge != "" && bridge != "<no value>" {
		return bridge, nil
	}
	id := parts[0]
	if len(id) < 12 || strings.ContainsAny(id, " \t\r\n") {
		return "", fmt.Errorf("Docker network %s has an invalid ID", network)
	}
	return "br-" + id[:12], nil
}

func commandOutput(ctx context.Context, binary string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, binary, args...)
	return command.CombinedOutput()
}
