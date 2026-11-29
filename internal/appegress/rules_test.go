package appegress

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildRulesetAppliesGrantSpecificPoliciesAndAlwaysBlocks(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.ManagementCIDRs = []string{"192.168.50.0/24", "fd12:3456::/48"}
	if _, err := registry.Ensure("public", Grants{Internet: true}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Ensure("lan-only", Grants{LAN: true}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Ensure("dual", Grants{LAN: true, Internet: true}, nil); err != nil {
		t.Fatal(err)
	}
	rules, err := BuildRuleset(registry)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rules)
	for _, fragment := range []string{
		"table inet homeos_app_egress",
		"type filter hook input priority -10; policy accept;",
		"type filter hook forward priority -10; policy accept;",
		"ip daddr @metadata4 drop",
		"ip6 daddr @metadata6 drop",
		"ip saddr @all4 fib daddr type local drop",
		"ip6 saddr @all6 fib daddr type local drop",
		"ip daddr @management4 drop",
		"ip6 daddr @management6 drop",
		"ip6 saddr @all6 ip6 daddr ::ffff:0.0.0.0/96 drop",
		"ip6 saddr @all6 ip6 daddr 64:ff9b::/96 drop",
		"ip6 saddr @all6 ip6 daddr 64:ff9b:1::/48 drop",
		"ip saddr @public4 ip daddr 10.0.0.0/8 drop",
		"ip6 saddr @public6 ip6 daddr fc00::/7 drop",
		"ip saddr @dual4 ip daddr 192.0.0.170/32 drop",
		"ip6 saddr @dual6 ip6 daddr 2001:db8::/32 drop",
		"ip saddr @dual4 ip daddr 192.0.0.0/29 accept",
		"ip6 saddr @dual6 ip6 daddr 2001:2::/48 accept",
		"ip6 saddr @all6 ip6 daddr ff00::/8 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
		"ip6 saddr @dual6 ip6 daddr ff00::/8 drop",
		"ip saddr @lan4 ip daddr 10.0.0.0/8 accept",
		"ip6 saddr @lan6 ip6 daddr fc00::/7 accept",
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("ruleset missing %q\n%s", fragment, text)
		}
	}
	if strings.Contains(text, "DOCKER-USER") || strings.Contains(text, "table ip filter") || strings.Contains(text, "table ip6 filter") {
		t.Fatal("ruleset references Docker-owned tables")
	}
	neighborAccept := strings.Index(text, "ip6 saddr @all6 ip6 daddr ff00::/8 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept")
	multicastDeny := strings.Index(text, "ip6 saddr @dual6 ip6 daddr ff00::/8 drop")
	if neighborAccept < 0 || multicastDeny < 0 || neighborAccept > multicastDeny {
		t.Fatal("IPv6 neighbor discovery must be allowed before the broader multicast deny rule")
	}
	metaLine := strings.Index(text, "ip saddr @all4 ip daddr @metadata4 drop")
	exceptionLine := strings.Index(text, "ip saddr @public4 ip daddr 192.0.0.9/32 accept")
	if metaLine < 0 || exceptionLine < 0 || metaLine > exceptionLine {
		t.Fatal("public exception appears before the invariant metadata block")
	}
}

func TestBuildRulesetForImportedIPv4OnlyNetworksHasNoMissingIPv6SetReferences(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.Apps = []AppAssignment{{AppID: "reader", Grants: Grants{Internet: true}, Assignments: []NetworkAssignment{
		{Name: "app", IPv4: "172.18.0.0/16", Imported: true},
		{Name: "internet", IPv4: "172.19.0.0/16", Imported: true},
	}}}
	rules, err := BuildRuleset(registry)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rules)
	if strings.Contains(text, "ip6 saddr") || strings.Contains(text, "ip6 daddr") {
		t.Fatalf("IPv4-only policy references an IPv6 set that was not emitted:\n%s", text)
	}
	for _, expected := range []string{"elements = { 172.18.0.0/16, 172.19.0.0/16 }", "ip saddr @public4 ip daddr 10.0.0.0/8 drop", "ip saddr @" + appSetName("reader") + "4 ip daddr @" + appSetName("reader") + "4 accept"} {
		if !strings.Contains(text, expected) {
			t.Errorf("IPv4-only policy missing %q:\n%s", expected, text)
		}
	}
}

func TestNftablesCheckAcceptsGeneratedRuleset(t *testing.T) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nftables command is unavailable")
	}
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	registry.ManagementCIDRs = []string{"192.168.1.0/24", "fd12:3456::/48"}
	if _, err := registry.Ensure("media", Grants{Internet: true}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Ensure("lan-service", Grants{LAN: true}, nil); err != nil {
		t.Fatal(err)
	}
	rules, err := BuildRuleset(registry)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rules.nft")
	if err := os.WriteFile(path, rules, 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(nft, "-c", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("nftables rejected generated ruleset: %v: %s", err, output)
	}
}

func TestRulesetUsesSpecificPrefixBeforeBroaderException(t *testing.T) {
	entries := []PrefixEntry{
		{Prefix: netip.MustParsePrefix("192.0.2.192/26"), Destination: true, GloballyReachable: false},
		{Prefix: netip.MustParsePrefix("192.0.2.128/25"), Destination: true, GloballyReachable: true},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Destination: true, GloballyReachable: false},
	}
	if err := validatePrefixPrecedence(entries); err != nil {
		t.Fatal(err)
	}
	// Generation follows the already validated descending prefix specificity:
	// the /26 deny must precede the /25 allow and /24 deny.
	var b strings.Builder
	writeSpecialRules(&b, entries, "public4", "public6", true)
	text := b.String()
	deny := strings.Index(text, "192.0.2.192/26 drop")
	allow := strings.Index(text, "192.0.2.128/25 accept")
	if deny < 0 || allow < 0 || deny > allow {
		t.Fatalf("more-specific deny must precede parent exception: %s", text)
	}
}
