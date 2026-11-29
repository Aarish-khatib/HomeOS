package appegress

import (
	"net/netip"
	"testing"
)

func TestIANAPrefixDataAndLongestPrefixClassification(t *testing.T) {
	entries, err := IANAPrefixEntries()
	if err != nil {
		t.Fatal(err)
	}
	if !containsPrefixClass(entries, "10.0.0.0/8", false) || !containsPrefixClass(entries, "100.64.0.0/10", false) || !containsPrefixClass(entries, "169.254.0.0/16", false) {
		t.Fatalf("IANA data omitted required non-global IPv4 ranges: %#v", entries)
	}
	if !containsPrefixClass(entries, "fc00::/7", false) || !containsPrefixClass(entries, "fe80::/10", false) {
		t.Fatalf("IANA data omitted required non-global IPv6 ranges: %#v", entries)
	}
	nested := []PrefixEntry{
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Destination: true, GloballyReachable: false},
		{Prefix: netip.MustParsePrefix("192.0.2.128/25"), Destination: true, GloballyReachable: true},
		{Prefix: netip.MustParsePrefix("192.0.2.192/26"), Destination: true, GloballyReachable: false},
	}
	if IsGloballyReachable(netip.MustParseAddr("192.0.2.20"), nested) || !IsGloballyReachable(netip.MustParseAddr("192.0.2.140"), nested) || !IsGloballyReachable(netip.MustParseAddr("192.0.2.170"), nested) || IsGloballyReachable(netip.MustParseAddr("192.0.2.200"), nested) {
		t.Fatal("classification did not use longest-prefix matching")
	}
}

func TestIANASpecialIPv6PrefixesAreNotGloballyReachable(t *testing.T) {
	entries, err := IANAPrefixEntries()
	if err != nil {
		t.Fatal(err)
	}
	addresses := []string{
		"64:ff9b:1::", // Local-use IPv4-IPv6 translation prefix.
		"100:0:0:1::", // Dummy IPv6 prefix.
		"3fff::",      // Documentation prefix.
		"::ffff:0:0",  // IPv4-mapped address space.
	}
	for _, rawAddress := range addresses {
		t.Run(rawAddress, func(t *testing.T) {
			address := netip.MustParseAddr(rawAddress)
			if IsGloballyReachable(address, entries) {
				t.Errorf("IANA special-purpose address %s was classified as globally reachable", address)
			}
		})
	}
}

func TestParseIANACSVSupportsMultipleBlocksAndNAGlobalFlag(t *testing.T) {
	data := []byte("Address Block,Destination,Globally Reachable\n\"192.0.0.170/32, 192.0.0.171/32\",True,N/A\n198.51.100.0/24,False,False\n")
	entries, err := parseIANACSV(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].GloballyReachable || entries[1].GloballyReachable || entries[0].Prefix.String() != "192.0.0.170/32" || entries[1].Prefix.String() != "192.0.0.171/32" || entries[2].Destination || entries[2].Prefix.String() != "198.51.100.0/24" {
		t.Fatalf("parsed entries = %#v", entries)
	}
}

func containsPrefixClass(entries []PrefixEntry, prefix string, globally bool) bool {
	for _, entry := range entries {
		if entry.Prefix.String() == prefix && entry.Destination && entry.GloballyReachable == globally {
			return true
		}
	}
	return false
}
