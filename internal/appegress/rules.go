package appegress

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const nftTable = "homeos_app_egress"

var fixedMetadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"), // common cloud instance metadata
	netip.MustParsePrefix("169.254.170.2/32"),   // AWS container credentials endpoint
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure platform virtual IP
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IPv6 instance metadata
	netip.MustParsePrefix("fe80::a9fe:a9fe/128"),
}

var fixedTranslationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

var fixedNonDestinationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
}

// BuildRuleset returns a complete HomeOS-owned nftables table transaction.
// It never names or edits tables owned by Docker.
func BuildRuleset(registry Registry) ([]byte, error) {
	if err := registry.Validate(); err != nil {
		return nil, err
	}
	entries, err := IANAPrefixEntries()
	if err != nil {
		return nil, err
	}
	for _, prefix := range fixedNonDestinationPrefixes {
		entries = append(entries, PrefixEntry{Prefix: prefix, Destination: false, GloballyReachable: false})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Prefix.Bits() != entries[j].Prefix.Bits() {
			return entries[i].Prefix.Bits() > entries[j].Prefix.Bits()
		}
		return entries[i].Prefix.String() < entries[j].Prefix.String()
	})
	if err := validatePrefixPrecedence(entries); err != nil {
		return nil, err
	}
	all4, all6 := []string{}, []string{}
	public4, public6 := []string{}, []string{}
	lan4, lan6 := []string{}, []string{}
	dual4, dual6 := []string{}, []string{}
	noEgress4, noEgress6 := []string{}, []string{}
	for _, app := range registry.Apps {
		var app4, app6 []string
		for _, assignment := range app.Assignments {
			app4 = append(app4, assignment.IPv4)
			all4 = append(all4, assignment.IPv4)
			if assignment.IPv6 != "" {
				app6 = append(app6, assignment.IPv6)
				all6 = append(all6, assignment.IPv6)
			}
		}
		switch {
		case app.Grants.Internet && app.Grants.LAN:
			// Both grants allow every valid destination class; the ordered dual
			// rules still reject IANA prefixes marked as non-destinations.
			dual4 = append(dual4, app4...)
			dual6 = append(dual6, app6...)
		case app.Grants.Internet:
			public4 = append(public4, app4...)
			public6 = append(public6, app6...)
		case app.Grants.LAN:
			lan4 = append(lan4, app4...)
			lan6 = append(lan6, app6...)
		default:
			noEgress4 = append(noEgress4, app4...)
			noEgress6 = append(noEgress6, app6...)
		}
	}
	all4, all6 = uniqueSorted(all4), uniqueSorted(all6)
	public4, public6 = uniqueSorted(public4), uniqueSorted(public6)
	lan4, lan6 = uniqueSorted(lan4), uniqueSorted(lan6)
	dual4, dual6 = uniqueSorted(dual4), uniqueSorted(dual6)
	noEgress4, noEgress6 = uniqueSorted(noEgress4), uniqueSorted(noEgress6)
	allDest4, allDest6 := all4, all6
	management4, management6, err := parseManagementPrefixes(registry)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("destroy table inet " + nftTable + "\n")
	b.WriteString("table inet " + nftTable + " {\n")
	writeSet(&b, "all4", "ipv4_addr", all4)
	writeSet(&b, "all6", "ipv6_addr", all6)
	writeSet(&b, "dest4", "ipv4_addr", allDest4)
	writeSet(&b, "dest6", "ipv6_addr", allDest6)
	writeSet(&b, "public4", "ipv4_addr", public4)
	writeSet(&b, "public6", "ipv6_addr", public6)
	writeSet(&b, "lan4", "ipv4_addr", lan4)
	writeSet(&b, "lan6", "ipv6_addr", lan6)
	writeSet(&b, "dual4", "ipv4_addr", dual4)
	writeSet(&b, "dual6", "ipv6_addr", dual6)
	writeSet(&b, "none4", "ipv4_addr", noEgress4)
	writeSet(&b, "none6", "ipv6_addr", noEgress6)
	metadata4, metadata6 := metadataPrefixStrings()
	writeSet(&b, "metadata4", "ipv4_addr", metadata4)
	writeSet(&b, "metadata6", "ipv6_addr", metadata6)
	writeSet(&b, "management4", "ipv4_addr", prefixStrings(management4))
	writeSet(&b, "management6", "ipv6_addr", prefixStrings(management6))
	for _, app := range registry.Apps {
		name := appSetName(app.AppID)
		var v4, v6 []string
		for _, a := range app.Assignments {
			v4 = append(v4, a.IPv4)
			if a.IPv6 != "" {
				v6 = append(v6, a.IPv6)
			}
		}
		writeSet(&b, name+"4", "ipv4_addr", uniqueSorted(v4))
		writeSet(&b, name+"6", "ipv6_addr", uniqueSorted(v6))
	}

	b.WriteString("  chain input {\n    type filter hook input priority -10; policy accept;\n")
	writeInvariantRules(&b, map[bool]string{true: "all4"}[len(all4) > 0], map[bool]string{true: "all6"}[len(all6) > 0], management4, management6)
	b.WriteString("  }\n")
	b.WriteString("  chain forward {\n    type filter hook forward priority -10; policy accept;\n")
	writeInvariantRules(&b, map[bool]string{true: "all4"}[len(all4) > 0], map[bool]string{true: "all6"}[len(all6) > 0], management4, management6)
	if len(all6) > 0 {
		// Bridge-filtered neighbor discovery is required for containers on one
		// app network to resolve each other's IPv6 addresses. Keep the multicast
		// exception limited to NS/NA control messages; other multicast remains
		// denied by the IANA non-destination prefix policy below.
		b.WriteString("    ip6 saddr @all6 ip6 daddr ff00::/8 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	}
	writeDualRules(&b, entries, len(dual4) > 0, len(dual6) > 0)
	for _, app := range registry.Apps {
		set := appSetName(app.AppID)
		var hasIPv4, hasIPv6 bool
		for _, assignment := range app.Assignments {
			hasIPv4 = hasIPv4 || assignment.IPv4 != ""
			hasIPv6 = hasIPv6 || assignment.IPv6 != ""
		}
		if hasIPv4 {
			b.WriteString(fmt.Sprintf("    ip saddr @%s4 ip daddr @%s4 accept\n", set, set))
		}
		if hasIPv6 {
			b.WriteString(fmt.Sprintf("    ip6 saddr @%s6 ip6 daddr @%s6 accept\n", set, set))
		}
	}
	if len(all4) > 0 && len(allDest4) > 0 {
		b.WriteString("    ip saddr @all4 ip daddr @dest4 drop\n")
	}
	if len(all6) > 0 && len(allDest6) > 0 {
		b.WriteString("    ip6 saddr @all6 ip6 daddr @dest6 drop\n")
	}
	writeSourceDrop(&b, "none4", "none6", noEgress4, noEgress6)
	if len(public4) > 0 || len(public6) > 0 {
		source4, source6 := "", ""
		if len(public4) > 0 {
			source4 = "public4"
		}
		if len(public6) > 0 {
			source6 = "public6"
		}
		writeSpecialRules(&b, entries, source4, source6, true)
	}
	if len(lan4) > 0 || len(lan6) > 0 {
		source4, source6 := "", ""
		if len(lan4) > 0 {
			source4 = "lan4"
		}
		if len(lan6) > 0 {
			source6 = "lan6"
		}
		writeSpecialRules(&b, entries, source4, source6, false)
		writeSourceDrop(&b, "lan4", "lan6", lan4, lan6)
	}
	b.WriteString("  }\n}\n")
	return []byte(b.String()), nil
}

func writeInvariantRules(b *strings.Builder, source4, source6 string, management4, management6 []netip.Prefix) {
	if source4 != "" {
		b.WriteString(fmt.Sprintf("    ip saddr @%s fib daddr type local drop\n", source4))
		b.WriteString(fmt.Sprintf("    ip saddr @%s ip daddr @metadata4 drop\n", source4))
		if len(management4) > 0 {
			b.WriteString(fmt.Sprintf("    ip saddr @%s ip daddr @management4 drop\n", source4))
		}
	}
	if source6 != "" {
		b.WriteString(fmt.Sprintf("    ip6 saddr @%s fib daddr type local drop\n", source6))
		b.WriteString(fmt.Sprintf("    ip6 saddr @%s ip6 daddr @metadata6 drop\n", source6))
		if len(management6) > 0 {
			b.WriteString(fmt.Sprintf("    ip6 saddr @%s ip6 daddr @management6 drop\n", source6))
		}
		for _, prefix := range fixedTranslationPrefixes {
			if prefix.Addr().Is6() || prefix.Addr().Is4In6() {
				b.WriteString(fmt.Sprintf("    ip6 saddr @%s ip6 daddr %s drop\n", source6, prefix))
			}
		}
	}
	_ = management4
	_ = management6
}

func writeSpecialRules(b *strings.Builder, entries []PrefixEntry, source4, source6 string, internetGranted bool) {
	for _, entry := range entries {
		if entry.Prefix.Addr().Is4() {
			if source4 == "" {
				continue
			}
			if !entry.Destination || !entry.GloballyReachable && internetGranted || entry.GloballyReachable && !internetGranted {
				b.WriteString(fmt.Sprintf("    ip saddr @%s ip daddr %s drop\n", source4, entry.Prefix))
			} else {
				b.WriteString(fmt.Sprintf("    ip saddr @%s ip daddr %s accept\n", source4, entry.Prefix))
			}
		} else {
			if source6 == "" {
				continue
			}
			if !entry.Destination || !entry.GloballyReachable && internetGranted || entry.GloballyReachable && !internetGranted {
				b.WriteString(fmt.Sprintf("    ip6 saddr @%s ip6 daddr %s drop\n", source6, entry.Prefix))
			} else {
				b.WriteString(fmt.Sprintf("    ip6 saddr @%s ip6 daddr %s accept\n", source6, entry.Prefix))
			}
		}
	}
}

// writeDualRules allows destination=true ranges to apps with both grants and
// denies destination=false ranges. The entries are most-specific-first, so
// valid IANA exceptions override broader non-destination parent ranges.
func writeDualRules(b *strings.Builder, entries []PrefixEntry, hasIPv4, hasIPv6 bool) {
	for _, entry := range entries {
		if entry.Prefix.Addr().Is4() && hasIPv4 {
			verdict := "drop"
			if entry.Destination {
				verdict = "accept"
			}
			b.WriteString(fmt.Sprintf("    ip saddr @dual4 ip daddr %s %s\n", entry.Prefix, verdict))
		} else if entry.Prefix.Addr().Is6() && hasIPv6 {
			verdict := "drop"
			if entry.Destination {
				verdict = "accept"
			}
			b.WriteString(fmt.Sprintf("    ip6 saddr @dual6 ip6 daddr %s %s\n", entry.Prefix, verdict))
		}
	}
}

func writeSourceDrop(b *strings.Builder, source4, source6 string, v4, v6 []string) {
	if len(v4) > 0 {
		b.WriteString(fmt.Sprintf("    ip saddr @%s drop\n", source4))
	}
	if len(v6) > 0 {
		b.WriteString(fmt.Sprintf("    ip6 saddr @%s drop\n", source6))
	}
}

func writeSet(b *strings.Builder, name, addressType string, elements []string) {
	if len(elements) == 0 {
		return
	}
	b.WriteString(fmt.Sprintf("  set %s { type %s; flags interval; elements = { %s } }\n", name, addressType, strings.Join(elements, ", ")))
}

func parseManagementPrefixes(registry Registry) ([]netip.Prefix, []netip.Prefix, error) {
	var ipv4, ipv6 []netip.Prefix
	for _, raw := range registry.ManagementCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix != prefix.Masked() {
			return nil, nil, errors.New("HomeOS management prefix is invalid")
		}
		if prefix.Addr().Is4() {
			ipv4 = append(ipv4, prefix)
		} else {
			ipv6 = append(ipv6, prefix)
		}
	}
	return ipv4, ipv6, nil
}

func metadataPrefixStrings() ([]string, []string) {
	var ipv4, ipv6 []string
	for _, prefix := range fixedMetadataPrefixes {
		if prefix.Addr().Is4() {
			ipv4 = append(ipv4, prefix.String())
		} else {
			ipv6 = append(ipv6, prefix.String())
		}
	}
	return uniqueSorted(ipv4), uniqueSorted(ipv6)
}

func prefixStrings(prefixes []netip.Prefix) []string {
	result := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		result = append(result, prefix.String())
	}
	return result
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func appSetName(appID string) string {
	digest := sha256.Sum256([]byte(appID))
	return "app_" + hex.EncodeToString(digest[:8])
}

func validatePrefixPrecedence(entries []PrefixEntry) error {
	for i, entry := range entries {
		if !entry.Prefix.IsValid() || entry.Prefix != entry.Prefix.Masked() {
			return errors.New("IANA prefix policy contains an invalid prefix")
		}
		for _, other := range entries[i+1:] {
			if entry.Prefix.Addr().Is4() != other.Prefix.Addr().Is4() || entry.Destination == other.Destination && entry.GloballyReachable == other.GloballyReachable {
				continue
			}
			if entry.Prefix == other.Prefix {
				return errors.New("IANA prefix policy contains conflicting duplicate entries")
			}
			if entry.Prefix.Contains(other.Prefix.Addr()) && entry.Prefix.Bits() < other.Prefix.Bits() {
				return errors.New("IANA prefix policy is not ordered most-specific-first")
			}
		}
	}
	return nil
}
