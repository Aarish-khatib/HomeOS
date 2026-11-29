package appegress

import (
	"embed"
	"encoding/csv"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

//go:embed data/iana-ipv4-special-registry.csv data/iana-ipv6-special-registry.csv
var ianaRegistryFiles embed.FS

type PrefixEntry struct {
	Prefix            netip.Prefix
	Destination       bool
	GloballyReachable bool
}

func IANAPrefixEntries() ([]PrefixEntry, error) {
	var entries []PrefixEntry
	for _, name := range []string{"data/iana-ipv4-special-registry.csv", "data/iana-ipv6-special-registry.csv"} {
		data, err := ianaRegistryFiles.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read embedded IANA registry: %w", err)
		}
		parsed, err := parseIANACSV(data)
		if err != nil {
			return nil, fmt.Errorf("parse embedded IANA registry %s: %w", name, err)
		}
		entries = append(entries, parsed...)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Prefix.Bits() != entries[j].Prefix.Bits() {
			return entries[i].Prefix.Bits() > entries[j].Prefix.Bits()
		}
		return entries[i].Prefix.String() < entries[j].Prefix.String()
	})
	return entries, nil
}

func parseIANACSV(data []byte) ([]PrefixEntry, error) {
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff")))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil || len(records) < 2 {
		return nil, errors.New("IANA registry CSV is malformed")
	}
	columns := make(map[string]int, len(records[0]))
	for i, name := range records[0] {
		columns[strings.TrimSpace(name)] = i
	}
	for _, name := range []string{"Address Block", "Destination", "Globally Reachable"} {
		if _, ok := columns[name]; !ok {
			return nil, fmt.Errorf("IANA registry lacks %q column", name)
		}
	}
	var entries []PrefixEntry
	for _, record := range records[1:] {
		if len(record) == 1 && strings.TrimSpace(record[0]) == "" {
			continue
		}
		if len(record) != len(records[0]) {
			return nil, errors.New("IANA registry row has the wrong number of fields")
		}
		destinationFields := strings.Fields(record[columns["Destination"]])
		globalFields := strings.Fields(record[columns["Globally Reachable"]])
		if len(destinationFields) == 0 || !strings.EqualFold(destinationFields[0], "true") && !strings.EqualFold(destinationFields[0], "false") {
			continue
		}
		destination := strings.EqualFold(destinationFields[0], "true")
		globally := len(globalFields) > 0 && strings.EqualFold(globalFields[0], "true")
		for _, block := range strings.Split(record[columns["Address Block"]], ",") {
			block = strings.SplitN(strings.TrimSpace(block), " ", 2)[0]
			prefix, err := netip.ParsePrefix(block)
			if err != nil || prefix != prefix.Masked() {
				return nil, fmt.Errorf("invalid IANA address block %q", block)
			}
			entries = append(entries, PrefixEntry{Prefix: prefix, Destination: destination, GloballyReachable: destination && globally})
		}
	}
	if len(entries) == 0 {
		return nil, errors.New("IANA registry contains no destination prefixes")
	}
	return entries, nil
}

// IsGloballyReachable uses longest-prefix matching so a specific registration
// takes precedence over a broad special-purpose parent prefix.
func IsGloballyReachable(address netip.Addr, entries []PrefixEntry) bool {
	mostSpecific := -1
	globallyReachable := true
	for _, entry := range entries {
		if entry.Prefix.Contains(address) && entry.Prefix.Bits() > mostSpecific {
			mostSpecific = entry.Prefix.Bits()
			globallyReachable = entry.Destination && entry.GloballyReachable
		}
	}
	return globallyReachable
}
