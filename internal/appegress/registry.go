package appegress

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const (
	RegistryVersion  = 1
	MaxRegistryBytes = 4 << 20
	MaxApps          = 4096
)

var (
	DefaultIPv4Pool = netip.MustParsePrefix("10.240.0.0/12")
	ErrRegistry     = errors.New("app egress registry is invalid")
)

type Grants struct {
	LAN      bool `json:"lan"`
	Internet bool `json:"internet"`
}

type NetworkAssignment struct {
	Name     string `json:"name"`
	IPv4     string `json:"ipv4"`
	IPv6     string `json:"ipv6,omitempty"`
	Imported bool   `json:"imported,omitempty"`
}

type AppAssignment struct {
	AppID       string              `json:"appId"`
	Grants      Grants              `json:"grants"`
	Assignments []NetworkAssignment `json:"assignments"`
}

type Registry struct {
	Version         int             `json:"version"`
	IPv4Pool        string          `json:"ipv4Pool"`
	IPv6Pool        string          `json:"ipv6Pool"`
	ManagementCIDRs []string        `json:"managementCIDRs"`
	Apps            []AppAssignment `json:"apps"`
}

// NewRegistry initializes the default IPv4 allocation pool and a unique local
// IPv6 /48. The pool is persisted by the caller before any assignment is used.
func NewRegistry() (Registry, error) {
	var random [5]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Registry{}, fmt.Errorf("generate local IPv6 prefix: %w", err)
	}
	// RFC 4193 locally assigned ULA: fd followed by a random 40-bit Global ID.
	var id [6]byte
	id[0] = 0xfd
	copy(id[1:], random[:])
	prefix := netip.PrefixFrom(netip.AddrFrom16([16]byte{id[0], id[1], id[2], id[3], id[4], id[5]}), 48)
	return Registry{Version: RegistryVersion, IPv4Pool: DefaultIPv4Pool.String(), IPv6Pool: prefix.String(), ManagementCIDRs: []string{}, Apps: []AppAssignment{}}, nil
}

func (r Registry) Validate() error {
	if r.Version != RegistryVersion || len(r.Apps) > MaxApps {
		return ErrRegistry
	}
	ipv4Pool, err := netip.ParsePrefix(r.IPv4Pool)
	if err != nil || !ipv4Pool.IsValid() || !ipv4Pool.Addr().Is4() || ipv4Pool.String() != r.IPv4Pool || ipv4Pool != ipv4Pool.Masked() || ipv4Pool.Bits() > 24 {
		return fmt.Errorf("%w: IPv4 pool", ErrRegistry)
	}
	allowedIPv4Pools := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	privatePool := false
	for _, allowed := range allowedIPv4Pools {
		if allowed.Contains(ipv4Pool.Addr()) && allowed.Contains(lastAddr(ipv4Pool)) {
			privatePool = true
			break
		}
	}
	if !privatePool {
		return fmt.Errorf("%w: IPv4 pool must be contained within one RFC 1918 range", ErrRegistry)
	}
	ipv6Pool, err := netip.ParsePrefix(r.IPv6Pool)
	if err != nil || !ipv6Pool.IsValid() || !ipv6Pool.Addr().Is6() || ipv6Pool.Addr().Is4In6() || ipv6Pool.String() != r.IPv6Pool || ipv6Pool != ipv6Pool.Masked() || ipv6Pool.Bits() > 48 || !ipv6Pool.Addr().IsPrivate() {
		return fmt.Errorf("%w: IPv6 ULA pool", ErrRegistry)
	}
	if ipv6Pool.Bits() != 48 || ipv6Pool.Addr().As16()[0]&0xfe != 0xfc {
		return fmt.Errorf("%w: IPv6 pool must be one RFC 4193 /48", ErrRegistry)
	}
	if len(r.ManagementCIDRs) > 64 {
		return fmt.Errorf("%w: too many management prefixes", ErrRegistry)
	}
	management := make([]netip.Prefix, 0, len(r.ManagementCIDRs))
	for _, raw := range r.ManagementCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.String() != raw || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return fmt.Errorf("%w: management prefix", ErrRegistry)
		}
		if (prefix.Addr().Is4() && (ipv4Pool.Contains(prefix.Addr()) || prefix.Contains(ipv4Pool.Addr()))) || (prefix.Addr().Is6() && (ipv6Pool.Contains(prefix.Addr()) || prefix.Contains(ipv6Pool.Addr()))) {
			return fmt.Errorf("%w: management prefix overlaps an allocation pool", ErrRegistry)
		}
		for _, previous := range management {
			if overlapsAny(prefix, []netip.Prefix{previous}) {
				return fmt.Errorf("%w: overlapping management prefixes", ErrRegistry)
			}
		}
		management = append(management, prefix)
	}
	seenApps := make(map[string]bool, len(r.Apps))
	seen4, seen6 := []netip.Prefix{}, []netip.Prefix{}
	for _, app := range r.Apps {
		if !validAppID(app.AppID) || seenApps[app.AppID] {
			return fmt.Errorf("%w: duplicate or invalid app ID", ErrRegistry)
		}
		seenApps[app.AppID] = true
		want := []string{"app"}
		if app.Grants.LAN {
			want = append(want, "lan")
		}
		if app.Grants.Internet {
			want = append(want, "internet")
		}
		if len(app.Assignments) != len(want) {
			return fmt.Errorf("%w: assignment count for %s", ErrRegistry, app.AppID)
		}
		names := make(map[string]bool, len(want))
		for _, assignment := range app.Assignments {
			if assignment.Name != "app" && assignment.Name != "lan" && assignment.Name != "internet" || names[assignment.Name] {
				return fmt.Errorf("%w: network assignment name", ErrRegistry)
			}
			names[assignment.Name] = true
			ip4, e4 := netip.ParsePrefix(assignment.IPv4)
			if e4 != nil || ip4.String() != assignment.IPv4 || !ip4.Addr().Is4() || ip4 != ip4.Masked() {
				return fmt.Errorf("%w: IPv4 assignment", ErrRegistry)
			}
			if assignment.Imported {
				if !ip4.Addr().IsPrivate() || !lastAddr(ip4).IsPrivate() || ip4.Addr().IsLinkLocalUnicast() || ip4.Addr().IsLoopback() {
					return fmt.Errorf("%w: imported IPv4 assignment must stay in one private range", ErrRegistry)
				}
			} else if ip4.Bits() != 24 || !ipv4Pool.Contains(ip4.Addr()) || !ipv4Pool.Contains(lastAddr(ip4)) {
				return fmt.Errorf("%w: IPv4 assignment", ErrRegistry)
			}
			var ip6 netip.Prefix
			if assignment.IPv6 != "" {
				var e6 error
				ip6, e6 = netip.ParsePrefix(assignment.IPv6)
				if e6 != nil || ip6.String() != assignment.IPv6 || !ip6.Addr().Is6() || ip6.Addr().Is4In6() || ip6.Bits() != 64 || ip6 != ip6.Masked() || !ip6.Addr().IsPrivate() || ip6.Addr().As16()[0]&0xfe != 0xfc {
					return fmt.Errorf("%w: IPv6 assignment", ErrRegistry)
				}
				if !assignment.Imported && (!ipv6Pool.Contains(ip6.Addr()) || !ipv6Pool.Contains(lastAddr(ip6))) {
					return fmt.Errorf("%w: IPv6 assignment", ErrRegistry)
				}
			} else if !assignment.Imported {
				return fmt.Errorf("%w: IPv6 assignment", ErrRegistry)
			}
			if overlapsAny(ip4, seen4) || ip6.IsValid() && overlapsAny(ip6, seen6) {
				return fmt.Errorf("%w: overlapping assignments", ErrRegistry)
			}
			seen4 = append(seen4, ip4)
			if ip6.IsValid() {
				seen6 = append(seen6, ip6)
			}
		}
		for _, name := range want {
			if !names[name] {
				return fmt.Errorf("%w: missing %s assignment", ErrRegistry, name)
			}
		}
	}
	return nil
}

func (r *Registry) Ensure(appID string, grants Grants, blocked []netip.Prefix) (AppAssignment, error) {
	if !validAppID(appID) {
		return AppAssignment{}, errors.New("invalid app ID")
	}
	if err := r.Validate(); err != nil {
		return AppAssignment{}, err
	}
	for i := range r.Apps {
		if r.Apps[i].AppID == appID {
			existing := &r.Apps[i]
			for _, assignment := range existing.Assignments {
				p4, _ := netip.ParsePrefix(assignment.IPv4)
				var p6 netip.Prefix
				if assignment.IPv6 != "" {
					p6, _ = netip.ParsePrefix(assignment.IPv6)
				}
				if !assignment.Imported && (overlapsAny(p4, blocked) || overlapsAny(p6, blocked)) {
					return AppAssignment{}, errors.New("existing HomeOS network assignment now overlaps a host route or Docker pool")
				}
			}
			wanted := requiredNetworks(grants)
			assignments := make(map[string]NetworkAssignment, len(existing.Assignments))
			for _, a := range existing.Assignments {
				assignments[a.Name] = a
			}
			wantedSet := make(map[string]bool, len(wanted))
			for _, name := range wanted {
				wantedSet[name] = true
			}
			for name := range assignments {
				if !wantedSet[name] {
					return AppAssignment{}, errors.New("network grant removal requires verified Docker network cleanup")
				}
			}
			updated := AppAssignment{AppID: appID, Grants: grants, Assignments: make([]NetworkAssignment, 0, len(wanted))}
			used4, used6 := r.usedPrefixes("")
			for _, name := range wanted {
				a, ok := assignments[name]
				if !ok {
					var err error
					a, err = r.allocate(name, blocked, used4, used6)
					if err != nil {
						return AppAssignment{}, err
					}
					p4, _ := netip.ParsePrefix(a.IPv4)
					p6, _ := netip.ParsePrefix(a.IPv6)
					used4, used6 = append(used4, p4), append(used6, p6)
				}
				updated.Assignments = append(updated.Assignments, a)
			}
			sort.Slice(updated.Assignments, func(i, j int) bool { return updated.Assignments[i].Name < updated.Assignments[j].Name })
			r.Apps[i] = updated
			if err := r.Validate(); err != nil {
				return AppAssignment{}, err
			}
			return updated, nil
		}
	}
	used4, used6 := r.usedPrefixes("")
	assignment := AppAssignment{AppID: appID, Grants: grants}
	for _, name := range requiredNetworks(grants) {
		a, err := r.allocate(name, blocked, used4, used6)
		if err != nil {
			return AppAssignment{}, err
		}
		assignment.Assignments = append(assignment.Assignments, a)
		p4, _ := netip.ParsePrefix(a.IPv4)
		p6, _ := netip.ParsePrefix(a.IPv6)
		used4, used6 = append(used4, p4), append(used6, p6)
	}
	sort.Slice(assignment.Assignments, func(i, j int) bool { return assignment.Assignments[i].Name < assignment.Assignments[j].Name })
	r.Apps = append(r.Apps, assignment)
	sort.Slice(r.Apps, func(i, j int) bool { return r.Apps[i].AppID < r.Apps[j].AppID })
	if err := r.Validate(); err != nil {
		return AppAssignment{}, err
	}
	return assignment, nil
}

func (r *Registry) usedPrefixes(except string) ([]netip.Prefix, []netip.Prefix) {
	var v4, v6 []netip.Prefix
	for _, app := range r.Apps {
		if app.AppID == except {
			continue
		}
		for _, a := range app.Assignments {
			p4, e4 := netip.ParsePrefix(a.IPv4)
			if e4 == nil {
				v4 = append(v4, p4)
			}
			if a.IPv6 != "" {
				if p6, e6 := netip.ParsePrefix(a.IPv6); e6 == nil {
					v6 = append(v6, p6)
				}
			}
		}
	}
	return v4, v6
}

func (r Registry) allocate(name string, blocked, used4, used6 []netip.Prefix) (NetworkAssignment, error) {
	ipv4Pool, _ := netip.ParsePrefix(r.IPv4Pool)
	ipv6Pool, _ := netip.ParsePrefix(r.IPv6Pool)
	var p4, p6 netip.Prefix
	for candidate := ipv4PoolSize(ipv4PoolBase(ipv4Pool), ipv4Pool.Bits()); candidate != nil && ipv4Pool.Contains(candidate.Addr()); candidate = nextPrefix(*candidate) {
		if !ipv4Pool.Contains(candidate.Addr()) || !ipv4Pool.Contains(lastAddr(*candidate)) || overlapsAny(*candidate, used4) || overlapsAny(*candidate, blocked) {
			continue
		}
		p4 = *candidate
		break
	}
	if !p4.IsValid() {
		return NetworkAssignment{}, errors.New("IPv4 app network pool is exhausted or overlaps a host route")
	}
	start6 := netip.PrefixFrom(ipv6Pool.Masked().Addr(), 64)
	for candidate := start6; candidate.IsValid() && ipv6Pool.Contains(candidate.Addr()); candidate = nextIPv6Prefix(candidate) {
		if !ipv6Pool.Contains(candidate.Addr()) || !ipv6Pool.Contains(lastAddr(candidate)) || overlapsAny(candidate, used6) || overlapsAny(candidate, blocked) {
			continue
		}
		p6 = candidate
		break
	}
	if !p6.IsValid() {
		return NetworkAssignment{}, errors.New("IPv6 app network pool is exhausted or overlaps a host route")
	}
	return NetworkAssignment{Name: name, IPv4: p4.String(), IPv6: p6.String()}, nil
}

func requiredNetworks(grants Grants) []string {
	names := []string{"app"}
	if grants.LAN {
		names = append(names, "lan")
	}
	if grants.Internet {
		names = append(names, "internet")
	}
	return names
}

func Save(path string, registry Registry) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("registry path must be absolute and normalized")
	}
	if err := registry.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := validateRegistryDirectory(dir); err != nil {
		return err
	}
	data, err := json.Marshal(registry)
	if err != nil || len(data) > MaxRegistryBytes {
		return errors.New("registry exceeds the supported size")
	}
	tmp, err := os.CreateTemp(dir, ".app-egress-registry-*")
	if err != nil {
		return fmt.Errorf("create registry replacement: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := validateRegistryDirectory(dir); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace app egress registry: %w", err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return fmt.Errorf("sync app egress registry directory: %w", err)
	}
	return nil
}

func Load(path string) (Registry, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Registry{}, errors.New("registry path must be absolute and normalized")
	}
	if err := validateRegistryDirectory(filepath.Dir(path)); err != nil {
		return Registry{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Registry{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return Registry{}, errors.New("registry file type or permissions are invalid")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		return Registry{}, errors.New("registry file must be root-owned")
	}
	f, err := os.Open(path)
	if err != nil {
		return Registry{}, err
	}
	defer f.Close()
	limited := io.LimitReader(f, MaxRegistryBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil || len(data) > MaxRegistryBytes {
		return Registry{}, errors.New("registry exceeds the supported size")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return Registry{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var registry Registry
	if err := decoder.Decode(&registry); err != nil {
		return Registry{}, fmt.Errorf("decode app egress registry: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Registry{}, errors.New("registry has trailing data")
	}
	if err := registry.Validate(); err != nil {
		return Registry{}, err
	}
	return registry, nil
}

func validateRegistryDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("registry directory type or permissions are invalid")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		return errors.New("registry directory must be root-owned")
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				keyToken, err := d.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok || seen[key] {
					return errors.New("registry contains a duplicate or invalid JSON object key")
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case '[':
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		default:
			return errors.New("registry JSON delimiter is invalid")
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("registry JSON has trailing data")
	}
	return nil
}

func validAppID(value string) bool {
	if value == "" || len(value) > 63 || !((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= '0' && value[0] <= '9')) {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}

func overlapsAny(prefix netip.Prefix, values []netip.Prefix) bool {
	for _, value := range values {
		if value.IsValid() && prefix.Addr().Is4() == value.Addr().Is4() && (prefix.Contains(value.Addr()) || value.Contains(prefix.Addr())) {
			return true
		}
	}
	return false
}

func lastAddr(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr()
	if addr.Is4() {
		bytes := addr.As4()
		remaining := 32 - prefix.Bits()
		value := binary.BigEndian.Uint32(bytes[:]) | (uint32(1)<<remaining - 1)
		binary.BigEndian.PutUint32(bytes[:], value)
		return netip.AddrFrom4(bytes)
	}
	bytes := addr.As16()
	for bit := prefix.Bits(); bit < 128; bit++ {
		bytes[bit/8] |= byte(1 << (7 - uint(bit%8)))
	}
	return netip.AddrFrom16(bytes)
}

func ipv4PoolBase(pool netip.Prefix) netip.Addr { return pool.Masked().Addr() }

func ipv4PoolSize(start netip.Addr, poolBits int) *netip.Prefix {
	if !start.Is4() || poolBits > 24 {
		return nil
	}
	return ptrPrefix(netip.PrefixFrom(start, 24))
}

func ptrPrefix(prefix netip.Prefix) *netip.Prefix { return &prefix }

func nextPrefix(prefix netip.Prefix) *netip.Prefix {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return nil
	}
	bytes := prefix.Addr().As4()
	value := binary.BigEndian.Uint32(bytes[:]) + 1<<(32-prefix.Bits())
	binary.BigEndian.PutUint32(bytes[:], value)
	next := netip.PrefixFrom(netip.AddrFrom4(bytes), prefix.Bits())
	return &next
}

func nextIPv6Prefix(prefix netip.Prefix) netip.Prefix {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Bits() >= 128 {
		return netip.Prefix{}
	}
	bytes := prefix.Addr().As16()
	bit := prefix.Bits()
	carry := byte(1 << (7 - uint(bit%8)))
	for i := bit / 8; i >= 0; i-- {
		bytes[i] += carry
		if bytes[i] != 0 {
			break
		}
		carry = 1
	}
	return netip.PrefixFrom(netip.AddrFrom16(bytes), prefix.Bits())
}
