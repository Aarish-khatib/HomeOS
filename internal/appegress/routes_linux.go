//go:build linux

package appegress

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func HostRoutePrefixes() ([]netip.Prefix, error) {
	ipv4Data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, fmt.Errorf("read IPv4 route table: %w", err)
	}
	ipv6Data, err := os.ReadFile("/proc/net/ipv6_route")
	if err != nil {
		return nil, fmt.Errorf("read IPv6 route table: %w", err)
	}
	ipv4, err := ParseProcIPv4Routes(ipv4Data)
	if err != nil {
		return nil, err
	}
	ipv6, err := ParseProcIPv6Routes(ipv6Data)
	if err != nil {
		return nil, err
	}
	return append(ipv4, ipv6...), nil
}

func ParseProcIPv4Routes(data []byte) ([]netip.Prefix, error) {
	lines := strings.Split(string(data), "\n")
	if len(lines) < 1 || !strings.Contains(lines[0], "Destination") || !strings.Contains(lines[0], "Mask") {
		return nil, errors.New("IPv4 route table header is invalid")
	}
	var routes []netip.Prefix
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 8 {
			return nil, errors.New("IPv4 route table row is incomplete")
		}
		destination, err := parseProcIPv4Hex(fields[1])
		if err != nil {
			return nil, errors.New("IPv4 route destination is invalid")
		}
		mask, err := parseProcIPv4Hex(fields[7])
		if err != nil {
			return nil, errors.New("IPv4 route mask is invalid")
		}
		bits, ok := contiguousMaskBits(mask)
		if !ok {
			return nil, errors.New("IPv4 route mask is not contiguous")
		}
		if bits == 0 {
			continue // The default route does not make every pool overlap.
		}
		prefix := netip.PrefixFrom(destination, bits).Masked()
		routes = appendUniquePrefix(routes, prefix)
	}
	return routes, nil
}

func ParseProcIPv6Routes(data []byte) ([]netip.Prefix, error) {
	lines := strings.Split(string(data), "\n")
	var routes []netip.Prefix
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 10 {
			return nil, errors.New("IPv6 route table row is incomplete")
		}
		addressBytes, err := hex.DecodeString(fields[0])
		if err != nil || len(addressBytes) != 16 {
			return nil, errors.New("IPv6 route destination is invalid")
		}
		bitsValue, err := strconv.ParseUint(fields[1], 16, 8)
		if err != nil || bitsValue > 128 {
			return nil, errors.New("IPv6 route prefix length is invalid")
		}
		if bitsValue == 0 {
			continue
		}
		var bytes [16]byte
		copy(bytes[:], addressBytes)
		prefix := netip.PrefixFrom(netip.AddrFrom16(bytes), int(bitsValue)).Masked()
		routes = appendUniquePrefix(routes, prefix)
	}
	return routes, nil
}

func parseProcIPv4Hex(value string) (netip.Addr, error) {
	parsed, err := strconv.ParseUint(value, 16, 32)
	if err != nil {
		return netip.Addr{}, err
	}
	var bytes [4]byte
	binary.LittleEndian.PutUint32(bytes[:], uint32(parsed))
	return netip.AddrFrom4(bytes), nil
}

func contiguousMaskBits(mask netip.Addr) (int, bool) {
	if !mask.Is4() {
		return 0, false
	}
	bytes := mask.As4()
	value := binary.BigEndian.Uint32(bytes[:])
	bits := 0
	zeroSeen := false
	for position := 31; position >= 0; position-- {
		set := value&(uint32(1)<<uint(position)) != 0
		if zeroSeen && set {
			return 0, false
		}
		if set {
			bits++
		} else {
			zeroSeen = true
		}
	}
	return bits, true
}

func appendUniquePrefix(prefixes []netip.Prefix, value netip.Prefix) []netip.Prefix {
	for _, prefix := range prefixes {
		if prefix == value {
			return prefixes
		}
	}
	return append(prefixes, value)
}
