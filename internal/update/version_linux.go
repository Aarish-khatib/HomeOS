//go:build linux

package update

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type semanticVersion struct {
	major, minor, patch uint64
	prerelease          []string
}

func compareSemanticVersions(left, right string) (int, error) {
	a, err := parseSemanticVersion(left)
	if err != nil {
		return 0, fmt.Errorf("current version %q is not strict semantic version data: %w", left, err)
	}
	b, err := parseSemanticVersion(right)
	if err != nil {
		return 0, fmt.Errorf("target version %q is not strict semantic version data: %w", right, err)
	}
	for _, pair := range [][2]uint64{{a.major, b.major}, {a.minor, b.minor}, {a.patch, b.patch}} {
		if pair[0] < pair[1] {
			return -1, nil
		}
		if pair[0] > pair[1] {
			return 1, nil
		}
	}
	if len(a.prerelease) == 0 && len(b.prerelease) != 0 {
		return 1, nil
	}
	if len(a.prerelease) != 0 && len(b.prerelease) == 0 {
		return -1, nil
	}
	for index := 0; index < len(a.prerelease) && index < len(b.prerelease); index++ {
		leftID, rightID := a.prerelease[index], b.prerelease[index]
		leftNumeric := numericIdentifier(leftID)
		rightNumeric := numericIdentifier(rightID)
		switch {
		case leftNumeric && rightNumeric:
			if len(leftID) < len(rightID) || len(leftID) == len(rightID) && leftID < rightID {
				return -1, nil
			}
			if len(leftID) > len(rightID) || len(leftID) == len(rightID) && leftID > rightID {
				return 1, nil
			}
		case leftNumeric:
			return -1, nil
		case rightNumeric:
			return 1, nil
		default:
			if leftID < rightID {
				return -1, nil
			}
			if leftID > rightID {
				return 1, nil
			}
		}
	}
	if len(a.prerelease) < len(b.prerelease) {
		return -1, nil
	}
	if len(a.prerelease) > len(b.prerelease) {
		return 1, nil
	}
	return 0, nil
}

func parseSemanticVersion(value string) (semanticVersion, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return semanticVersion{}, errors.New("version is empty or padded")
	}
	withoutBuild := value
	if buildStart := strings.IndexByte(withoutBuild, '+'); buildStart >= 0 {
		build := withoutBuild[buildStart+1:]
		if strings.Contains(build, "+") || !validIdentifiers(build, false) {
			return semanticVersion{}, errors.New("build metadata is malformed")
		}
		withoutBuild = withoutBuild[:buildStart]
	}
	var prerelease []string
	if preStart := strings.IndexByte(withoutBuild, '-'); preStart >= 0 {
		pre := withoutBuild[preStart+1:]
		if !validIdentifiers(pre, true) {
			return semanticVersion{}, errors.New("prerelease metadata is malformed")
		}
		prerelease = strings.Split(pre, ".")
		withoutBuild = withoutBuild[:preStart]
	}
	parts := strings.Split(withoutBuild, ".")
	if len(parts) != 3 {
		return semanticVersion{}, errors.New("version must contain major, minor, and patch components")
	}
	values := [3]uint64{}
	for index, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return semanticVersion{}, errors.New("numeric core component is empty or has a leading zero")
		}
		parsed, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return semanticVersion{}, fmt.Errorf("numeric core component is invalid: %w", err)
		}
		values[index] = parsed
	}
	return semanticVersion{major: values[0], minor: values[1], patch: values[2], prerelease: prerelease}, nil
}

func validIdentifiers(value string, prerelease bool) bool {
	if value == "" {
		return false
	}
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" {
			return false
		}
		numeric := true
		for _, char := range identifier {
			if char < '0' || char > '9' {
				numeric = false
			}
			if !(char >= '0' && char <= '9' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char == '-') {
				return false
			}
		}
		if prerelease && numeric && len(identifier) > 1 && identifier[0] == '0' {
			return false
		}
	}
	return true
}

func numericIdentifier(value string) bool {
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}
