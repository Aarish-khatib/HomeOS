package runnerclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
)

const maxIdentityFileBytes = 16 << 10

type storedIdentity struct {
	Version                                 uint32                               `json:"version"`
	Status                                  string                               `json:"status"`
	Origin                                  string                               `json:"origin"`
	RunnerID                                string                               `json:"runnerId"`
	SigningPublicKey                        string                               `json:"signingPublicKey"`
	SigningPrivateKey                       string                               `json:"signingPrivateKey"`
	AgePrivateIdentity                      string                               `json:"agePrivateIdentity"`
	AgeBinding                              minecraftremote.AgeRecipientBinding  `json:"ageBinding"`
	AgeBindingSignature                     string                               `json:"ageBindingSignature"`
	PlacementSigningKeyID                   string                               `json:"placementSigningKeyId,omitempty"`
	PlacementSigningPublicKey               string                               `json:"placementSigningPublicKey,omitempty"`
	TransferSigningKeyID                    string                               `json:"transferSigningKeyId,omitempty"`
	TransferSigningPublicKey                string                               `json:"transferSigningPublicKey,omitempty"`
	HomeOSTransferRecipientBinding          *minecraftremote.AgeRecipientBinding `json:"homeosTransferRecipientBinding,omitempty"`
	HomeOSTransferRecipientBindingSignature string                               `json:"homeosTransferRecipientBindingSignature,omitempty"`
}

func newIdentity(origin, runnerID, status string, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey,
	ageIdentity string, binding minecraftremote.AgeRecipientBinding, bindingSignature string) (Identity, storedIdentity, error) {
	stored := storedIdentity{
		Version: identityVersion, Status: status, Origin: origin, RunnerID: runnerID,
		SigningPublicKey:   base64.RawURLEncoding.EncodeToString(publicKey),
		SigningPrivateKey:  base64.RawURLEncoding.EncodeToString(privateKey),
		AgePrivateIdentity: ageIdentity, AgeBinding: binding, AgeBindingSignature: bindingSignature,
	}
	identity, err := stored.identity()
	if err != nil {
		return Identity{}, storedIdentity{}, ErrEnrollmentFailed
	}
	return identity, stored, nil
}

func validateStoredIdentity(stored storedIdentity) error {
	identity, err := stored.identity()
	clear(identity.signingPrivateKey)
	clear(identity.signingPublicKey)
	clear(identity.placementSigningPublicKey)
	clear(identity.transferSigningPublicKey)
	identity.ageIdentity = ""
	return err
}

func (stored storedIdentity) identity() (Identity, error) {
	if stored.Version != identityVersion || (stored.Status != "pending" && stored.Status != "paired") ||
		stored.Origin == "" || stored.RunnerID == "" || stored.AgePrivateIdentity == "" ||
		stored.AgeBindingSignature == "" || !runnerIDPattern.MatchString(stored.RunnerID) || stored.RunnerID == "local" {
		return Identity{}, ErrStateUnavailable
	}
	origin, err := validateOrigin(stored.Origin)
	if err != nil || origin != stored.Origin {
		return Identity{}, ErrStateUnavailable
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(stored.SigningPublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(publicKey) != stored.SigningPublicKey {
		return Identity{}, ErrStateUnavailable
	}
	privateKey, err := base64.RawURLEncoding.Strict().DecodeString(stored.SigningPrivateKey)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize || base64.RawURLEncoding.EncodeToString(privateKey) != stored.SigningPrivateKey {
		clear(privateKey)
		return Identity{}, ErrStateUnavailable
	}
	defer clear(privateKey)
	if !bytes.Equal(ed25519.PrivateKey(privateKey).Public().(ed25519.PublicKey), publicKey) ||
		stored.AgeBinding.EntityID != stored.RunnerID || stored.AgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(publicKey) ||
		minecraftremote.VerifyAgeRecipientBinding(stored.AgeBinding, stored.AgeBindingSignature, publicKey) != nil {
		clear(privateKey)
		return Identity{}, ErrStateUnavailable
	}
	var placementPublicKey ed25519.PublicKey
	if stored.PlacementSigningKeyID != "" || stored.PlacementSigningPublicKey != "" {
		decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(stored.PlacementSigningPublicKey)
		if decodeErr != nil || len(decoded) != ed25519.PublicKeySize ||
			base64.RawURLEncoding.EncodeToString(decoded) != stored.PlacementSigningPublicKey ||
			stored.PlacementSigningKeyID != minecraftremote.Ed25519KeyID(ed25519.PublicKey(decoded)) {
			clear(decoded)
			clear(privateKey)
			return Identity{}, ErrStateUnavailable
		}
		placementPublicKey = ed25519.PublicKey(decoded)
	}
	var transferPublicKey ed25519.PublicKey
	if stored.TransferSigningKeyID != "" || stored.TransferSigningPublicKey != "" {
		decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(stored.TransferSigningPublicKey)
		if decodeErr != nil || len(decoded) != ed25519.PublicKeySize ||
			base64.RawURLEncoding.EncodeToString(decoded) != stored.TransferSigningPublicKey ||
			stored.TransferSigningKeyID != minecraftremote.Ed25519KeyID(ed25519.PublicKey(decoded)) {
			clear(decoded)
			clear(privateKey)
			clear(placementPublicKey)
			return Identity{}, ErrStateUnavailable
		}
		transferPublicKey = ed25519.PublicKey(decoded)
	}
	var homeOSTransferBinding minecraftremote.AgeRecipientBinding
	if stored.HomeOSTransferRecipientBinding != nil || stored.HomeOSTransferRecipientBindingSignature != "" {
		if stored.HomeOSTransferRecipientBinding == nil || stored.HomeOSTransferRecipientBindingSignature == "" ||
			stored.TransferSigningKeyID == "" || len(transferPublicKey) != ed25519.PublicKeySize ||
			stored.HomeOSTransferRecipientBinding.EntityID != "homeos" ||
			stored.HomeOSTransferRecipientBinding.SigningKeyID != stored.TransferSigningKeyID ||
			minecraftremote.VerifyAgeRecipientBinding(*stored.HomeOSTransferRecipientBinding,
				stored.HomeOSTransferRecipientBindingSignature, transferPublicKey) != nil {
			clear(privateKey)
			clear(placementPublicKey)
			clear(transferPublicKey)
			return Identity{}, ErrStateUnavailable
		}
		homeOSTransferBinding = *stored.HomeOSTransferRecipientBinding
	}
	agePair, err := minecraftremote.ParseAgeKeyPair(stored.AgeBinding.RecipientKeyID, stored.AgePrivateIdentity)
	if err != nil || agePair.Recipient() != stored.AgeBinding.Recipient {
		clear(privateKey)
		clear(placementPublicKey)
		clear(transferPublicKey)
		return Identity{}, ErrStateUnavailable
	}
	return Identity{
		Origin: stored.Origin, RunnerID: stored.RunnerID, Status: stored.Status,
		AgeBinding: stored.AgeBinding, AgeBindingSignature: stored.AgeBindingSignature,
		signingPublicKey:               append(ed25519.PublicKey(nil), publicKey...),
		signingPrivateKey:              append(ed25519.PrivateKey(nil), privateKey...),
		placementSigningKeyID:          stored.PlacementSigningKeyID,
		placementSigningPublicKey:      append(ed25519.PublicKey(nil), placementPublicKey...),
		transferSigningKeyID:           stored.TransferSigningKeyID,
		transferSigningPublicKey:       append(ed25519.PublicKey(nil), transferPublicKey...),
		homeOSTransferRecipientBinding: homeOSTransferBinding,
		ageIdentity:                    stored.AgePrivateIdentity,
	}, nil
}

func prepareStateDirectory(path string) error {
	directoryFD, err := openStateDirectory(path, true)
	if err != nil {
		return ErrStateUnavailable
	}
	defer unix.Close(directoryFD)
	entriesFD, err := unix.Openat(directoryFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrStateUnavailable
	}
	entries := os.NewFile(uintptr(entriesFD), "runner-state-directory")
	if entries == nil {
		unix.Close(entriesFD)
		return ErrStateUnavailable
	}
	items, err := entries.ReadDir(2)
	closeErr := entries.Close()
	if err != nil && !errors.Is(err, io.EOF) || closeErr != nil || len(items) != 0 {
		return ErrStateUnavailable
	}
	return nil
}

func openStateDirectory(path string, createFinal bool) (int, error) {
	effectiveUID := unix.Geteuid()
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, ErrStateUnavailable
	}
	components := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, component := range components {
		if component == "" || component == "." || component == ".." {
			return -1, ErrStateUnavailable
		}
	}
	currentFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, ErrStateUnavailable
	}
	for index, component := range components {
		isFinal := index == len(components)-1
		childFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		created := false
		if errors.Is(openErr, unix.ENOENT) && isFinal && createFinal {
			if mkdirErr := unix.Mkdirat(currentFD, component, 0700); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				unix.Close(currentFD)
				return -1, ErrStateUnavailable
			}
			childFD, openErr = unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			created = openErr == nil
		}
		if openErr != nil {
			unix.Close(currentFD)
			return -1, ErrStateUnavailable
		}
		if !isFinal {
			var parentStat unix.Stat_t
			if unix.Fstat(childFD, &parentStat) != nil || !safeStateParent(parentStat) {
				unix.Close(childFD)
				unix.Close(currentFD)
				return -1, ErrStateUnavailable
			}
		}
		unix.Close(currentFD)
		currentFD = childFD
		if isFinal {
			var stat unix.Stat_t
			if unix.Fstat(currentFD, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 {
				unix.Close(currentFD)
				return -1, ErrStateUnavailable
			}
			if created {
				if unix.Fchown(currentFD, 0, 0) != nil || unix.Fchmod(currentFD, 0700) != nil || unix.Fsync(currentFD) != nil || unix.Fstat(currentFD, &stat) != nil {
					unix.Close(currentFD)
					return -1, ErrStateUnavailable
				}
			}
			mode := stat.Mode & 07777
			if effectiveUID == 0 {
				if mode != 0700 && mode != 0750 {
					unix.Close(currentFD)
					return -1, ErrStateUnavailable
				}
			} else if mode != 0750 || !processHasGroup(stat.Gid) {
				unix.Close(currentFD)
				return -1, ErrStateUnavailable
			}
		}
	}
	return currentFD, nil
}

func safeStateParent(stat unix.Stat_t) bool {
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 {
		return false
	}
	if stat.Mode&0022 == 0 {
		return true
	}
	return stat.Mode&unix.S_ISVTX != 0
}

func processHasGroup(groupID uint32) bool {
	if uint32(unix.Getegid()) == groupID {
		return true
	}
	groups, err := unix.Getgroups()
	if err != nil {
		return false
	}
	for _, group := range groups {
		if uint32(group) == groupID {
			return true
		}
	}
	return false
}

// GrantStateToServiceGroup makes the paired identity readable by exactly the
// dedicated runner service group. The directory remains root-owned and no
// group write permission is granted.
func GrantStateToServiceGroup(path string) error {
	const serviceAccount = "homeos-minecraft-runner"
	if unix.Geteuid() != 0 {
		return ErrStateUnavailable
	}
	account, err := user.Lookup(serviceAccount)
	if err != nil || account.Uid == "0" {
		return ErrStateUnavailable
	}
	group, err := user.LookupGroup(serviceAccount)
	if err != nil {
		return ErrStateUnavailable
	}
	groupID, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil || groupID == 0 {
		return ErrStateUnavailable
	}
	return grantStateGroupAccess(path, uint32(groupID))
}

func grantStateGroupAccess(path string, groupID uint32) error {
	if unix.Geteuid() != 0 || groupID == 0 {
		return ErrStateUnavailable
	}
	directoryFD, err := openStateDirectory(path, false)
	if err != nil {
		return ErrStateUnavailable
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	directoryReady := unix.Fstat(directoryFD, &directoryStat) == nil && directoryStat.Uid == 0 &&
		(directoryStat.Gid == 0 && directoryStat.Mode&07777 == 0700 || directoryStat.Gid == groupID && directoryStat.Mode&07777 == 0750)
	if !directoryReady {
		return ErrStateUnavailable
	}
	fileFD, err := unix.Openat(directoryFD, IdentityFileName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return ErrStateUnavailable
	}
	defer unix.Close(fileFD)
	var fileStat unix.Stat_t
	if unix.Fstat(fileFD, &fileStat) != nil || fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Uid != 0 ||
		(fileStat.Gid != 0 && fileStat.Gid != groupID) || fileStat.Mode&07777 != 0600 || fileStat.Size <= 0 || fileStat.Size > maxIdentityFileBytes {
		return ErrStateUnavailable
	}
	if unix.Fchown(fileFD, 0, int(groupID)) != nil || unix.Fchmod(fileFD, 0640) != nil || unix.Fsync(fileFD) != nil ||
		unix.Fchown(directoryFD, 0, int(groupID)) != nil || unix.Fchmod(directoryFD, 0750) != nil || unix.Fsync(directoryFD) != nil {
		return ErrStateUnavailable
	}
	return nil
}

func writeIdentity(path string, stored storedIdentity, replacePending bool) error {
	if err := validateStoredIdentity(stored); err != nil {
		return ErrStateUnavailable
	}
	directoryFD, err := openStateDirectory(path, false)
	if err != nil {
		return ErrStateUnavailable
	}
	defer unix.Close(directoryFD)
	if replacePending {
		current, err := readStoredIdentityAt(directoryFD)
		if err != nil || current.Status != "pending" || !sameIdentityKeys(current, stored) || stored.Status != "paired" {
			return ErrStateUnavailable
		}
	} else {
		var existing unix.Stat_t
		if err := unix.Fstatat(directoryFD, IdentityFileName, &existing, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return ErrStateUnavailable
		}
	}
	encoded, err := json.Marshal(stored)
	if err != nil || len(encoded) == 0 || len(encoded) > maxIdentityFileBytes {
		clear(encoded)
		return ErrStateUnavailable
	}
	defer clear(encoded)
	tempID := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, tempID); err != nil {
		clear(tempID)
		return ErrStateUnavailable
	}
	tempName := ".identity-" + base64.RawURLEncoding.EncodeToString(tempID) + ".tmp"
	clear(tempID)
	fileFD, err := unix.Openat(directoryFD, tempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrStateUnavailable
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(directoryFD, tempName, 0)
		}
	}()
	if unix.Fchown(fileFD, 0, 0) != nil || unix.Fchmod(fileFD, 0600) != nil {
		unix.Close(fileFD)
		return ErrStateUnavailable
	}
	for remaining := encoded; len(remaining) != 0; {
		written, writeErr := unix.Write(fileFD, remaining)
		if writeErr != nil || written <= 0 {
			unix.Close(fileFD)
			return ErrStateUnavailable
		}
		remaining = remaining[written:]
	}
	syncErr := unix.Fsync(fileFD)
	closeErr := unix.Close(fileFD)
	if syncErr != nil || closeErr != nil {
		return ErrStateUnavailable
	}
	if replacePending {
		err = unix.Renameat(directoryFD, tempName, directoryFD, IdentityFileName)
	} else {
		err = unix.Renameat2(directoryFD, tempName, directoryFD, IdentityFileName, unix.RENAME_NOREPLACE)
	}
	if err != nil || unix.Fsync(directoryFD) != nil {
		return ErrStateUnavailable
	}
	removeTemp = false
	return nil
}

func readIdentity(path string) (storedIdentity, error) {
	directoryFD, err := openStateDirectory(path, false)
	if err != nil {
		return storedIdentity{}, ErrStateUnavailable
	}
	defer unix.Close(directoryFD)
	return readStoredIdentityAt(directoryFD)
}

func readStoredIdentityAt(directoryFD int) (storedIdentity, error) {
	fileFD, err := unix.Openat(directoryFD, IdentityFileName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return storedIdentity{}, ErrStateUnavailable
	}
	file := os.NewFile(uintptr(fileFD), IdentityFileName)
	if file == nil {
		unix.Close(fileFD)
		return storedIdentity{}, ErrStateUnavailable
	}
	defer file.Close()
	var stat, directoryStat unix.Stat_t
	if unix.Fstat(fileFD, &stat) != nil || unix.Fstat(directoryFD, &directoryStat) != nil ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Size <= 0 || stat.Size > maxIdentityFileBytes {
		return storedIdentity{}, ErrStateUnavailable
	}
	fileMode, directoryMode := stat.Mode&07777, directoryStat.Mode&07777
	rootPrivateState := unix.Geteuid() == 0 && fileMode == 0600 && (directoryMode == 0700 || directoryMode == 0750) &&
		(stat.Gid == 0 || stat.Gid == directoryStat.Gid)
	serviceReadableState := fileMode == 0640 && directoryMode == 0750 && stat.Gid == directoryStat.Gid &&
		(unix.Geteuid() == 0 || processHasGroup(stat.Gid))
	if !rootPrivateState && !serviceReadableState {
		return storedIdentity{}, ErrStateUnavailable
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maxIdentityFileBytes+1))
	if err != nil || len(encoded) == 0 || len(encoded) > maxIdentityFileBytes || manifest.ValidateJSON(encoded) != nil {
		clear(encoded)
		return storedIdentity{}, ErrStateUnavailable
	}
	defer clear(encoded)
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var stored storedIdentity
	if err := decoder.Decode(&stored); err != nil || decoder.Decode(new(any)) != io.EOF {
		return storedIdentity{}, ErrStateUnavailable
	}
	if err := validateStoredIdentity(stored); err != nil {
		return storedIdentity{}, ErrStateUnavailable
	}
	return stored, nil
}

func sameIdentityKeys(left, right storedIdentity) bool {
	return left.Version == right.Version && left.Origin == right.Origin && left.RunnerID == right.RunnerID &&
		left.SigningPublicKey == right.SigningPublicKey && left.SigningPrivateKey == right.SigningPrivateKey &&
		left.AgePrivateIdentity == right.AgePrivateIdentity && left.AgeBinding == right.AgeBinding &&
		left.AgeBindingSignature == right.AgeBindingSignature && left.PlacementSigningKeyID == right.PlacementSigningKeyID &&
		left.PlacementSigningPublicKey == right.PlacementSigningPublicKey &&
		left.TransferSigningKeyID == right.TransferSigningKeyID && left.TransferSigningPublicKey == right.TransferSigningPublicKey &&
		sameHomeOSTransferAgeBinding(left.HomeOSTransferRecipientBinding, right.HomeOSTransferRecipientBinding) &&
		left.HomeOSTransferRecipientBindingSignature == right.HomeOSTransferRecipientBindingSignature
}

func sameHomeOSTransferAgeBinding(left, right *minecraftremote.AgeRecipientBinding) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}
