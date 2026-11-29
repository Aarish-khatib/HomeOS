//go:build linux

package appbackup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

func TestParseRecipientsValidatesAndDeduplicatesX25519(t *testing.T) {
	first, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	second, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseRecipients([]string{first.Recipient().String(), first.Recipient().String(), second.Recipient().String()})
	if err != nil || len(parsed) != 2 {
		t.Fatalf("parseRecipients() = %d recipients, error = %v; want 2 unique recipients", len(parsed), err)
	}
	for _, invalid := range [][]string{nil, {"not-a-recipient"}, {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample"}} {
		if _, err := parseRecipients(invalid); err == nil {
			t.Fatalf("parseRecipients(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestEncryptFileAtBoundsHashesAndPublishesExclusively(t *testing.T) {
	directory := t.TempDir()
	directoryFD, err := openAbsoluteDirectory(filepath.Clean(directory))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(directoryFD)
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(strings.Repeat("private-volume-data/", 100))
	limit := int64(1 << 20)
	writeData := func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}
	cipherBytes, digest, err := encryptFileAt(directoryFD, "volume.tar.age", []age.Recipient{identity.Recipient()}, limit, writeData)
	if err != nil {
		t.Fatalf("encryptFileAt() error = %v", err)
	}
	if cipherBytes <= 0 || cipherBytes > limit {
		t.Fatalf("ciphertext size = %d; want 1..%d", cipherBytes, limit)
	}
	finalizeWriteCompleted := false
	if _, _, err := encryptFileAt(directoryFD, "finalize-failure.tar.age", []age.Recipient{identity.Recipient()}, cipherBytes-1, func(writer io.Writer) error {
		written, err := writer.Write(data)
		finalizeWriteCompleted = err == nil && written == len(data)
		return err
	}); err == nil || !finalizeWriteCompleted {
		t.Fatalf("injected ciphertext limit did not fail during age finalization: callbackCompleted=%v error=%v", finalizeWriteCompleted, err)
	}
	var finalizeStat unix.Stat_t
	if err := unix.Fstatat(directoryFD, "finalize-failure.tar.age", &finalizeStat, unix.AT_SYMLINK_NOFOLLOW); !os.IsNotExist(err) {
		t.Fatalf("age-finalization failure left a partial ciphertext file: stat error = %v", err)
	}
	ciphertext, err := readBoundedRegularFileAt(directoryFD, "volume.tar.age", int(limit))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(ciphertext)
	if digest != hex.EncodeToString(hash[:]) {
		t.Fatalf("ciphertext digest = %s, want %x", digest, hash)
	}
	reader, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(decrypted, data) {
		t.Fatalf("decrypted bytes match = %v, error = %v", bytes.Equal(decrypted, data), err)
	}
	if _, _, err := encryptFileAt(directoryFD, "volume.tar.age", []age.Recipient{identity.Recipient()}, limit, writeData); err == nil {
		t.Fatal("encryptFileAt() overwrote an existing encrypted archive")
	}
	if _, _, err := encryptFileAt(directoryFD, "too-large.tar.age", []age.Recipient{identity.Recipient()}, 16, writeData); err == nil {
		t.Fatal("encryptFileAt() accepted content larger than its ciphertext limit")
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(directoryFD, "too-large.tar.age", &stat, unix.AT_SYMLINK_NOFOLLOW); !os.IsNotExist(err) {
		t.Fatalf("failed encrypted output was not removed; stat error = %v", err)
	}
}
