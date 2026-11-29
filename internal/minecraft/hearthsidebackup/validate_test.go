package hearthsidebackup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	minecraftremote "homeos/internal/minecraft/remote"
)

type testMember struct {
	name     string
	typeflag byte
	data     []byte
	linkname string
}

func TestValidateArchiveAcceptsHearthsideBackup(t *testing.T) {
	if _, err := parseMetadata(testProfileMetadata()); err != nil {
		t.Fatalf("valid metadata rejected: %v", err)
	}
	archive := testArchive(t, []testMember{
		{name: "profile.json", typeflag: tar.TypeReg, data: []byte(`{"profile_id":"minecraft-server-profile","family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"true"}`)},
		{name: "server/", typeflag: tar.TypeDir},
		{name: "server/level.dat", typeflag: tar.TypeReg, data: []byte("world data")},
		{name: "server/server.jar", typeflag: tar.TypeReg, data: []byte("verified server entrypoint")},
	})
	manifest := testManifest(t, archive)
	if err := minecraftremote.ValidateTransferManifest(manifest); err != nil {
		t.Fatalf("test manifest is invalid: %v", err)
	}
	if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), manifest); err != nil {
		t.Fatalf("valid backup was rejected: %v", err)
	}
}

func TestValidateArchiveAcceptsZeroByteServerFile(t *testing.T) {
	archive := testArchive(t, []testMember{
		{name: "profile.json", typeflag: tar.TypeReg, data: testProfileMetadata()},
		{name: "server/", typeflag: tar.TypeDir},
		{name: "server/empty.dat", typeflag: tar.TypeReg},
		{name: "server/server.jar", typeflag: tar.TypeReg, data: []byte("verified server entrypoint")},
	})
	if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), testManifest(t, archive)); err != nil {
		t.Fatalf("zero-byte server file was rejected: %v", err)
	}
}

func TestValidateArchiveRejectsEntryPointDigestMismatch(t *testing.T) {
	archive := validTestArchive(t)
	manifest := testManifest(t, archive)
	manifest.EntrypointSHA256 = strings.Repeat("0", 64)
	if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), manifest); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("entrypoint digest mismatch accepted: %v", err)
	}
}

func TestValidateArchiveRejectsManifestMetadataMismatch(t *testing.T) {
	archive := validTestArchive(t)
	cases := []struct {
		name   string
		change func(*minecraftremote.TransferManifest)
	}{
		{name: "profile", change: func(m *minecraftremote.TransferManifest) { m.ProfileID = "paper-main" }},
		{name: "family", change: func(m *minecraftremote.TransferManifest) { m.SoftwareFamily = "fabric" }},
		{name: "game version", change: func(m *minecraftremote.TransferManifest) { m.GameVersion = "1.20.1" }},
		{name: "length", change: func(m *minecraftremote.TransferManifest) { m.ArchiveBytes++ }},
		{name: "invalid digest", change: func(m *minecraftremote.TransferManifest) { m.ArchiveSHA256 = "bad" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manifest := testManifest(t, archive)
			test.change(&manifest)
			if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), manifest); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("mismatched manifest accepted: %v", err)
			}
		})
	}
}

func TestValidateArchiveRejectsUnsafeAndIncompleteLayouts(t *testing.T) {
	profile := testProfileMetadata()
	cases := []struct {
		name    string
		members []testMember
	}{
		{name: "path traversal", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "server/../escape", typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "absolute path", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "/server/world", typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "backslash path", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: `server\world`, typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "outside root", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "other/file", typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "missing server file", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}}},
		{name: "missing parent directory", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/world/level.dat", typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "missing nested parent directory", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "server/world/region/r.0.0.mca", typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "file parent", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server", typeflag: tar.TypeReg, data: []byte("x")}, {name: "server/world", typeflag: tar.TypeReg, data: []byte("x")}}},
		{name: "duplicate", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "server/world", typeflag: tar.TypeReg, data: []byte("x")}, {name: "server/world", typeflag: tar.TypeReg, data: []byte("y")}}},
		{name: "symlink", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "server/link", typeflag: tar.TypeSymlink, linkname: "level.dat"}}},
		{name: "hard link", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "server/link", typeflag: tar.TypeLink, linkname: "server/level.dat"}}},
		{name: "fifo", members: []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: profile}, {name: "server/", typeflag: tar.TypeDir}, {name: "server/pipe", typeflag: tar.TypeFifo}}},
		{name: "missing metadata", members: []testMember{{name: "server/", typeflag: tar.TypeDir}, {name: "server/world", typeflag: tar.TypeReg, data: []byte("x")}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			archive := testArchive(t, test.members)
			if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), testManifest(t, archive)); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("unsafe archive accepted: %v", err)
			}
		})
	}
}

func TestValidateArchiveRejectsMalformedMetadata(t *testing.T) {
	cases := []struct {
		name string
		data string
	}{
		{name: "unknown key", data: `{"profile_id":"minecraft-server-profile","family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"true","secret":"x"}`},
		{name: "duplicate key", data: `{"profile_id":"minecraft-server-profile","profile_id":"minecraft-server-profile","family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"true"}`},
		{name: "false token policy", data: `{"profile_id":"minecraft-server-profile","family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"false"}`},
		{name: "wrong field type", data: `{"profile_id":3,"family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"true"}`},
		{name: "trailing data", data: `{"profile_id":"minecraft-server-profile","family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"true"} {}`},
		{name: "not an object", data: `[]`},
		{name: "invalid UTF-8", data: "{\"profile_id\":\"minecraft-server-profile\",\"family\":\"paper\",\"game_version\":\"1.21.11\",\"private_tunnel_tokens_excluded\":\"true\",\"family\":\"\xff\"}"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			archive := testArchive(t, []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: []byte(test.data)},
				{name: "server/", typeflag: tar.TypeDir}, {name: "server/level.dat", typeflag: tar.TypeReg, data: []byte("x")}})
			if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), testManifest(t, archive)); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("malformed metadata accepted: %v", err)
			}
		})
	}
}

func TestParseMetadataRejectsInvalidUTF8(t *testing.T) {
	data := testProfileMetadata()
	needle := []byte(`"paper"`)
	index := bytes.Index(data, needle)
	if index < 0 {
		t.Fatal("test metadata did not contain its family field")
	}
	data[index+1] = 0xff
	if _, err := parseMetadata(data); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("invalid UTF-8 metadata accepted: %v", err)
	}
}

func TestValidateArchiveRejectsSparsePAXEntries(t *testing.T) {
	if hasSparsePAX(map[string]string{"GNU.sparse.map": "0,1"}) != true ||
		hasSparsePAX(map[string]string{"SCHILY.realsize": "4096"}) != true ||
		hasSparsePAX(map[string]string{"comment": "plain metadata"}) {
		t.Fatal("sparse metadata detection is incorrect")
	}
	for _, typeflag := range []byte{tar.TypeGNUSparse, tar.TypeSymlink, tar.TypeLink, tar.TypeFifo, tar.TypeChar, tar.TypeBlock} {
		if _, _, _, _, _, accepted := normalizeMember(&memberHeader{
			name: "server/sparse.dat", typeflag: typeflag, size: 1,
		}); accepted {
			t.Fatalf("unsupported tar type %q was accepted", typeflag)
		}
	}
}

func TestValidateArchiveRejectsCompressedTruncationCorruptionAndTrailingBytes(t *testing.T) {
	archive := validTestArchive(t)
	cases := []struct {
		name string
		data []byte
	}{
		{name: "truncated", data: archive[:len(archive)-3]},
		{name: "crc mismatch", data: corruptGZIPCRC(archive)},
		{name: "trailing compressed data", data: append(append([]byte(nil), archive...), 0x42)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manifest := testManifest(t, test.data)
			if err := ValidateArchive(bytes.NewReader(test.data), uint64(len(test.data)), manifest); !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("corrupt archive accepted: %v", err)
			}
		})
	}
}

func TestValidateArchiveRejectsInputShorterThanDeclared(t *testing.T) {
	archive := validTestArchive(t)
	manifest := testManifest(t, archive)
	if err := ValidateArchive(bytes.NewReader(archive[:len(archive)-1]), uint64(len(archive)), manifest); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("short stream accepted: %v", err)
	}
}

func TestValidateArchiveRejectsOversizedMetadata(t *testing.T) {
	metadata := []byte(fmt.Sprintf(`{"profile_id":"fabric-main","family":"fabric","game_version":"1.21.11","private_tunnel_tokens_excluded":"true","x":"%s"}`, strings.Repeat("x", 4100)))
	archive := testArchive(t, []testMember{{name: "profile.json", typeflag: tar.TypeReg, data: metadata},
		{name: "server/", typeflag: tar.TypeDir}, {name: "server/level.dat", typeflag: tar.TypeReg, data: []byte("x")}})
	if err := ValidateArchive(bytes.NewReader(archive), uint64(len(archive)), testManifest(t, archive)); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("oversized metadata accepted: %v", err)
	}
}

func validTestArchive(t *testing.T) []byte {
	t.Helper()
	return testArchive(t, []testMember{
		{name: "profile.json", typeflag: tar.TypeReg, data: testProfileMetadata()},
		{name: "server/", typeflag: tar.TypeDir},
		{name: "server/level.dat", typeflag: tar.TypeReg, data: []byte("world data")},
		{name: "server/server.jar", typeflag: tar.TypeReg, data: []byte("verified server entrypoint")},
	})
}

func testProfileMetadata() []byte {
	return []byte(`{"profile_id":"minecraft-server-profile","family":"paper","game_version":"1.21.11","private_tunnel_tokens_excluded":"true"}`)
}

func testManifest(t *testing.T, archive []byte) minecraftremote.TransferManifest {
	t.Helper()
	digest := sha256.Sum256(archive)
	pair, err := minecraftremote.GenerateAgeKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Clear()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entrypointDigest := sha256.Sum256([]byte("verified server entrypoint"))
	return minecraftremote.TransferManifest{
		Version: minecraftremote.TransferManifestVersion, ManifestID: strings.Repeat("a", 32), OwnerID: "owner-123",
		ProfileID: "minecraft-server-profile", SourceID: "local", DestinationID: "oracle-node-01", Direction: "local-to-remote", Epoch: 1,
		HearthsideBuild: "rc.31", SoftwareFamily: "paper", GameVersion: "1.21.11", SoftwareVersion: "1.21.11-42",
		JavaMajor: 25, LaunchKind: "jar", Entrypoint: "server.jar", EntrypointSHA256: hex.EncodeToString(entrypointDigest[:]),
		JobID: strings.Repeat("b", 32), BackupID: strings.Repeat("c", 32), ArchiveBytes: uint64(len(archive)),
		ArchiveSHA256: hex.EncodeToString(digest[:]), RecipientKeyID: pair.KeyID(),
		Recipient: pair.Recipient(), TransferSigningKeyID: minecraftremote.Ed25519KeyID(publicKey), CreatedAtUnix: 1_795_000_000,
	}
}

func testArchive(t *testing.T, members []testMember) []byte {
	t.Helper()
	var output bytes.Buffer
	gzipWriter := gzip.NewWriter(&output)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, member := range members {
		size := int64(len(member.data))
		if member.typeflag == tar.TypeDir || member.typeflag == tar.TypeSymlink || member.typeflag == tar.TypeLink || member.typeflag == tar.TypeFifo {
			size = 0
		}
		header := &tar.Header{Name: member.name, Typeflag: member.typeflag, Linkname: member.linkname,
			Mode: 0o600, Size: size, Format: tar.FormatPAX}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if size > 0 {
			if _, err := tarWriter.Write(member.data); err != nil {
				t.Fatalf("write tar payload: %v", err)
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return output.Bytes()
}

func corruptGZIPCRC(archive []byte) []byte {
	copyOfArchive := append([]byte(nil), archive...)
	if len(copyOfArchive) >= 8 {
		copyOfArchive[len(copyOfArchive)-8] ^= 0x80
	}
	return copyOfArchive
}

func TestValidateArchiveReadsToGZIPChecksum(t *testing.T) {
	archive := validTestArchive(t)
	manifest := testManifest(t, archive)
	reader := &trackingReader{reader: bytes.NewReader(archive)}
	if err := ValidateArchive(reader, uint64(len(archive)), manifest); err != nil {
		t.Fatalf("valid archive rejected: %v", err)
	}
	if reader.read == 0 || reader.read > int64(len(archive)) {
		t.Fatalf("unexpected source reads: %d", reader.read)
	}
}

type trackingReader struct {
	reader io.Reader
	read   int64
}

func (reader *trackingReader) Read(data []byte) (int, error) {
	n, err := reader.reader.Read(data)
	reader.read += int64(n)
	return n, err
}
