//go:build linux

package remote

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

type artifactReadForbidden struct{ reads int }

func (r *artifactReadForbidden) Read([]byte) (int, error) {
	r.reads++
	return 0, errors.New("retry unexpectedly consumed a new ciphertext source")
}

type artifactReadError struct {
	data []byte
	done bool
}

func (r *artifactReadError) Read(buffer []byte) (int, error) {
	if len(r.data) > 0 {
		count := copy(buffer, r.data)
		r.data = r.data[count:]
		return count, nil
	}
	if !r.done {
		r.done = true
		return 0, errors.New("injected ciphertext stream failure")
	}
	return 0, io.EOF
}

func TestTransferArtifactStorePrepareVerifyAndPromote(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("complete ciphertext only; no plaintext archive is stored")
	transferDir := filepath.Join(root, testArtifactTransferID)
	pendingPath := filepath.Join(transferDir, transferArtifactPendingName)
	finalPath := filepath.Join(transferDir, "artifact.enc")

	count, digest, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload))
	want := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if err != nil || count != uint64(len(payload)) || digest != want.SHA256 {
		t.Fatalf("prepare bytes=%d digest=%q err=%v; want %d/%s", count, digest, err, len(payload), want.SHA256)
	}
	info, err := os.Stat(pendingPath)
	if err != nil || info.Mode().Perm() != transferArtifactChunkMode || info.Size() != int64(len(payload)) {
		t.Fatalf("pending metadata info=%v err=%v", info, err)
	}
	if _, err := os.Stat(finalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preparation exposed the final artifact: %v", err)
	}
	if err := store.VerifyPreparedArtifact(want); err != nil {
		t.Fatalf("verify pending artifact: %v", err)
	}

	forbidden := &artifactReadForbidden{}
	retryBytes, retryDigest, err := store.PrepareEncryptedArtifact(testArtifactTransferID, forbidden)
	if err != nil || retryBytes != count || retryDigest != digest || forbidden.reads != 0 {
		t.Fatalf("pending retry bytes=%d digest=%q reads=%d err=%v", retryBytes, retryDigest, forbidden.reads, err)
	}

	if already, err := store.PromotePreparedArtifact(want); err != nil || already {
		t.Fatalf("first promotion already=%t err=%v; want false/nil", already, err)
	}
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending object remains after promotion: %v", err)
	}
	got, err := os.ReadFile(finalPath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("promoted ciphertext=%q err=%v", got, err)
	}
	if err := store.VerifyPreparedArtifact(want); err != nil {
		t.Fatalf("verify promoted artifact: %v", err)
	}
	finalRetrySource := &artifactReadForbidden{}
	finalRetryBytes, finalRetryDigest, err := store.PrepareEncryptedArtifact(testArtifactTransferID, finalRetrySource)
	if err != nil || finalRetryBytes != count || finalRetryDigest != digest || finalRetrySource.reads != 0 {
		t.Fatalf("published retry bytes=%d digest=%q reads=%d err=%v", finalRetryBytes, finalRetryDigest, finalRetrySource.reads, err)
	}
	if already, err := store.PromotePreparedArtifact(want); err != nil || !already {
		t.Fatalf("promotion replay already=%t err=%v; want true/nil", already, err)
	}
	chunk, err := store.ReadArtifactChunk(want, 0)
	if err != nil || !bytes.Equal(chunk, payload) {
		t.Fatalf("read promoted chunk=%q err=%v", chunk, err)
	}
}

func TestTransferArtifactStorePrepareRetriesTheSameCiphertextAndRejectsChangedBytes(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("durable ciphertext survives the missing response")
	want := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	store.testHooks = map[string]func() error{
		"after_pending_publish": func() error { return errors.New("injected lost preparation response") },
	}
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("lost-response preparation error=%v", err)
	}
	store.testHooks = nil
	forbidden := &artifactReadForbidden{}
	count, digest, err := store.PrepareEncryptedArtifact(testArtifactTransferID, forbidden)
	if err != nil || count != want.TotalBytes || digest != want.SHA256 || forbidden.reads != 0 {
		t.Fatalf("recovered preparation bytes=%d digest=%q reads=%d err=%v", count, digest, forbidden.reads, err)
	}
	changed := append([]byte(nil), payload...)
	changed[0] ^= 0xff
	changedMetadata := artifactMetadata(testArtifactTransferID, stringTransferActive, changed, 0, 0)
	if err := store.VerifyPreparedArtifact(changedMetadata); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("changed pending digest verification error=%v", err)
	}
	if already, err := store.PromotePreparedArtifact(changedMetadata); !errors.Is(err, ErrTransferArtifactStoreConflict) || already {
		t.Fatalf("changed pending promotion already=%t err=%v", already, err)
	}
	got, err := os.ReadFile(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("changed metadata replaced pending bytes=%x err=%v", got, err)
	}
}

func TestTransferArtifactStorePrepareStreamFailureLeavesNoPendingFile(t *testing.T) {
	store, root := openTestTransferStore(t)
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, &artifactReadError{data: []byte("partial ciphertext")}); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("stream failure error=%v", err)
	}
	dir := filepath.Join(root, testArtifactTransferID)
	if _, err := os.Stat(filepath.Join(dir, transferArtifactPendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stream failure left pending object: %v", err)
	}
	if matches, err := filepath.Glob(filepath.Join(dir, ".artifact-pending-*.part")); err != nil || len(matches) != 0 {
		t.Fatalf("stream failure left temporary objects: matches=%v err=%v", matches, err)
	}
	payload := []byte("valid retry ciphertext")
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
		t.Fatalf("retry after incomplete stream: %v", err)
	}
}

func TestTransferArtifactStorePrepareFailureBoundariesAreRetryable(t *testing.T) {
	for _, stage := range []string{
		"before_pending_stream",
		"before_pending_file_sync",
		"after_pending_file_sync",
		"before_pending_publish",
		"after_pending_publish",
		"after_pending_directory_sync",
	} {
		t.Run(stage, func(t *testing.T) {
			store, root := openTestTransferStore(t)
			payload := []byte("bounded ciphertext survives every retry boundary")
			store.testHooks = map[string]func() error{
				stage: func() error { return errors.New("injected preparation boundary failure") },
			}
			if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
				t.Fatalf("injected %s error=%v", stage, err)
			}
			store.testHooks = nil
			pendingPath := filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)
			if stage == "after_pending_publish" || stage == "after_pending_directory_sync" {
				forbidden := &artifactReadForbidden{}
				count, digest, err := store.PrepareEncryptedArtifact(testArtifactTransferID, forbidden)
				want := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
				if err != nil || count != uint64(len(payload)) || digest != want.SHA256 || forbidden.reads != 0 {
					t.Fatalf("durable-stage recovery bytes=%d digest=%q reads=%d err=%v", count, digest, forbidden.reads, err)
				}
			} else {
				if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("pre-publication failure left a pending object: %v", err)
				}
				if matches, err := filepath.Glob(filepath.Join(root, testArtifactTransferID, ".artifact-pending-*.part")); err != nil || len(matches) != 0 {
					t.Fatalf("pre-publication failure left temporary files: matches=%v err=%v", matches, err)
				}
				if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
					t.Fatalf("retry after %s failure: %v", stage, err)
				}
			}
		})
	}
}

func TestTransferArtifactStorePrepareNoReplaceRaceAcceptsOnlyExactBytes(t *testing.T) {
	for _, test := range []struct {
		name         string
		createCipher func([]byte) []byte
		wantErr      error
	}{
		{name: "identical pending object", createCipher: func(data []byte) []byte { return data }},
		{name: "different pending object", createCipher: func(data []byte) []byte { changed := append([]byte(nil), data...); changed[0] ^= 0xff; return changed }, wantErr: ErrTransferArtifactStoreConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, root := openTestTransferStore(t)
			payload := []byte("stream bytes checked against an existing pending object")
			created := false
			store.testHooks = map[string]func() error{
				"before_pending_publish": func() error {
					if !created {
						created = true
						return os.WriteFile(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName),
							test.createCipher(payload), transferArtifactChunkMode)
					}
					return nil
				},
			}
			count, digest, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload))
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("prepare collision bytes=%d digest=%q err=%v; want %v", count, digest, err, test.wantErr)
				}
			} else if err != nil || count != uint64(len(payload)) || digest != artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0).SHA256 {
				t.Fatalf("identical pending collision bytes=%d digest=%q err=%v", count, digest, err)
			}
			if matches, err := filepath.Glob(filepath.Join(root, testArtifactTransferID, ".artifact-pending-*.part")); err != nil || len(matches) != 0 {
				t.Fatalf("no-replace collision left temporaries: matches=%v err=%v", matches, err)
			}
			got, readErr := os.ReadFile(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName))
			if readErr != nil || !bytes.Equal(got, test.createCipher(payload)) {
				t.Fatalf("no-replace collision changed pending bytes=%q err=%v", got, readErr)
			}
		})
	}
}

func TestTransferArtifactStorePreparedValidationAndPromotionFailuresAreRecoverable(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("prepared bytes remain available for every retry")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if err := store.VerifyPreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("missing artifact verification error=%v", err)
	}
	if already, err := store.PromotePreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreConflict) || already {
		t.Fatalf("missing artifact promotion already=%t err=%v", already, err)
	}
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	bad := metadata
	bad.TotalBytes++
	if err := store.VerifyPreparedArtifact(bad); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("wrong prepared size verification error=%v", err)
	}
	store.testHooks = map[string]func() error{
		"before_pending_promotion": func() error { return errors.New("injected pre-rename failure") },
	}
	if already, err := store.PromotePreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreUnavailable) || already {
		t.Fatalf("injected pre-rename promotion already=%t err=%v", already, err)
	}
	store.testHooks = nil
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)); err != nil {
		t.Fatalf("pre-rename failure lost pending object: %v", err)
	}
	store.testHooks = map[string]func() error{
		"after_pending_promotion": func() error { return errors.New("injected lost promotion response") },
	}
	if already, err := store.PromotePreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreUnavailable) || already {
		t.Fatalf("injected post-rename promotion already=%t err=%v", already, err)
	}
	store.testHooks = nil
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("post-rename recovery still has pending object: %v", err)
	}
	if err := store.VerifyPreparedArtifact(metadata); err != nil {
		t.Fatalf("post-rename artifact verification: %v", err)
	}
	if already, err := store.PromotePreparedArtifact(metadata); err != nil || !already {
		t.Fatalf("post-rename retry already=%t err=%v", already, err)
	}
}

func TestTransferArtifactStorePromotionAfterDirectorySyncFailureReplaysExactly(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("durable final artifact survives a lost sync response")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	store.testHooks = map[string]func() error{
		"after_pending_promotion_directory_sync": func() error { return errors.New("injected promotion response loss") },
	}
	if already, err := store.PromotePreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreUnavailable) || already {
		t.Fatalf("post-sync promotion already=%t err=%v", already, err)
	}
	store.testHooks = nil
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("post-sync replay still has pending file: %v", err)
	}
	if already, err := store.PromotePreparedArtifact(metadata); err != nil || !already {
		t.Fatalf("post-sync exact replay already=%t err=%v", already, err)
	}
}

func TestTransferArtifactStorePromotionNoReplaceRace(t *testing.T) {
	for _, test := range []struct {
		name         string
		createCipher func([]byte) []byte
		wantErr      error
		wantAlready  bool
	}{
		{name: "identical final object", createCipher: func(data []byte) []byte { return data }, wantAlready: true},
		{name: "different final object", createCipher: func(data []byte) []byte { changed := append([]byte(nil), data...); changed[0] ^= 0xff; return changed }, wantErr: ErrTransferArtifactStoreConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, root := openTestTransferStore(t)
			payload := []byte("pending ciphertext is never overwritten by promotion")
			metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
			if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
				t.Fatal(err)
			}
			created := false
			store.testHooks = map[string]func() error{
				"before_pending_promotion": func() error {
					if !created {
						created = true
						return os.WriteFile(filepath.Join(root, testArtifactTransferID, "artifact.enc"),
							test.createCipher(payload), transferArtifactChunkMode)
					}
					return nil
				},
			}
			already, err := store.PromotePreparedArtifact(metadata)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) || already {
					t.Fatalf("conflicting final already=%t err=%v", already, err)
				}
			} else if err != nil || already != test.wantAlready {
				t.Fatalf("identical final already=%t err=%v", already, err)
			}
			pendingBytes, pendingErr := os.ReadFile(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName))
			finalBytes, finalErr := os.ReadFile(filepath.Join(root, testArtifactTransferID, "artifact.enc"))
			if pendingErr != nil && !errors.Is(pendingErr, os.ErrNotExist) {
				t.Fatalf("read pending collision object: %v", pendingErr)
			}
			if finalErr != nil || !bytes.Equal(finalBytes, test.createCipher(payload)) {
				t.Fatalf("no-replace changed final bytes=%q err=%v", finalBytes, finalErr)
			}
			if test.wantErr == nil && !errors.Is(pendingErr, os.ErrNotExist) {
				t.Fatalf("successful identical replay retained pending bytes: %q err=%v", pendingBytes, pendingErr)
			}
			if test.wantErr != nil && (pendingErr != nil || !bytes.Equal(pendingBytes, payload)) {
				t.Fatalf("conflict did not preserve pending bytes=%q err=%v", pendingBytes, pendingErr)
			}
		})
	}
}

func TestTransferArtifactStorePreparedObjectsRejectUnsafeFilesystemEntries(t *testing.T) {
	for _, test := range []string{"symlink", "wrong mode", "hard link", "unknown entry"} {
		t.Run(test, func(t *testing.T) {
			store, root := openTestTransferStore(t)
			payload := []byte("private pending ciphertext")
			if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
				t.Fatal(err)
			}
			pendingPath := filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)
			switch test {
			case "symlink":
				if err := os.Remove(pendingPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(root, "outside"), pendingPath); err != nil {
					t.Fatal(err)
				}
			case "wrong mode":
				if err := os.Chmod(pendingPath, 0o640); err != nil {
					t.Fatal(err)
				}
			case "hard link":
				if err := os.Link(pendingPath, filepath.Join(root, "extra-link")); err != nil {
					t.Fatal(err)
				}
			case "unknown entry":
				if err := os.WriteFile(filepath.Join(root, testArtifactTransferID, "unexpected"), []byte("x"), transferArtifactChunkMode); err != nil {
					t.Fatal(err)
				}
			}
			metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
			if err := store.VerifyPreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreConflict) {
				t.Fatalf("unsafe pending verification error=%v", err)
			}
			if already, err := store.PromotePreparedArtifact(metadata); !errors.Is(err, ErrTransferArtifactStoreConflict) || already {
				t.Fatalf("unsafe pending promotion already=%t err=%v", already, err)
			}
		})
	}
}

func TestTransferArtifactStorePreparedPromotionCanRecoverWhenBothNamesMatch(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("both durable names match after an interrupted recovery")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, testArtifactTransferID, "artifact.enc"), payload, transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if already, err := store.PromotePreparedArtifact(metadata); err != nil || !already {
		t.Fatalf("both matching objects promotion already=%t err=%v", already, err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("matching duplicate pending object not cleaned: %v", err)
	}
	if err := store.VerifyPreparedArtifact(metadata); err != nil {
		t.Fatalf("final after duplicate cleanup: %v", err)
	}
}

func TestTransferArtifactStoreRemoveCleansPendingAndInterruptedTemporaryFiles(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("pending ciphertext cleanup")
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, testArtifactTransferID)
	tempName := ".artifact-pending-0123456789abcdef0123456789abcdef.part"
	if err := os.WriteFile(filepath.Join(dir, tempName), []byte("interrupted temporary ciphertext"), transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(testArtifactTransferID); err != nil {
		t.Fatalf("remove pending artifact directory: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prepared directory remains after cleanup: %v", err)
	}
}

func TestTransferArtifactStoreIngressCannotMixWithPendingOutboundArtifacts(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("outbound pending ciphertext")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	if _, err := store.PutChunk(metadata, frames[0]); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("incoming chunk mixed with pending outbound artifact: %v", err)
	}
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, metadata.ExpectedChunkCount, metadata.TotalBytes)
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("inbound assembly consumed pending outbound artifact: %v", err)
	}
	if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("legacy publish bypassed the pending artifact: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, transferArtifactPendingName)); err != nil {
		t.Fatalf("ingress refusal damaged pending artifact: %v", err)
	}
}

func TestWriteAndHashBoundedRejectsEmptyAndOversizedCiphertext(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "oversized", data: []byte("123456789")},
	} {
		t.Run(test.name, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "bounded-ciphertext-")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			count, digest, err := writeAndHashBounded(file, bytes.NewReader(test.data), 8)
			if err == nil || count != 0 || digest != "" {
				t.Fatalf("bounded stream bytes=%d digest=%q err=%v", count, digest, err)
			}
		})
	}
}

func TestTransferArtifactStorePrepareRejectsInvalidTransferIdentityAndUnknownDirectories(t *testing.T) {
	store, root := openTestTransferStore(t)
	for _, invalid := range []string{"", "local", "../outside", fmt.Sprintf("%032x", 1) + "/child"} {
		if _, _, err := store.PrepareEncryptedArtifact(invalid, bytes.NewReader([]byte("cipher"))); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
			t.Errorf("invalid transfer ID %q error=%v", invalid, err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, testArtifactTransferID), transferArtifactDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, testArtifactTransferID, "chunk-00000"), []byte("inbound chunk"), transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader([]byte("outbound cipher"))); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("prepare over inbound chunk directory error=%v", err)
	}
}

func TestTransferArtifactStorePreparedTempCleanupRefusesNonRegularFile(t *testing.T) {
	store, root := openTestTransferStore(t)
	if err := os.Mkdir(filepath.Join(root, testArtifactTransferID), transferArtifactDirMode); err != nil {
		t.Fatal(err)
	}
	temp := filepath.Join(root, testArtifactTransferID, ".artifact-pending-0123456789abcdef0123456789abcdef.part")
	if err := unix.Mkfifo(temp, transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PrepareEncryptedArtifact(testArtifactTransferID, bytes.NewReader([]byte("cipher"))); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("prepared temp FIFO cleanup error=%v", err)
	}
	if info, err := os.Lstat(temp); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("unsafe temp entry was removed or replaced: info=%v err=%v", info, err)
	}
}
