//go:build linux

package remote

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

const testArtifactTransferID = "d8b43ba03c21f017c396781a41d6052f"

func openTestTransferStore(t *testing.T) (*TransferArtifactStore, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := openTransferArtifactStoreAtForTest(root)
	if err != nil {
		t.Fatalf("open private transfer store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Errorf("close transfer store: %v", err)
		}
	})
	return store, root
}

func transferArtifactFrames(t *testing.T, transferID string, data []byte) (string, [][]byte) {
	t.Helper()
	totalDigestBytes := sha256.Sum256(data)
	totalDigest := hex.EncodeToString(totalDigestBytes[:])
	chunkCount := (len(data) + int(TransferChunkSize) - 1) / int(TransferChunkSize)
	frames := make([][]byte, 0, chunkCount)
	for index, offset := uint32(0), 0; offset < len(data); index, offset = index+1, offset+int(TransferChunkSize) {
		end := offset + int(TransferChunkSize)
		if end > len(data) {
			end = len(data)
		}
		chunk := append([]byte(nil), data[offset:end]...)
		chunkDigestBytes := sha256.Sum256(chunk)
		frame, err := EncodeTransferChunk(TransferChunkFrame{
			TransferID: transferID, Index: index, Offset: uint64(offset), TotalBytes: uint64(len(data)),
			TotalSHA256: totalDigest, ChunkSHA256: hex.EncodeToString(chunkDigestBytes[:]), Data: chunk,
		})
		if err != nil {
			t.Fatalf("encode chunk %d: %v", index, err)
		}
		frames = append(frames, frame)
	}
	return totalDigest, frames
}

func artifactMetadata(transferID, state string, data []byte, receivedChunks, receivedBytes uint64) TransferArtifactMetadata {
	digest := sha256.Sum256(data)
	return TransferArtifactMetadata{
		TransferID: transferID, State: state, TotalBytes: uint64(len(data)), SHA256: hex.EncodeToString(digest[:]),
		ExpectedChunkCount: (uint64(len(data))-1)/TransferChunkSize + 1,
		ReceivedChunkCount: receivedChunks, ReceivedBytes: receivedBytes,
	}
}

func TestTransferArtifactStorePutChunkIsDurableAndIdempotent(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("encrypted server-world archive")
	digest, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if digest != metadata.SHA256 {
		t.Fatal("fixture digest differs from metadata digest")
	}
	if already, err := store.PutChunk(metadata, frames[0]); err != nil || already {
		t.Fatalf("first chunk write: already=%t err=%v", already, err)
	}
	if already, err := store.PutChunk(metadata, frames[0]); err != nil || !already {
		t.Fatalf("identical retry: already=%t err=%v", already, err)
	}
	info, err := os.Stat(filepath.Join(root, testArtifactTransferID, "chunk-00000"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("chunk mode = %o, want 600", info.Mode().Perm())
	}

	store.mu.Lock()
	stat, statErr := fstat(store.rootFD)
	store.mu.Unlock()
	if statErr != nil || stat.Uid != uint32(unix.Geteuid()) || stat.Gid != uint32(unix.Getegid()) || stat.Mode&0o7777 != 0o700 {
		t.Fatalf("opened root metadata = uid %d gid %d mode %o err %v", stat.Uid, stat.Gid, stat.Mode&0o7777, statErr)
	}
}

func TestTransferArtifactStorePutChunkRejectsConflictsAndMalformedFrames(t *testing.T) {
	store, _ := openTestTransferStore(t)
	payload := []byte("correct encrypted bytes")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	changed := []byte("changed encrypted bytes")
	changedDigest := sha256.Sum256(changed)
	conflictingFrame, err := EncodeTransferChunk(TransferChunkFrame{
		TransferID: testArtifactTransferID, Index: 0, Offset: 0, TotalBytes: uint64(len(payload)),
		TotalSHA256: metadata.SHA256, ChunkSHA256: hex.EncodeToString(changedDigest[:]), Data: changed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutChunk(metadata, conflictingFrame); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("changed retry error = %v", err)
	}
	if _, err := store.PutChunk(metadata, frames[0][:len(frames[0])-1]); err == nil {
		t.Fatal("truncated frame was accepted")
	}
	wrongTransfer := append([]byte(nil), frames[0]...)
	wrongTransfer[4] ^= 0x01
	if _, err := store.PutChunk(metadata, wrongTransfer); err == nil {
		t.Fatal("frame for another transfer was accepted")
	}
	wrongTotal := append([]byte(nil), frames[0]...)
	wrongTotal[31] ^= 0x01
	if _, err := store.PutChunk(metadata, wrongTotal); err == nil {
		t.Fatal("frame with a changed total length was accepted")
	}
	completeMetadata := metadata
	completeMetadata.State = stringTransferReceiptsComplete
	completeMetadata.ReceivedChunkCount = 1
	completeMetadata.ReceivedBytes = metadata.TotalBytes
	if _, err := store.PutChunk(completeMetadata, frames[0]); err != nil {
		t.Fatalf("completed-state exact retry: %v", err)
	}
	completeMetadata.ReceivedBytes--
	if _, err := store.PutChunk(completeMetadata, frames[0]); err == nil {
		t.Fatal("inconsistent completed metadata was accepted")
	}
}

func TestTransferArtifactStoreRejectsUnsafeRootsAndTransferDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openTransferArtifactStoreAtForTest(root); err == nil {
		t.Fatal("group/other-accessible root was accepted")
	}
	privateRoot := t.TempDir()
	if err := os.Chmod(privateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkRoot := filepath.Join(t.TempDir(), "store-link")
	if err := os.Symlink(privateRoot, symlinkRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := openTransferArtifactStoreAtForTest(symlinkRoot); err == nil {
		t.Fatal("symlinked root was accepted")
	}

	store, storeRoot := openTestTransferStore(t)
	payload := []byte("abc")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(storeRoot, testArtifactTransferID), filepath.Join(storeRoot, "held-transfer")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(storeRoot, "held-transfer"), filepath.Join(storeRoot, testArtifactTransferID)); err != nil {
		t.Fatal(err)
	}
	reopened, err := openTransferArtifactStoreAtForTest(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.Remove(testArtifactTransferID); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("symlinked transfer directory removal error = %v", err)
	}
}

func TestTransferArtifactStoreUsesOneExclusiveProcessLock(t *testing.T) {
	store, root := openTestTransferStore(t)
	if _, err := openTransferArtifactStoreAtForTest(root); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("second store open error = %v, want lock conflict", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openTransferArtifactStoreAtForTest(root)
	if err != nil {
		t.Fatalf("store did not reopen after lock release: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestZeroValueTransferArtifactStoreCloseDoesNotCloseStdin(t *testing.T) {
	var before unix.Stat_t
	if err := unix.Fstat(0, &before); err != nil {
		t.Skip("stdin is closed in this test process")
	}
	var store TransferArtifactStore
	if err := store.Close(); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("zero-value close error = %v", err)
	}
	var after unix.Stat_t
	if err := unix.Fstat(0, &after); err != nil {
		t.Fatalf("zero-value Close closed stdin: %v", err)
	}
	if before.Dev != after.Dev || before.Ino != after.Ino {
		t.Fatal("stdin descriptor changed during zero-value Close")
	}
}

func TestTransferArtifactStoreSyncsTransferDirectoryBeforeAcceptingChunk(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("directory entry durability")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	store.testHooks = map[string]func() error{
		"before_transfer_directory_sync": func() error { return errors.New("injected directory sync failure") },
	}
	if _, err := store.PutChunk(metadata, frames[0]); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("chunk write without parent-directory sync error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "chunk-00000")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("chunk was created before transfer directory durability: %v", err)
	}
	store.testHooks = nil
	if already, err := store.PutChunk(metadata, frames[0]); err != nil || already {
		t.Fatalf("retry after directory sync failure: already=%t err=%v", already, err)
	}
}

func TestTransferArtifactStoreResyncsRecreatedDirectoryAfterRemoveSyncFailure(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("directory recreation durability")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	store.testHooks = map[string]func() error{
		"after_transfer_directory_unlink": func() error { return errors.New("injected parent sync failure") },
	}
	if err := store.Remove(testArtifactTransferID); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("remove after directory unlink error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removed transfer directory still exists: %v", err)
	}
	store.testHooks = map[string]func() error{
		"before_transfer_directory_sync": func() error { return errors.New("recreated directory was not synced") },
	}
	if _, err := store.PutChunk(metadata, frames[0]); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("recreated directory skipped required sync: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "chunk-00000")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("chunk was accepted under unsynced recreated directory: %v", err)
	}
	store.testHooks = nil
	if already, err := store.PutChunk(metadata, frames[0]); err != nil || already {
		t.Fatalf("retry after recreated-directory sync: already=%t err=%v", already, err)
	}
}

func TestTransferArtifactStoreRetriesParentSyncWhenRemovedDirectoryIsAlreadyAbsent(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("absent directory retry durability")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	store.testHooks = map[string]func() error{
		"after_transfer_directory_unlink": func() error { return errors.New("injected parent sync failure") },
	}
	if err := store.Remove(testArtifactTransferID); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("remove after directory unlink error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removed transfer directory still exists: %v", err)
	}
	store.testHooks = map[string]func() error{
		"before_absent_transfer_directory_sync": func() error { return errors.New("retry did not sync missing entry") },
	}
	if err := store.Remove(testArtifactTransferID); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("retry removal skipped parent sync: %v", err)
	}
	store.testHooks = nil
	if err := store.Remove(testArtifactTransferID); err != nil {
		t.Fatalf("removal retry after parent sync: %v", err)
	}
}

func TestTransferArtifactStoreCrashLeftChunkIsReusedAndConflictsAreNotReplaced(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("orphaned but complete chunk")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	directory := filepath.Join(root, testArtifactTransferID)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(directory, ".chunk-00000-0123456789abcdef0123456789abcdef.part")
	if err := os.WriteFile(orphan, []byte("interrupted temporary data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if already, err := store.PutChunk(metadata, frames[0]); err != nil || already {
		t.Fatalf("put after temporary orphan: already=%t err=%v", already, err)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary orphan remains: %v", err)
	}

	store.mu.Lock()
	dirFD, err := store.transferDirectory(testArtifactTransferID, false)
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), payload...)
	bad[0] ^= 0xff
	badDigest := sha256.Sum256(bad)
	badFrame, err := EncodeTransferChunk(TransferChunkFrame{
		TransferID: testArtifactTransferID, Index: 0, Offset: 0, TotalBytes: uint64(len(payload)),
		TotalSHA256: metadata.SHA256, ChunkSHA256: hex.EncodeToString(badDigest[:]), Data: bad,
	})
	if err != nil {
		unix.Close(dirFD)
		t.Fatal(err)
	}
	// A file with no database receipt is still an immutable orphan. A retry with
	// different content must not overwrite it, even before SQLite commits it.
	if _, err := store.PutChunk(metadata, badFrame); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		unix.Close(dirFD)
		t.Fatalf("mismatching orphan retry error = %v", err)
	}
	unix.Close(dirFD)
}

func TestTransferArtifactStorePublishesOnlyWholeFileVerifiedArtifact(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := make([]byte, int(TransferChunkSize)+17)
	for index := range payload {
		payload[index] = byte((index * 37) % 251)
	}
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	for _, frame := range frames {
		metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
		if _, err := store.PutChunk(metadata, frame); err != nil {
			t.Fatal(err)
		}
	}
	metadata := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, uint64(len(frames)), uint64(len(payload)))
	artifact, err := store.Assemble(metadata)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if err := artifact.Close(); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) || artifact.Bytes != uint64(len(payload)) || artifact.SHA256 != metadata.SHA256 {
		t.Fatal("published artifact content or metadata differs")
	}
	if _, err := artifact.Read(make([]byte, 1)); !errors.Is(err, errVerifiedTransferArtifactClosed) {
		t.Fatalf("read after close error = %v", err)
	}
	if err := artifact.Close(); !errors.Is(err, errVerifiedTransferArtifactClosed) {
		t.Fatalf("second close error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "chunk-00000")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("chunk was not reclaimed after verified publish: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "artifact.enc")); err != nil {
		t.Fatal(err)
	}
	if retried, err := store.Assemble(metadata); err != nil {
		t.Fatalf("artifact replay: %v", err)
	} else {
		retried.Close()
	}
	if already, err := store.PutChunk(metadata, frames[len(frames)-1]); err != nil || !already {
		t.Fatalf("post-assembly chunk retry: already=%t err=%v", already, err)
	}
}

func TestTransferArtifactStoreRejectsCorruptPublishedArtifact(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("a published artifact must be reverified on every replay")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	active := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(active, frames[0]); err != nil {
		t.Fatal(err)
	}
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, 1, uint64(len(payload)))
	artifact, err := store.Assemble(complete)
	if err != nil {
		t.Fatal(err)
	}
	if err := artifact.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, testArtifactTransferID, "artifact.enc")
	corrupt := append([]byte(nil), payload...)
	corrupt[0] ^= 0xff
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("corrupt published artifact replay error = %v", err)
	}
	if err := store.Remove(testArtifactTransferID); err != nil {
		t.Fatalf("remove verified-name but corrupt artifact: %v", err)
	}
}

func TestTransferArtifactStoreRejectsIncompleteOrTamperedAssembly(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := make([]byte, int(TransferChunkSize)+9)
	for index := range payload {
		payload[index] = byte(index % 239)
	}
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	active := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(active, frames[0]); err != nil {
		t.Fatal(err)
	}
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, uint64(len(frames)), uint64(len(payload)))
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("missing final chunk assembly error = %v", err)
	}

	if _, err := store.PutChunk(active, frames[1]); err != nil {
		t.Fatal(err)
	}
	chunkPath := filepath.Join(root, testArtifactTransferID, "chunk-00000")
	if err := os.WriteFile(chunkPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("tampered chunk assembly error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "artifact.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid artifact was published: %v", err)
	}

	if err := os.Remove(chunkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutChunk(active, frames[0]); err != nil {
		t.Fatal(err)
	}
	corruptFinalChunk := append([]byte(nil), payload[int(TransferChunkSize):]...)
	corruptFinalChunk[len(corruptFinalChunk)-1] ^= 0xff
	if err := os.WriteFile(filepath.Join(root, testArtifactTransferID, "chunk-00001"), corruptFinalChunk, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("whole-file digest mismatch error = %v", err)
	}
}

func TestTransferArtifactStoreRetriesCrashBoundariesAndCleansPartialFiles(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("encrypted artifact")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	active := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	store.testHooks = map[string]func() error{"after_chunk_publish": func() error { return errors.New("injected lost response") }}
	if _, err := store.PutChunk(active, frames[0]); err == nil {
		t.Fatal("injected post-publish failure was ignored")
	}
	store.testHooks = nil
	if already, err := store.PutChunk(active, frames[0]); err != nil || !already {
		t.Fatalf("retry after published-file/database boundary: already=%t err=%v", already, err)
	}

	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, 1, uint64(len(payload)))
	store.testHooks = map[string]func() error{"after_artifact_file_sync": func() error { return errors.New("injected crash before publish") }}
	if _, err := store.Assemble(complete); err == nil {
		t.Fatal("injected pre-publish failure was ignored")
	}
	store.testHooks = nil
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "artifact.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial artifact was published: %v", err)
	}
	artifact, err := store.Assemble(complete)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Close()

	store2, root2 := openTestTransferStore(t)
	payload2 := []byte("published before response")
	_, frames2 := transferArtifactFrames(t, "f8e13ba03c21f017c396781a41d6052f", payload2)
	metadata2 := artifactMetadata("f8e13ba03c21f017c396781a41d6052f", stringTransferActive, payload2, 0, 0)
	if _, err := store2.PutChunk(metadata2, frames2[0]); err != nil {
		t.Fatal(err)
	}
	complete2 := artifactMetadata(metadata2.TransferID, stringTransferReceiptsComplete, payload2, 1, uint64(len(payload2)))
	store2.testHooks = map[string]func() error{"after_artifact_publish": func() error { return errors.New("injected lost response") }}
	if _, err := store2.Assemble(complete2); err == nil {
		t.Fatal("injected post-publish failure was ignored")
	}
	store2.testHooks = nil
	if artifact, err := store2.Assemble(complete2); err != nil {
		t.Fatalf("replay after final publication: %v", err)
	} else {
		artifact.Close()
	}
	if _, err := os.Stat(filepath.Join(root2, complete2.TransferID, "chunk-00000")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published replay did not reclaim the chunk: %v", err)
	}
}

func TestTransferArtifactStoreRechecksSyncedTemporaryArtifactBeforePublish(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("verified only after reading the synced temporary file")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	active := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(active, frames[0]); err != nil {
		t.Fatal(err)
	}
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, 1, uint64(len(payload)))
	store.testHooks = map[string]func() error{
		"after_artifact_file_sync": func() error {
			matches, err := filepath.Glob(filepath.Join(root, testArtifactTransferID, ".artifact-*.part"))
			if err != nil || len(matches) != 1 {
				return fmt.Errorf("find assembly temporary file: matches=%d err=%v", len(matches), err)
			}
			file, err := os.OpenFile(matches[0], os.O_RDWR, 0)
			if err != nil {
				return err
			}
			var original [1]byte
			if _, err := file.ReadAt(original[:], 0); err != nil {
				file.Close()
				return err
			}
			original[0] ^= 0xff
			_, writeErr := file.WriteAt(original[:], 0)
			syncErr := file.Sync()
			closeErr := file.Close()
			if writeErr != nil {
				return writeErr
			}
			if syncErr != nil {
				return syncErr
			}
			return closeErr
		},
	}
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("modified synced temporary artifact error = %v", err)
	}
	store.testHooks = nil
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "artifact.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("modified temporary artifact was published: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, testArtifactTransferID, "chunk-00000")); err != nil {
		t.Fatalf("source chunk was removed after failed verification: %v", err)
	}
}

func TestTransferArtifactStoreRemoveIsBoundedAndIdempotent(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("private ciphertext")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(testArtifactTransferID); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(testArtifactTransferID); err != nil {
		t.Fatalf("second remove: %v", err)
	}

	otherID := "a8b43ba03c21f017c396781a41d6052f"
	otherPayload := []byte("preserve this complete chunk")
	_, otherFrames := transferArtifactFrames(t, otherID, otherPayload)
	otherMetadata := artifactMetadata(otherID, stringTransferActive, otherPayload, 0, 0)
	if _, err := store.PutChunk(otherMetadata, otherFrames[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, otherID, "unexpected"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(otherID); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("unknown file cleanup error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, otherID, "unexpected")); err != nil {
		t.Fatalf("unknown file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, otherID, "chunk-00000")); err != nil {
		t.Fatalf("recognized artifact was partially removed before unknown-entry refusal: %v", err)
	}
	if err := os.Remove(filepath.Join(root, otherID, "chunk-00000")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, otherID, "unexpected")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, otherID, "chunk-00000")); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(otherID); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("symlink cleanup error = %v", err)
	}
}

func TestTransferArtifactStoreSerializesConcurrentOperations(t *testing.T) {
	store, _ := openTestTransferStore(t)
	payload := []byte("serialized access")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for attempt := 0; attempt < 8; attempt++ {
				if _, err := store.PutChunk(metadata, frames[0]); err != nil {
					t.Errorf("concurrent chunk write: %v", err)
					return
				}
			}
		}()
	}
	group.Wait()
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, 1, uint64(len(payload)))
	artifact, err := store.Assemble(complete)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Close()
}

func TestTransferArtifactStoreSerializesRemoveAgainstChunkWrites(t *testing.T) {
	store, _ := openTestTransferStore(t)
	payload := []byte("remove and write serialize")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	var group sync.WaitGroup
	for worker := 0; worker < 2; worker++ {
		group.Add(1)
		go func(remove bool) {
			defer group.Done()
			for attempt := 0; attempt < 20; attempt++ {
				var err error
				if remove {
					err = store.Remove(testArtifactTransferID)
				} else {
					_, err = store.PutChunk(metadata, frames[0])
				}
				if err != nil {
					t.Errorf("serialized remove/write operation: %v", err)
					return
				}
			}
		}(worker == 0)
	}
	group.Wait()
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, 1, uint64(len(payload)))
	artifact, err := store.Assemble(complete)
	if err != nil {
		t.Fatal(err)
	}
	if err := artifact.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTransferArtifactStoreRefusesUnknownTransferDirectoryEntries(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("ciphertext")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, testArtifactTransferID, "other"), []byte(fmt.Sprintf("%d", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	complete := artifactMetadata(testArtifactTransferID, stringTransferReceiptsComplete, payload, 1, uint64(len(payload)))
	if _, err := store.Assemble(complete); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("unknown transfer entry assembly error = %v", err)
	}
}

func TestTransferArtifactStoreCleanupRejectsFIFOWithoutBlocking(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("fifo refusal")
	_, frames := transferArtifactFrames(t, testArtifactTransferID, payload)
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PutChunk(metadata, frames[0]); err != nil {
		t.Fatal(err)
	}
	chunk := filepath.Join(root, testArtifactTransferID, "chunk-00000")
	if err := os.Remove(chunk); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(chunk, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Remove(testArtifactTransferID); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("FIFO cleanup error = %v", err)
	}
	if info, err := os.Lstat(chunk); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO was not preserved after refusal: info=%v err=%v", info, err)
	}
}

func TestTransferArtifactStorePublishesAndReadsCanonicalOutboundChunks(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := make([]byte, int(TransferChunkSize)+73)
	for index := range payload {
		payload[index] = byte((index*29 + 11) % 251)
	}
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil || already {
		t.Fatalf("first outbound publish: already=%t err=%v", already, err)
	}
	info, err := os.Stat(filepath.Join(root, testArtifactTransferID, "artifact.enc"))
	if err != nil || info.Mode().Perm() != transferArtifactChunkMode || info.Size() != int64(len(payload)) {
		t.Fatalf("published artifact metadata info=%v err=%v", info, err)
	}
	for index := uint64(0); index < metadata.ExpectedChunkCount; index++ {
		chunk, err := store.ReadArtifactChunk(metadata, uint32(index))
		if err != nil {
			t.Fatalf("read outbound chunk %d: %v", index, err)
		}
		start := int(index * TransferChunkSize)
		end := minArtifactTestInt(start+int(TransferChunkSize), len(payload))
		if !bytes.Equal(chunk, payload[start:end]) {
			t.Fatalf("outbound raw chunk %d differs from ciphertext", index)
		}
	}
	if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil || !already {
		t.Fatalf("identical outbound publish retry: already=%t err=%v", already, err)
	}
	if _, err := store.ReadArtifactChunk(metadata, uint32(metadata.ExpectedChunkCount)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("out-of-range outbound index error=%v", err)
	}
}

func TestTransferArtifactStoreOutboundPublishRejectsConflictsAndCleansPartialFiles(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("a bounded encrypted archive")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	directory := filepath.Join(root, testArtifactTransferID)

	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "short source", data: payload[:len(payload)-1]},
		{name: "long source", data: append(append([]byte(nil), payload...), 0xff)},
		{name: "digest mismatch", data: []byte("different ciphertext bytes")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(test.data)); !errors.Is(err, ErrTransferArtifactStoreConflict) || already {
				t.Fatalf("invalid source publish: already=%t err=%v", already, err)
			}
			if matches, err := filepath.Glob(filepath.Join(directory, ".artifact-*.part")); err != nil || len(matches) != 0 {
				t.Fatalf("partial artifact temps remain: matches=%v err=%v", matches, err)
			}
			if _, err := os.Stat(filepath.Join(directory, "artifact.enc")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid source published artifact: %v", err)
			}
		})
	}

	store.testHooks = map[string]func() error{
		"before_artifact_publish": func() error { return errors.New("injected publish failure") },
	}
	if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("injected pre-publish failure=%v", err)
	}
	store.testHooks = nil
	if matches, err := filepath.Glob(filepath.Join(directory, ".artifact-*.part")); err != nil || len(matches) != 0 {
		t.Fatalf("pre-publish failure left temp files: matches=%v err=%v", matches, err)
	}

	if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil || already {
		t.Fatalf("publish after cleanup: already=%t err=%v", already, err)
	}
	changed := append([]byte(nil), payload...)
	changed[0] ^= 1
	if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(changed)); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("changed source under existing metadata error=%v", err)
	}
	changedMetadata := artifactMetadata(testArtifactTransferID, stringTransferActive, changed, 0, 0)
	if _, err := store.PublishEncryptedArtifact(changedMetadata, bytes.NewReader(changed)); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("changed metadata/content over existing artifact error=%v", err)
	}
	chunk, err := store.ReadArtifactChunk(metadata, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(chunk, payload) {
		t.Fatalf("conflicting publish replaced immutable artifact: data=%q", chunk)
	}
}

func TestTransferArtifactStoreOutboundPublishRetriesAfterLostResponse(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("published ciphertext survived a lost response")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	store.testHooks = map[string]func() error{
		"after_artifact_publish": func() error { return errors.New("injected lost publish response") },
	}
	if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) || already {
		t.Fatalf("first publish after simulated lost response: already=%t err=%v", already, err)
	}
	store.testHooks = nil
	if matches, err := filepath.Glob(filepath.Join(root, testArtifactTransferID, ".artifact-*.part")); err != nil || len(matches) != 0 {
		t.Fatalf("published retry left temp files: matches=%v err=%v", matches, err)
	}
	if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil || !already {
		t.Fatalf("retry after durable name publication: already=%t err=%v", already, err)
	}
}

func TestTransferArtifactStoreOutboundNoReplaceRaceAcceptsOnlyExactContent(t *testing.T) {
	t.Run("identical content is idempotent", func(t *testing.T) {
		store, root := openTestTransferStore(t)
		payload := []byte("the no-replace target appeared before rename")
		metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
		store.testHooks = map[string]func() error{
			"before_artifact_publish": func() error {
				return os.WriteFile(filepath.Join(root, testArtifactTransferID, "artifact.enc"), payload, transferArtifactChunkMode)
			},
		}
		if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil || !already {
			t.Fatalf("publish against identical appeared artifact: already=%t err=%v", already, err)
		}
		if matches, err := filepath.Glob(filepath.Join(root, testArtifactTransferID, ".artifact-*.part")); err != nil || len(matches) != 0 {
			t.Fatalf("idempotent no-replace race left temporary files: matches=%v err=%v", matches, err)
		}
	})

	t.Run("different content is never replaced", func(t *testing.T) {
		store, root := openTestTransferStore(t)
		payload := []byte("the no-replace target appeared before rename")
		changed := append([]byte(nil), payload...)
		changed[0] ^= 1
		metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
		store.testHooks = map[string]func() error{
			"before_artifact_publish": func() error {
				return os.WriteFile(filepath.Join(root, testArtifactTransferID, "artifact.enc"), changed, transferArtifactChunkMode)
			},
		}
		if already, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreConflict) || already {
			t.Fatalf("publish against changed appeared artifact: already=%t err=%v", already, err)
		}
		actual, err := os.ReadFile(filepath.Join(root, testArtifactTransferID, "artifact.enc"))
		if err != nil || !bytes.Equal(actual, changed) {
			t.Fatalf("no-replace race overwrote existing bytes: actual=%q err=%v", actual, err)
		}
		if matches, err := filepath.Glob(filepath.Join(root, testArtifactTransferID, ".artifact-*.part")); err != nil || len(matches) != 0 {
			t.Fatalf("conflicting no-replace race left temporary files: matches=%v err=%v", matches, err)
		}
	})
}

func TestTransferArtifactStoreOutboundMethodsRequireFreshActiveMetadata(t *testing.T) {
	store, _ := openTestTransferStore(t)
	payload := []byte("outbound metadata")
	base := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	cases := []struct {
		name   string
		mutate func(*TransferArtifactMetadata)
	}{
		{name: "receipts complete", mutate: func(value *TransferArtifactMetadata) { value.State = stringTransferReceiptsComplete }},
		{name: "received chunk", mutate: func(value *TransferArtifactMetadata) { value.ReceivedChunkCount = 1 }},
		{name: "received bytes", mutate: func(value *TransferArtifactMetadata) { value.ReceivedBytes = 1 }},
		{name: "chunk count mismatch", mutate: func(value *TransferArtifactMetadata) { value.ExpectedChunkCount++ }},
		{name: "digest malformed", mutate: func(value *TransferArtifactMetadata) { value.SHA256 = "bad" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			metadata := base
			test.mutate(&metadata)
			if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
				t.Fatalf("publish invalid outbound metadata error=%v", err)
			}
			if _, err := store.ReadArtifactChunk(metadata, 0); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
				t.Fatalf("read invalid outbound metadata error=%v", err)
			}
		})
	}
	oversized := base
	oversized.TotalBytes = uint64(MaxEncryptedTransferBytes) + 1
	oversized.ExpectedChunkCount = (oversized.TotalBytes-1)/TransferChunkSize + 1
	if _, err := store.PublishEncryptedArtifact(oversized, bytes.NewReader(nil)); !errors.Is(err, ErrTransferArtifactStoreUnavailable) {
		t.Fatalf("oversized outbound metadata error=%v", err)
	}
}

func TestTransferArtifactStoreReadRevalidatesPublishedArtifact(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := []byte("published ciphertext must be revalidated on every read")
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, testArtifactTransferID, "artifact.enc")

	corrupt := append([]byte(nil), payload...)
	corrupt[0] ^= 0xff
	if err := os.WriteFile(path, corrupt, transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadArtifactChunk(metadata, 0); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("corrupt published artifact read error=%v", err)
	}
	if err := os.WriteFile(path, payload, transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadArtifactChunk(metadata, 0); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("group-readable published artifact read error=%v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadArtifactChunk(metadata, 0); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("symlinked published artifact read error=%v", err)
	}
}

func TestTransferArtifactStoreCachesFullArtifactVerificationForStableChunks(t *testing.T) {
	store, root := openTestTransferStore(t)
	payload := make([]byte, int(TransferChunkSize)+37)
	for index := range payload {
		payload[index] = byte((index*13 + 7) % 251)
	}
	metadata := artifactMetadata(testArtifactTransferID, stringTransferActive, payload, 0, 0)
	if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	hashCalls := 0
	store.testHooks = map[string]func() error{
		"before_outbound_artifact_hash": func() error { hashCalls++; return nil },
	}
	for index := uint32(0); index < uint32(metadata.ExpectedChunkCount); index++ {
		if _, err := store.ReadArtifactChunk(metadata, index); err != nil {
			t.Fatalf("read stable outbound chunk %d: %v", index, err)
		}
	}
	if hashCalls != 1 {
		t.Fatalf("full ciphertext hash calls after stable chunk reads=%d, want 1", hashCalls)
	}

	path := filepath.Join(root, testArtifactTransferID, "artifact.enc")
	corrupt := append([]byte(nil), payload...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(path, corrupt, transferArtifactChunkMode); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadArtifactChunk(metadata, 0); !errors.Is(err, ErrTransferArtifactStoreConflict) {
		t.Fatalf("changed fingerprint did not force a full hash: %v", err)
	}
	if hashCalls != 2 {
		t.Fatalf("full ciphertext hash calls after changed fingerprint=%d, want 2", hashCalls)
	}

	store.testHooks = nil
	if len(store.verifiedArtifacts) > maxVerifiedTransferArtifactCacheEntries {
		t.Fatalf("verified artifact cache size=%d exceeds bound %d", len(store.verifiedArtifacts), maxVerifiedTransferArtifactCacheEntries)
	}
}

func TestTransferArtifactStoreVerificationCacheHasFixedCapacity(t *testing.T) {
	store, _ := openTestTransferStore(t)
	payload := []byte("cipher")
	for id := uint64(1); id <= maxVerifiedTransferArtifactCacheEntries+1; id++ {
		transferID := fmt.Sprintf("%032x", id)
		metadata := artifactMetadata(transferID, stringTransferActive, payload, 0, 0)
		if _, err := store.PublishEncryptedArtifact(metadata, bytes.NewReader(payload)); err != nil {
			t.Fatalf("publish transfer %s: %v", transferID, err)
		}
		if _, err := store.ReadArtifactChunk(metadata, 0); err != nil {
			t.Fatalf("read transfer %s: %v", transferID, err)
		}
	}
	if len(store.verifiedArtifacts) != maxVerifiedTransferArtifactCacheEntries {
		t.Fatalf("verification cache entries=%d, want fixed limit %d", len(store.verifiedArtifacts), maxVerifiedTransferArtifactCacheEntries)
	}
}

func minArtifactTestInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
