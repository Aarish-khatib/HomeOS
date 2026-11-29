package remote

import (
	"errors"
	"io"
	"os"
	"sync"
)

var (
	ErrTransferArtifactStoreUnsupported = errors.New("Minecraft transfer artifact storage is unsupported on this platform")
	ErrTransferArtifactStoreUnavailable = errors.New("Minecraft transfer artifact storage is unavailable")
	ErrTransferArtifactStoreConflict    = errors.New("Minecraft transfer artifact conflicts with durable metadata")
)

const transferArtifactProductionRoot = "/var/lib/homeos/minecraft/transfers"

// TransferArtifactMetadata is a read-only projection of the durable transfer
// journal. The filesystem store validates its shape but does not authenticate
// the caller or query SQLite.
type TransferArtifactMetadata struct {
	TransferID         string
	State              string
	TotalBytes         uint64
	SHA256             string
	ExpectedChunkCount uint64
	ReceivedChunkCount uint64
	ReceivedBytes      uint64
}

// TransferArtifactStore holds the private root directory and an exclusive
// process lock so only one HomeOS process can mutate the cache at a time.
type TransferArtifactStore struct {
	rootFD              int
	lockFD              int
	mu                  sync.Mutex
	closed              bool
	initialized         bool
	durableTransferDirs map[string]struct{}
	// verifiedArtifacts caches a full digest check only while an artifact's
	// private file descriptor identity and metadata remain unchanged. The cache
	// relies on the service-owned mode-0700 store and its exclusive process lock;
	// hostile writes by another process running as the HomeOS service account
	// are outside this local-store boundary.
	verifiedArtifacts map[string]transferArtifactCacheEntry
	testHooks         map[string]func() error
}

type transferArtifactCacheEntry struct {
	metadata TransferArtifactMetadata
	device   uint64
	inode    uint64
	mode     uint32
	uid      uint32
	gid      uint32
	links    uint64
	size     int64
	mtimeSec int64
	mtimeNS  int64
	ctimeSec int64
	ctimeNS  int64
}

// VerifiedTransferArtifact is an already assembled ciphertext artifact whose
// exact size and whole-file SHA-256 matched the supplied journal snapshot.
// Its filesystem path is intentionally not exposed.
type VerifiedTransferArtifact struct {
	TransferID string
	Bytes      uint64
	SHA256     string
	mu         sync.Mutex
	file       *os.File
	closed     bool
}

var errVerifiedTransferArtifactClosed = errors.New("verified Minecraft transfer artifact is closed")

// Read streams the verified ciphertext. The file descriptor was opened
// read-only after the complete artifact was rehashed.
func (a *VerifiedTransferArtifact) Read(p []byte) (int, error) {
	if a == nil {
		return 0, errVerifiedTransferArtifactClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.file == nil {
		return 0, errVerifiedTransferArtifactClosed
	}
	return a.file.Read(p)
}

// Close closes the read-only artifact descriptor exactly once.
func (a *VerifiedTransferArtifact) Close() error {
	if a == nil {
		return errVerifiedTransferArtifactClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.file == nil {
		return errVerifiedTransferArtifactClosed
	}
	a.closed = true
	err := a.file.Close()
	a.file = nil
	return err
}

func (s *TransferArtifactStore) failAtForTest(stage string) error {
	if s == nil || s.testHooks == nil {
		return nil
	}
	if hook := s.testHooks[stage]; hook != nil {
		return hook()
	}
	return nil
}

func validateTransferArtifactMetadata(metadata TransferArtifactMetadata, requireComplete bool) error {
	if !manifestIDPattern.MatchString(metadata.TransferID) || metadata.TotalBytes == 0 ||
		metadata.TotalBytes > uint64(MaxEncryptedTransferBytes) || !digestHexPattern.MatchString(metadata.SHA256) {
		return ErrTransferArtifactStoreUnavailable
	}
	expected := (metadata.TotalBytes-1)/TransferChunkSize + 1
	if metadata.ExpectedChunkCount != expected || metadata.ReceivedChunkCount > expected || metadata.ReceivedBytes > metadata.TotalBytes {
		return ErrTransferArtifactStoreUnavailable
	}
	if requireComplete {
		if metadata.State != stringTransferReceiptsComplete || metadata.ReceivedChunkCount != expected || metadata.ReceivedBytes != metadata.TotalBytes {
			return ErrTransferArtifactStoreConflict
		}
		return nil
	}
	if metadata.State != stringTransferActive && metadata.State != stringTransferReceiptsComplete {
		return ErrTransferArtifactStoreConflict
	}
	if metadata.State == stringTransferActive && metadata.ReceivedChunkCount == expected {
		return ErrTransferArtifactStoreConflict
	}
	if metadata.State == stringTransferReceiptsComplete && (metadata.ReceivedChunkCount != expected || metadata.ReceivedBytes != metadata.TotalBytes) {
		return ErrTransferArtifactStoreConflict
	}
	return nil
}

const (
	stringTransferActive           = "active"
	stringTransferReceiptsComplete = "receipts-complete"
)

var _ io.ReadCloser = (*VerifiedTransferArtifact)(nil)
