//go:build !linux

package remote

import "io"

// OpenTransferArtifactStore is unavailable outside Linux server deployments.
func OpenTransferArtifactStore() (*TransferArtifactStore, error) {
	return nil, ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) PutChunk(_ TransferArtifactMetadata, _ []byte) (bool, error) {
	return false, ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) PublishEncryptedArtifact(_ TransferArtifactMetadata, _ io.Reader) (bool, error) {
	return false, ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) PrepareEncryptedArtifact(_ string, _ io.Reader) (uint64, string, error) {
	return 0, "", ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) VerifyPreparedArtifact(_ TransferArtifactMetadata) error {
	return ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) PromotePreparedArtifact(_ TransferArtifactMetadata) (bool, error) {
	return false, ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) ReadArtifactChunk(_ TransferArtifactMetadata, _ uint32) ([]byte, error) {
	return nil, ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) Assemble(_ TransferArtifactMetadata) (*VerifiedTransferArtifact, error) {
	return nil, ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) Remove(_ string) error {
	return ErrTransferArtifactStoreUnsupported
}

func (s *TransferArtifactStore) Close() error {
	return ErrTransferArtifactStoreUnsupported
}
