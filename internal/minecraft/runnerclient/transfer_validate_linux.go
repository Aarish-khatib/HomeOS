//go:build linux

package runnerclient

import (
	"context"
	"crypto/ed25519"
	"io"
	"time"

	"homeos/internal/minecraft/hearthsidebackup"
	minecraftremote "homeos/internal/minecraft/remote"
)

// MinecraftTransferArchiveValidation reports only the signed transfer identity
// and whether its Hearthside archive passed the read-only format validator.
type MinecraftTransferArchiveValidation struct {
	TransferID    string `json:"transferId"`
	State         string `json:"state"`
	ProfileID     string `json:"profileId"`
	ArchiveBytes  uint64 `json:"archiveBytes"`
	ArchiveSHA256 string `json:"archiveSha256"`
}

// ValidateMinecraftTransferArchive decrypts one acknowledged runner transfer
// into a bounded in-memory pipe and validates the Hearthside tar.gz format.
// It never writes plaintext to disk or modifies the transfer record.
func ValidateMinecraftTransferArchive(stateDir, transferID string) (MinecraftTransferArchiveValidation, error) {
	if !controlTransferIDPattern.MatchString(transferID) {
		return MinecraftTransferArchiveValidation{}, ErrInvalidEnrollment
	}
	identity, err := Load(stateDir)
	if err != nil || identity.Status != "paired" || identity.RunnerID == "" {
		identity.Clear()
		return MinecraftTransferArchiveValidation{}, ErrStateUnavailable
	}
	defer identity.Clear()

	transferKey := identity.TransferSigningPublicKey()
	if len(transferKey) != ed25519.PublicKeySize || identity.TransferSigningKeyID() != minecraftremote.Ed25519KeyID(transferKey) {
		clear(transferKey)
		return MinecraftTransferArchiveValidation{}, ErrControlUnavailable
	}
	defer clear(transferKey)
	runnerKey := identity.SigningPublicKey()
	if len(runnerKey) != ed25519.PublicKeySize || identity.AgeBinding.EntityID != identity.RunnerID ||
		identity.AgeBinding.SigningKeyID != minecraftremote.Ed25519KeyID(runnerKey) ||
		minecraftremote.VerifyAgeRecipientBinding(identity.AgeBinding, identity.AgeBindingSignature, runnerKey) != nil {
		clear(runnerKey)
		return MinecraftTransferArchiveValidation{}, ErrControlUnavailable
	}
	clear(runnerKey)

	store, err := OpenMinecraftTransferStageStore(stateDir)
	if err != nil {
		return MinecraftTransferArchiveValidation{}, ErrStateUnavailable
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	stage, err := store.Begin(ctx, transferID)
	if err != nil {
		return MinecraftTransferArchiveValidation{}, ErrControlUnavailable
	}
	defer stage.Close()
	record, ciphertext, err := stage.LoadReady(transferID)
	if err != nil || record.State != "acknowledged" || record.TransferID != transferID ||
		record.Manifest.ManifestID != transferID || record.Manifest.SourceID != "local" ||
		record.Manifest.DestinationID != identity.RunnerID || record.Manifest.Direction != "local-to-remote" ||
		record.Manifest.RecipientKeyID != identity.AgeBinding.RecipientKeyID ||
		record.Manifest.Recipient != identity.AgeBinding.Recipient ||
		record.Manifest.TransferSigningKeyID != identity.TransferSigningKeyID() ||
		minecraftremote.VerifyTransferManifest(record.Manifest, record.Signature, transferKey, record.Manifest) != nil {
		if ciphertext != nil {
			_ = ciphertext.Close()
		}
		return MinecraftTransferArchiveValidation{}, ErrControlUnavailable
	}
	defer ciphertext.Close()
	if _, err := ciphertext.Seek(0, io.SeekStart); err != nil {
		return MinecraftTransferArchiveValidation{}, ErrControlUnavailable
	}

	archiveReader, archiveWriter := io.Pipe()
	validationDone := make(chan error, 1)
	go func() {
		validationErr := hearthsidebackup.ValidateArchive(archiveReader, record.Manifest.ArchiveBytes, record.Manifest)
		if validationErr != nil {
			_ = archiveReader.CloseWithError(ErrControlUnavailable)
		} else {
			_ = archiveReader.Close()
		}
		validationDone <- validationErr
	}()
	decryptErr := minecraftremote.DecryptArchive(archiveWriter, ciphertext, identity.AgePrivateIdentity(),
		record.Manifest.ArchiveBytes, record.Manifest.ArchiveSHA256, minecraftremote.MaxTransferArchiveBytes)
	if decryptErr != nil {
		_ = archiveWriter.CloseWithError(ErrControlUnavailable)
	} else {
		_ = archiveWriter.Close()
	}
	validationErr := <-validationDone
	if decryptErr != nil || validationErr != nil {
		return MinecraftTransferArchiveValidation{}, ErrControlUnavailable
	}
	return MinecraftTransferArchiveValidation{
		TransferID: transferID, State: "archive-validated", ProfileID: record.Manifest.ProfileID,
		ArchiveBytes: record.Manifest.ArchiveBytes, ArchiveSHA256: record.Manifest.ArchiveSHA256,
	}, nil
}
