// Package transfercleanup releases capacity only after the private transfer
// artifact store has removed all recognized files for an aborted transfer.
package transfercleanup

import (
	"context"
	"errors"
	"time"

	"homeos/internal/store"
)

var ErrTransferNotAborted = errors.New("Minecraft transfer cleanup requires an aborted transfer")

type TransferJournal interface {
	GetMinecraftTransfer(context.Context, string, string, string) (store.MinecraftTransfer, error)
	CompleteAbortedMinecraftTransferCleanup(context.Context, string, string, string, time.Time) error
}

type ArtifactRemover interface {
	Remove(string) error
}

// CleanupAbortedTransfer removes private artifact-store files before it asks
// the journal to release the durable capacity reservation. Both operations
// are idempotent, so retry is safe if the process stops between them.
func CleanupAbortedTransfer(
	ctx context.Context,
	journal TransferJournal,
	artifacts ArtifactRemover,
	ownerSubject string,
	profileID string,
	transferID string,
	now time.Time,
) error {
	if ctx == nil || journal == nil || artifacts == nil || now.IsZero() {
		return errors.New("Minecraft transfer cleanup dependencies are unavailable")
	}
	transfer, err := journal.GetMinecraftTransfer(ctx, ownerSubject, profileID, transferID)
	if err != nil {
		return err
	}
	if transfer.State != store.MinecraftTransferAborted {
		return ErrTransferNotAborted
	}
	if err := artifacts.Remove(transferID); err != nil {
		return err
	}
	return journal.CompleteAbortedMinecraftTransferCleanup(ctx, ownerSubject, profileID, transferID, now)
}
