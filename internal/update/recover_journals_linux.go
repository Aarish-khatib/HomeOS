//go:build linux

package update

import (
	"context"
	"errors"
	"fmt"

	"homeos/internal/store"
)

type committedUpdateLister interface {
	ListCommittedAppUpdates(context.Context, int) ([]store.AppUpdateTransaction, error)
}

// FinalizeCommittedJournals repairs only the known crash window where SQLite
// committed an update but the durable journal still says "committing". It does
// not create missing journals or rewrite any other phase.
func FinalizeCommittedJournals(ctx context.Context, repository committedUpdateLister, journalRoot string, limit int) (int, error) {
	if repository == nil || journalRoot == "" {
		return 0, errors.New("committed update journal recovery dependencies are incomplete")
	}
	transactions, err := repository.ListCommittedAppUpdates(ctx, limit)
	if err != nil {
		return 0, err
	}
	finalized := 0
	var recoveryErrors []error
	for _, transaction := range transactions {
		journal, err := ReadJournal(journalRoot, transaction.ID)
		if err != nil {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("update %s journal cannot be verified: %w", transaction.ID, err))
			continue
		}
		if !sameUpdateIdentity(journal.Transaction, transaction) {
			recoveryErrors = append(recoveryErrors, fmt.Errorf("update %s journal identity differs from the committed database record", transaction.ID))
			continue
		}
		switch journal.Phase {
		case "committed":
			continue
		case "committing":
			if err := UpdateJournalPhase(journalRoot, transaction, "committed"); err != nil {
				recoveryErrors = append(recoveryErrors, fmt.Errorf("update %s journal finalization failed: %w", transaction.ID, err))
				continue
			}
			finalized++
		default:
			recoveryErrors = append(recoveryErrors, fmt.Errorf("update %s database is committed while journal is in unexpected phase %q", transaction.ID, journal.Phase))
		}
	}
	return finalized, errors.Join(recoveryErrors...)
}
