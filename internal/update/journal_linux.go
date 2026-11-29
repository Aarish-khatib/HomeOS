//go:build linux

package update

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/appbackup"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

const updateJournalSchema = 1
const DefaultJournalRoot = "/var/lib/homeos-app-updates"

var updateIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var journalSourceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

type UpdateJournal struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Transaction   store.AppUpdateTransaction `json:"transaction"`
	Phase         string                     `json:"phase"`
	UpdatedAt     time.Time                  `json:"updatedAt"`
}

func NewTransactionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate update transaction ID: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func CreateJournal(root string, transaction store.AppUpdateTransaction, phase string) error {
	if err := validateJournalIdentity(transaction, phase); err != nil {
		return err
	}
	rootFD, err := appbackup.OpenProtectedDirectory(root)
	if err != nil {
		return fmt.Errorf("open protected update journal root: %w", err)
	}
	defer unix.Close(rootFD)
	if err := unix.Mkdirat(rootFD, transaction.ID, 0o700); err != nil {
		return fmt.Errorf("create update transaction directory: %w", err)
	}
	if err := unix.Fsync(rootFD); err != nil {
		return fmt.Errorf("sync update journal root: %w", err)
	}
	directoryFD, err := unix.Openat(rootFD, transaction.ID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open update transaction directory: %w", err)
	}
	defer unix.Close(directoryFD)
	if err := verifyJournalDirectory(directoryFD); err != nil {
		return err
	}
	return writeUpdateJournalAt(directoryFD, transaction, phase, true)
}

func UpdateJournalPhase(root string, transaction store.AppUpdateTransaction, phase string) error {
	if err := validateJournalIdentity(transaction, phase); err != nil {
		return err
	}
	rootFD, err := appbackup.OpenProtectedDirectory(root)
	if err != nil {
		return fmt.Errorf("open protected update journal root: %w", err)
	}
	defer unix.Close(rootFD)
	directoryFD, err := unix.Openat(rootFD, transaction.ID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open update transaction directory: %w", err)
	}
	defer unix.Close(directoryFD)
	if err := verifyJournalDirectory(directoryFD); err != nil {
		return err
	}
	return writeUpdateJournalAt(directoryFD, transaction, phase, false)
}

func ReadJournal(root, transactionID string) (UpdateJournal, error) {
	if !updateIDPattern.MatchString(transactionID) {
		return UpdateJournal{}, errors.New("update transaction ID is invalid")
	}
	rootFD, err := appbackup.OpenProtectedDirectory(root)
	if err != nil {
		return UpdateJournal{}, fmt.Errorf("open protected update journal root: %w", err)
	}
	defer unix.Close(rootFD)
	directoryFD, err := unix.Openat(rootFD, transactionID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return UpdateJournal{}, fmt.Errorf("open update transaction directory: %w", err)
	}
	defer unix.Close(directoryFD)
	if err := verifyJournalDirectory(directoryFD); err != nil {
		return UpdateJournal{}, err
	}
	fileFD, err := unix.Openat(directoryFD, "journal.json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return UpdateJournal{}, fmt.Errorf("open update journal: %w", err)
	}
	file := os.NewFile(uintptr(fileFD), "journal.json")
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fileFD, &stat); err != nil {
		return UpdateJournal{}, fmt.Errorf("inspect update journal: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o077 != 0 || stat.Size <= 0 || stat.Size > manifest.MaxManifestBytes*3 {
		return UpdateJournal{}, errors.New("update journal is not a bounded root-only regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, manifest.MaxManifestBytes*3+1))
	if err != nil {
		return UpdateJournal{}, fmt.Errorf("read update journal: %w", err)
	}
	if len(data) > manifest.MaxManifestBytes*3 {
		return UpdateJournal{}, errors.New("update journal grew beyond its size limit while reading")
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return UpdateJournal{}, fmt.Errorf("update journal JSON is invalid: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var journal UpdateJournal
	if err := decoder.Decode(&journal); err != nil {
		return UpdateJournal{}, fmt.Errorf("decode update journal: %w", err)
	}
	if journal.SchemaVersion != updateJournalSchema || journal.Transaction.ID != transactionID ||
		validateJournalIdentity(journal.Transaction, journal.Phase) != nil {
		return UpdateJournal{}, errors.New("update journal identity or phase is invalid")
	}
	return journal, nil
}

func validateJournalIdentity(transaction store.AppUpdateTransaction, phase string) error {
	if !updateIDPattern.MatchString(transaction.ID) || transaction.AppID == "" || !journalDigest(transaction.OldDigest) ||
		!journalDigest(transaction.NewDigest) || !journalDigest(transaction.IndexDigest) ||
		!journalDigest(transaction.PackageDigest) || !journalDigest(transaction.BackupDigest) ||
		!journalSourceIDPattern.MatchString(transaction.SourceID) || transaction.IndexGeneration == 0 ||
		!journalPhaseKnown(phase) || !filepath.IsAbs(transaction.BackupPath) || filepath.Clean(transaction.BackupPath) != transaction.BackupPath {
		return errors.New("update journal transaction identity is invalid")
	}
	oldManifest, err := manifest.Parse(transaction.OldManifest)
	if err != nil {
		return fmt.Errorf("update journal old manifest is invalid: %w", err)
	}
	newManifest, err := manifest.Parse(transaction.NewManifest)
	if err != nil {
		return fmt.Errorf("update journal new manifest is invalid: %w", err)
	}
	oldDigest, _ := oldManifest.Digest()
	newDigest, _ := newManifest.Digest()
	if oldManifest.AppID != transaction.AppID || newManifest.AppID != transaction.AppID || oldManifest.Version != transaction.OldVersion ||
		newManifest.Version != transaction.NewVersion || oldDigest != transaction.OldDigest || newDigest != transaction.NewDigest {
		return errors.New("update journal manifest digest or identity does not match its transaction")
	}
	return nil
}

func journalDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	digest := strings.TrimPrefix(value, "sha256:")
	decoded, err := hex.DecodeString(digest)
	return err == nil && len(decoded) == 32 && strings.ToLower(digest) == digest
}

func journalPhaseKnown(value string) bool {
	switch value {
	case "prepared", "snapshotted", "applying", "verifying", "committing", "rolling-back", "rolled-back", "needs-reconciliation", "committed":
		return true
	default:
		return false
	}
}

func verifyJournalDirectory(directoryFD int) error {
	var stat unix.Stat_t
	if err := unix.Fstat(directoryFD, &stat); err != nil {
		return fmt.Errorf("inspect update journal directory: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&0o077 != 0 {
		return errors.New("update journal directory must be root-owned and mode 0700")
	}
	return nil
}

func writeUpdateJournalAt(directoryFD int, transaction store.AppUpdateTransaction, phase string, create bool) error {
	if !create {
		existingFD, err := unix.Openat(directoryFD, "journal.json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("open existing update journal before replacement: %w", err)
		}
		var existingStat unix.Stat_t
		statErr := unix.Fstat(existingFD, &existingStat)
		closeErr := unix.Close(existingFD)
		if statErr != nil || closeErr != nil {
			return fmt.Errorf("inspect existing update journal: %w", errors.Join(statErr, closeErr))
		}
		if existingStat.Mode&unix.S_IFMT != unix.S_IFREG || existingStat.Uid != 0 || existingStat.Mode&0o077 != 0 {
			return errors.New("existing update journal is not a private root-owned regular file")
		}
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Errorf("generate update journal temporary name: %w", err)
	}
	journal := UpdateJournal{SchemaVersion: updateJournalSchema, Transaction: transaction, Phase: phase, UpdatedAt: time.Now().UTC()}
	journal.Transaction.Phase = phase
	data, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return fmt.Errorf("encode update journal: %w", err)
	}
	if len(data) > manifest.MaxManifestBytes*3 {
		return errors.New("update journal exceeds its size limit")
	}
	temporaryName := ".journal-" + hex.EncodeToString(random[:])
	fileFD, err := unix.Openat(directoryFD, temporaryName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create private update journal temporary file: %w", err)
	}
	file := os.NewFile(uintptr(fileFD), temporaryName)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = unix.Unlinkat(directoryFD, temporaryName, 0)
		return fmt.Errorf("write update journal: %w", errors.Join(writeErr, syncErr, closeErr))
	}
	if create {
		err = unix.Renameat2(directoryFD, temporaryName, directoryFD, "journal.json", unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat(directoryFD, temporaryName, directoryFD, "journal.json")
	}
	if err != nil {
		_ = unix.Unlinkat(directoryFD, temporaryName, 0)
		return fmt.Errorf("publish update journal: %w", err)
	}
	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync update journal directory: %w", err)
	}
	return nil
}
