//go:build linux

package appbackup

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
)

const (
	DefaultAppBackupJournalDir = "/var/lib/homeos-app-backup/api-requests"
	maxAppBackupJournalBytes   = 4096
)

type AppBackupAPI struct {
	Manager    Manager
	BackupRoot string
	JournalDir string
}

type APIBackupResult struct {
	BackupID     string `json:"backupId"`
	SigningKeyID string `json:"signingKeyId"`
}

type APIJournalResult struct {
	State  string           `json:"state"`
	Result *APIBackupResult `json:"result,omitempty"`
}

type apiBackupJournal struct {
	Version      int    `json:"version"`
	JobID        string `json:"jobId"`
	AppID        string `json:"appId"`
	AppDigest    string `json:"appDigest"`
	State        string `json:"state"`
	BackupID     string `json:"backupId,omitempty"`
	SigningKeyID string `json:"signingKeyId,omitempty"`
}

func (a AppBackupAPI) CreateAppBackup(ctx context.Context, requested manifest.Manifest, jobID string) (APIBackupResult, error) {
	if !validJobID(jobID) || a.Manager.Apps == nil || a.BackupRoot == "" || a.JournalDir == "" {
		return APIBackupResult{}, errors.New("app backup API configuration or request is invalid")
	}
	stored, err := a.Manager.Apps.GetApp(ctx, requested.AppID)
	if err != nil || stored.ID != requested.AppID || stored.State != "stopped" {
		return APIBackupResult{}, errors.New("app must be installed and marked stopped")
	}
	storedManifest, err := manifest.Parse(stored.Manifest)
	if err != nil {
		return APIBackupResult{}, errors.New("stored app manifest is invalid")
	}
	storedDigest, err := storedManifest.Digest()
	requestDigest, requestErr := requested.Digest()
	if err != nil || requestErr != nil || storedDigest != stored.Digest || storedDigest != requestDigest {
		return APIBackupResult{}, errors.New("requested app manifest does not match the installed app")
	}
	if len(a.Manager.SigningKey) == 0 {
		return APIBackupResult{}, errors.New("signed backups are not configured")
	}
	journalFD, err := openJournalDirectory(a.JournalDir)
	if err != nil {
		return APIBackupResult{}, err
	}
	defer unix.Close(journalFD)
	journal, err := readAPIJournal(journalFD, jobID)
	if errors.Is(err, os.ErrNotExist) {
		journal = apiBackupJournal{Version: 1, JobID: jobID, AppID: requested.AppID, AppDigest: requestDigest, State: "reserved"}
		if err := writeAPIJournal(journalFD, journal, true); err != nil {
			return APIBackupResult{}, err
		}
	} else if err != nil {
		return APIBackupResult{}, err
	} else if journal.JobID != jobID || journal.AppID != requested.AppID || journal.AppDigest != requestDigest {
		return APIBackupResult{}, errors.New("backup job ID is already bound to different app metadata")
	}
	if journal.State == "complete" {
		if !publishedArchiveHealthy(a.BackupRoot, jobID) {
			journal.State = "needs-reconciliation"
			_ = writeAPIJournal(journalFD, journal, false)
			return APIBackupResult{}, errors.New("backup publication needs reconciliation")
		}
		return APIBackupResult{BackupID: journal.BackupID, SigningKeyID: journal.SigningKeyID}, nil
	}
	if journal.State != "reserved" {
		return APIBackupResult{}, errors.New("backup publication needs reconciliation")
	}
	if archiveExists(a.BackupRoot, jobID) {
		journal.State = "needs-reconciliation"
		_ = writeAPIJournal(journalFD, journal, false)
		return APIBackupResult{}, errors.New("backup publication needs reconciliation")
	}
	manager := a.Manager
	manager.AllowHomeOSActive = true
	manager.RequestBackupID = jobID
	_, createErr := manager.Create(ctx, requested.AppID, a.BackupRoot)
	if createErr != nil {
		if archiveExists(a.BackupRoot, jobID) {
			journal.State = "needs-reconciliation"
			_ = writeAPIJournal(journalFD, journal, false)
		}
		return APIBackupResult{}, createErr
	}
	result := APIBackupResult{BackupID: jobID, SigningKeyID: SigningKeyID(manager.SigningKey.Public().(ed25519.PublicKey))}
	journal.State, journal.BackupID, journal.SigningKeyID = "complete", result.BackupID, result.SigningKeyID
	if err := writeAPIJournal(journalFD, journal, false); err != nil {
		return APIBackupResult{}, fmt.Errorf("backup was published but its journal could not be committed: %w", err)
	}
	return result, nil
}

func (a AppBackupAPI) ReadAppBackupJournal(_ context.Context, requested manifest.Manifest, jobID string) (APIJournalResult, error) {
	if !validJobID(jobID) || a.JournalDir == "" {
		return APIJournalResult{}, errors.New("app backup journal request is invalid")
	}
	fd, err := openJournalDirectory(a.JournalDir)
	if err != nil {
		return APIJournalResult{}, err
	}
	defer unix.Close(fd)
	journal, err := readAPIJournal(fd, jobID)
	if err != nil {
		return APIJournalResult{}, err
	}
	digest, err := requested.Digest()
	if err != nil || journal.AppID != requested.AppID || journal.AppDigest != digest {
		return APIJournalResult{}, errors.New("backup journal does not match the requested app")
	}
	if journal.State == "reserved" && archiveExists(a.BackupRoot, jobID) || journal.State == "complete" && !publishedArchiveHealthy(a.BackupRoot, jobID) {
		journal.State = "needs-reconciliation"
	}
	result := APIJournalResult{State: journal.State}
	if journal.State == "complete" {
		result.Result = &APIBackupResult{BackupID: journal.BackupID, SigningKeyID: journal.SigningKeyID}
	}
	return result, nil
}

func validJobID(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16 && strings.ToLower(value) == value
}

func openJournalDirectory(path string) (int, error) {
	fd, err := OpenProtectedDirectory(path)
	if err != nil {
		return -1, errors.New("app backup journal directory is unavailable or unprotected")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 {
		_ = unix.Close(fd)
		return -1, errors.New("app backup journal directory must be root-owned mode 0700")
	}
	return fd, nil
}

func readAPIJournal(dirFD int, jobID string) (apiBackupJournal, error) {
	name := jobID + ".json"
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return apiBackupJournal{}, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size > maxAppBackupJournalBytes {
		return apiBackupJournal{}, errors.New("app backup journal file is unprotected or invalid")
	}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var journal apiBackupJournal
	if err := decoder.Decode(&journal); err != nil || decoder.Decode(new(any)) != io.EOF || journal.Version != 1 || journal.JobID != jobID ||
		(journal.State != "reserved" && journal.State != "complete" && journal.State != "needs-reconciliation") ||
		(journal.State == "complete" && (journal.BackupID != jobID || !signingKeyIDPattern.MatchString(journal.SigningKeyID))) ||
		(journal.State != "complete" && (journal.BackupID != "" || journal.SigningKeyID != "")) {
		return apiBackupJournal{}, errors.New("app backup journal file is invalid")
	}
	return journal, nil
}

func writeAPIJournal(dirFD int, journal apiBackupJournal, create bool) error {
	data, err := json.Marshal(journal)
	if err != nil || len(data) > maxAppBackupJournalBytes {
		return errors.New("app backup journal entry is invalid")
	}
	token, err := randomToken(8)
	if err != nil {
		return err
	}
	temporary := "." + journal.JobID + "." + token + ".tmp"
	fd, err := unix.Openat(dirFD, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), temporary)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = unix.Unlinkat(dirFD, temporary, 0)
		return err
	}
	name := journal.JobID + ".json"
	if create {
		err = unix.Renameat2(dirFD, temporary, dirFD, name, unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat(dirFD, temporary, dirFD, name)
	}
	if err != nil {
		_ = unix.Unlinkat(dirFD, temporary, 0)
		return err
	}
	return unix.Fsync(dirFD)
}

func archiveExists(root, jobID string) bool {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return false
	}
	fd, err := OpenDirectory(root)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	err = unix.Fstatat(fd, "homeos-api-"+jobID, &stat, unix.AT_SYMLINK_NOFOLLOW)
	return err == nil
}

func publishedArchiveHealthy(root, jobID string) bool {
	if !archiveExists(root, jobID) {
		return false
	}
	fd, err := OpenDirectory(filepath.Join(root, "homeos-api-"+jobID))
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var dirStat unix.Stat_t
	if err := unix.Fstat(fd, &dirStat); err != nil || dirStat.Mode&unix.S_IFMT != unix.S_IFDIR || dirStat.Uid != 0 || dirStat.Mode&0o7777 != 0o700 {
		return false
	}
	duplicate, err := unix.Dup(fd)
	if err != nil {
		return false
	}
	listing := os.NewFile(uintptr(duplicate), "app-backup")
	entries, readErr := listing.ReadDir(131)
	closeErr := listing.Close()
	if readErr != nil || closeErr != nil || len(entries) < 3 || len(entries) > 130 {
		return false
	}
	seenManifest, seenSignature, volumeCount := false, false, 0
	for _, entry := range entries {
		name := entry.Name()
		stat, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return false
		}
		var fileStat unix.Stat_t
		statErr := unix.Fstat(stat, &fileStat)
		_ = unix.Close(stat)
		if statErr != nil || fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Uid != 0 || fileStat.Mode&0o7777 != 0o600 || fileStat.Nlink != 1 || fileStat.Size <= 0 {
			return false
		}
		switch {
		case name == "backup.json.age":
			seenManifest = true
		case name == "backup.sig":
			seenSignature = true
		case strings.HasPrefix(name, "volume-") && strings.HasSuffix(name, ".tar.age"):
			volumeCount++
		default:
			return false
		}
	}
	return seenManifest && seenSignature && volumeCount > 0
}
