//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"homeos/internal/appbackup"
	"homeos/internal/config"

	"golang.org/x/sys/unix"
)

const (
	liveDBName       = "homeos.db"
	liveJournalName  = ".homeos-db-live-restore.json"
	liveStagePrefix  = ".homeos-db-live-stage-"
	liveBackupPrefix = ".homeos-db-live-rollback-"
	liveSystemctl    = "/usr/bin/systemctl"
)

var liveTransactionName = regexp.MustCompile(`^[0-9a-f]{24}$`)

type liveRestoreUnits interface {
	ActiveState(context.Context, string) (string, error)
	RuntimeMasked(context.Context, string) (bool, error)
	MaskRuntime(context.Context, string) error
	UnmaskRuntime(context.Context, string) error
}

type systemdLiveRestoreUnits struct{ binary string }

func (s systemdLiveRestoreUnits) command() string {
	if s.binary != "" {
		return s.binary
	}
	return liveSystemctl
}

func (s systemdLiveRestoreUnits) run(ctx context.Context, args ...string) (string, error) {
	command := exec.CommandContext(ctx, s.command(), args...)
	output, err := command.Output()
	if err != nil {
		return "", errors.New("could not inspect or update a HomeOS systemd unit")
	}
	return strings.TrimSpace(string(output)), nil
}

func (s systemdLiveRestoreUnits) ActiveState(ctx context.Context, unit string) (string, error) {
	if !liveRestoreUnit(unit) {
		return "", errors.New("unsupported HomeOS unit")
	}
	return s.run(ctx, "show", "--property=ActiveState", "--value", unit)
}

func (s systemdLiveRestoreUnits) RuntimeMasked(ctx context.Context, unit string) (bool, error) {
	if !liveRestoreUnit(unit) {
		return false, errors.New("unsupported HomeOS unit")
	}
	state, err := s.run(ctx, "show", "--property=UnitFileState", "--value", unit)
	if err != nil {
		return false, err
	}
	return state == "masked-runtime", nil
}

func (s systemdLiveRestoreUnits) MaskRuntime(ctx context.Context, unit string) error {
	if !liveRestoreUnit(unit) {
		return errors.New("unsupported HomeOS unit")
	}
	_, err := s.run(ctx, "mask", "--runtime", unit)
	return err
}

func (s systemdLiveRestoreUnits) UnmaskRuntime(ctx context.Context, unit string) error {
	if !liveRestoreUnit(unit) {
		return errors.New("unsupported HomeOS unit")
	}
	_, err := s.run(ctx, "unmask", "--runtime", unit)
	return err
}

func liveRestoreUnit(unit string) bool {
	return unit == "homeos.service" || unit == "homeos-host.service"
}

var liveRestoreUnitNames = []string{"homeos.service", "homeos-host.service"}

type liveRestorePhase string

const (
	livePhaseMasking   liveRestorePhase = "masking"
	livePhaseStaging   liveRestorePhase = "staging"
	livePhasePrepared  liveRestorePhase = "prepared"
	livePhaseExchanged liveRestorePhase = "exchanged"
	livePhaseCommitted liveRestorePhase = "committed"
	livePhaseRolling   liveRestorePhase = "rolling-back"
	livePhaseRolled    liveRestorePhase = "rolled-back"
	livePhaseAccepting liveRestorePhase = "accepting"
)

type liveFileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   uint32 `json:"mode"`
}

type liveRestoreJournal struct {
	Version       int               `json:"version"`
	TransactionID string            `json:"transactionId"`
	Phase         liveRestorePhase  `json:"phase"`
	StageName     string            `json:"stageName"`
	BackupName    string            `json:"backupName"`
	OldLive       *liveFileIdentity `json:"oldLive,omitempty"`
	NewLive       *liveFileIdentity `json:"newLive,omitempty"`
	OldBackup     *liveFileIdentity `json:"oldBackup,omitempty"`
	AcceptedLive  *liveFileIdentity `json:"acceptedLive,omitempty"`
	MaskHeld      bool              `json:"maskHeld"`
}

type liveRestoreConfig struct {
	stateDir    string
	lockPath    string
	trustDir    string
	expectedUID uint32
	expectedGID uint32
	units       liveRestoreUnits
	fault       func(string) error // fixture-only interruption injection
}

type liveModeOptions struct {
	Mode, Bundle, Identity, Output, OutputDir, Database, Recipient, SigningKey, TrustDir string
	Confirm                                                                              bool
}

func validateLiveModeOptions(options liveModeOptions) error {
	defaultDatabase := filepath.Join(config.DefaultStateDir, liveDBName)
	if options.Database != defaultDatabase || options.Recipient != "/etc/homeos/backup-recipients.txt" ||
		options.SigningKey != appbackup.DefaultSigningKeyPath || options.TrustDir != appbackup.DefaultSigningKeysDir {
		return errors.New("live database modes use fixed HomeOS paths and trust configuration")
	}
	switch options.Mode {
	case "restore-live":
		if options.Bundle == "" || options.Identity == "" || !options.Confirm || options.Output != "" || options.OutputDir != "" {
			return errors.New("restore-live requires --verify, --identity-file, and --confirm-live-database; its target is fixed")
		}
	case "recover-live":
		if options.Bundle != "" || options.Identity != "" || options.Output != "" || options.OutputDir != "" || options.Confirm {
			return errors.New("recover-live accepts no backup, output, or confirmation options")
		}
	case "rollback-live", "accept-live":
		if options.Bundle != "" || options.Identity != "" || options.Output != "" || options.OutputDir != "" || !options.Confirm {
			return fmt.Errorf("%s requires only --confirm-live-database", options.Mode)
		}
	default:
		return errors.New("unknown live database operation")
	}
	return nil
}

func productionLiveRestoreConfig() (liveRestoreConfig, error) {
	serviceUser, err := user.Lookup("homeos")
	if err != nil {
		return liveRestoreConfig{}, errors.New("HomeOS service account is unavailable")
	}
	serviceUID, err := strconv.ParseUint(serviceUser.Uid, 10, 32)
	if err != nil || serviceUID == 0 {
		return liveRestoreConfig{}, errors.New("HomeOS service account identity is invalid")
	}
	backupGroup, err := user.LookupGroup("homeos-backup-read")
	if err != nil {
		return liveRestoreConfig{}, errors.New("HomeOS backup-read group is unavailable")
	}
	backupGID, err := strconv.ParseUint(backupGroup.Gid, 10, 32)
	if err != nil || backupGID == 0 {
		return liveRestoreConfig{}, errors.New("HomeOS backup-read group identity is invalid")
	}
	return liveRestoreConfig{stateDir: config.DefaultStateDir, lockPath: appbackup.DefaultMaintenanceLockPath,
		trustDir: appbackup.DefaultSigningKeysDir, expectedUID: uint32(serviceUID), expectedGID: uint32(backupGID),
		units: systemdLiveRestoreUnits{}}, nil
}

func acquireLiveMaintenanceLock(cfg liveRestoreConfig) (func(), error) {
	if cfg.lockPath == "" || !filepath.IsAbs(cfg.lockPath) || filepath.Clean(cfg.lockPath) != cfg.lockPath {
		return nil, errors.New("HomeOS maintenance lock path is invalid")
	}
	return appbackup.AcquireMaintenanceLock(cfg.lockPath)
}

func liveNames(id string) (string, string, error) {
	if !liveTransactionName.MatchString(id) {
		return "", "", errors.New("live database transaction ID is invalid")
	}
	return liveStagePrefix + id + ".db", liveBackupPrefix + id + ".db", nil
}

func newLiveTransactionID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func restoreLiveDatabase(ctx context.Context, bundlePath, identityPath string, cfg liveRestoreConfig) error {
	if os.Geteuid() != 0 {
		return errors.New("live database restore requires root")
	}
	if cfg.stateDir == "" || !filepath.IsAbs(cfg.stateDir) || filepath.Clean(cfg.stateDir) != cfg.stateDir || cfg.units == nil || cfg.lockPath == "" {
		return errors.New("live database restore configuration is invalid")
	}
	if err := validateAbsolutePath("backup bundle", bundlePath); err != nil {
		return err
	}
	if err := validateAbsolutePath("backup identity", identityPath); err != nil {
		return err
	}
	unlock, err := acquireLiveMaintenanceLock(cfg)
	if err != nil {
		return fmt.Errorf("acquire HomeOS maintenance lock: %w", err)
	}
	defer unlock()
	dirFD, err := openLiveStateDirectory(cfg.stateDir, cfg.expectedUID, cfg.expectedGID)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	if err := requireLiveStatePathIdentity(cfg.stateDir, dirFD); err != nil {
		return err
	}
	if err := requireUnitsInactive(ctx, cfg.units); err != nil {
		return err
	}
	if err := requireUnitsNotRuntimeMasked(ctx, cfg.units); err != nil {
		return err
	}
	if err := ensureLiveSidecarsAbsent(dirFD); err != nil {
		return err
	}
	if err := ensureAbsentAt(dirFD, liveJournalName); err != nil {
		return errors.New("recover or accept the previous live database transaction first")
	}
	liveFD, liveStat, err := openLiveDatabase(dirFD, cfg.expectedUID, cfg.expectedGID)
	if err != nil {
		return err
	}
	oldLive, hashErr := identityForFD(liveFD, liveStat)
	closeErr := unix.Close(liveFD)
	if hashErr != nil || closeErr != nil {
		return errors.Join(errors.New("inspect current HomeOS database"), hashErr, closeErr)
	}
	trustDir := cfg.trustDir
	if trustDir == "" {
		trustDir = appbackup.DefaultSigningKeysDir
	}
	if err := verifyEncryptedDatabaseBackupToTemp(ctx, bundlePath, identityPath, trustDir); err != nil {
		return fmt.Errorf("verify encrypted database backup before changing HomeOS state: %w", err)
	}
	id, err := newLiveTransactionID()
	if err != nil {
		return err
	}
	stageName, backupName, _ := liveNames(id)
	journal := liveRestoreJournal{Version: 1, TransactionID: id, Phase: livePhaseMasking, StageName: stageName, BackupName: backupName, OldLive: &oldLive}
	if err := writeLiveJournal(dirFD, journal); err != nil {
		return fmt.Errorf("record restore transaction before masking services: %w", err)
	}
	journal.MaskHeld = true
	if err := writeLiveJournal(dirFD, journal); err != nil {
		return fmt.Errorf("record runtime-mask ownership: %w", err)
	}
	if err := maskLiveUnits(ctx, cfg.units); err != nil {
		return err
	}
	if err := faultAt(cfg, "runtime-masked"); err != nil {
		return err
	}
	if err := requireUnitsInactive(ctx, cfg.units); err != nil {
		return err
	}
	if err := ensureLiveSidecarsAbsent(dirFD); err != nil {
		return err
	}
	oldBackup, err := createLiveRollbackSnapshot(ctx, filepath.Join(cfg.stateDir, liveDBName), backupName, dirFD)
	if err != nil {
		return fmt.Errorf("create durable pre-restore snapshot: %w", err)
	}
	journal.Phase = livePhaseStaging
	journal.OldBackup = &oldBackup
	if err := writeLiveJournal(dirFD, journal); err != nil {
		return err
	}
	if err := faultAt(cfg, "rollback-snapshot-synced"); err != nil {
		return err
	}
	newLive, err := stageVerifiedDatabase(ctx, bundlePath, identityPath, trustDir, dirFD, stageName, liveStat)
	if err != nil {
		return err
	}
	journal.NewLive = &newLive
	journal.Phase = livePhasePrepared
	if err := writeLiveJournal(dirFD, journal); err != nil {
		return err
	}
	if err := faultAt(cfg, "prepared"); err != nil {
		return err
	}
	if err := requireLiveIdentity(dirFD, *journal.OldLive); err != nil {
		return fmt.Errorf("live database changed after the recovery snapshot was recorded: %w", err)
	}
	if err := requireLiveStatePathIdentity(cfg.stateDir, dirFD); err != nil {
		return fmt.Errorf("HomeOS state directory path changed before the database exchange: %w", err)
	}
	if err := unix.Renameat2(dirFD, stageName, dirFD, liveDBName, unix.RENAME_EXCHANGE); err != nil {
		return fmt.Errorf("atomically exchange the live database: %w", err)
	}
	if err := faultAt(cfg, "exchanged"); err != nil {
		return err
	}
	if err := unix.Fsync(dirFD); err != nil {
		return err
	}
	journal.Phase = livePhaseExchanged
	if err := writeLiveJournal(dirFD, journal); err != nil {
		return err
	}
	if err := faultAt(cfg, "exchange-durable"); err != nil {
		return err
	}
	if err := verifyLiveExchange(dirFD, journal); err != nil {
		return err
	}
	journal.Phase = livePhaseCommitted
	if err := writeLiveJournal(dirFD, journal); err != nil {
		return err
	}
	if err := faultAt(cfg, "committed"); err != nil {
		return err
	}
	if err := removeIdentityAt(dirFD, stageName, oldLive); err != nil {
		return err
	}
	if err := unix.Fsync(dirFD); err != nil {
		return err
	}
	if err := unmaskLiveUnits(ctx, cfg.units); err != nil {
		return err
	}
	journal.MaskHeld = false
	return writeLiveJournal(dirFD, journal)
}

func requireLiveStatePathIdentity(path string, dirFD int) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("HomeOS state directory path is invalid")
	}
	var descriptorStat, pathStat unix.Stat_t
	if err := unix.Fstat(dirFD, &descriptorStat); err != nil {
		return err
	}
	if err := unix.Lstat(path, &pathStat); err != nil {
		return errors.New("HomeOS state directory path no longer resolves to the opened directory")
	}
	if pathStat.Mode&unix.S_IFMT != unix.S_IFDIR || pathStat.Dev != descriptorStat.Dev || pathStat.Ino != descriptorStat.Ino ||
		pathStat.Uid != descriptorStat.Uid || pathStat.Gid != descriptorStat.Gid || pathStat.Mode&0o7777 != descriptorStat.Mode&0o7777 {
		return errors.New("HomeOS state directory path no longer identifies the opened protected directory")
	}
	return nil
}

func requireLiveIdentity(dirFD int, expected liveFileIdentity) error {
	current, err := identityAt(dirFD, liveDBName)
	if err != nil {
		return err
	}
	if current != expected {
		return errors.New("live database identity no longer matches the pre-restore snapshot")
	}
	return nil
}

func openLiveStateDirectory(path string, expectedUID, expectedGID uint32) (int, error) {
	file, stat, err := openDirectory(path)
	if err != nil {
		return -1, errors.New("HomeOS state directory is unavailable or unsafe")
	}
	if stat.Mode&0o7777 != 0o2750 || stat.Uid != expectedUID || stat.Gid != expectedGID {
		file.Close()
		return -1, errors.New("HomeOS state directory must have protected mode 02750 service ownership")
	}
	fd, err := unix.Dup(int(file.Fd()))
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		if err != nil {
			return -1, err
		}
		return -1, closeErr
	}
	unix.CloseOnExec(fd)
	return fd, nil
}

func openLiveDatabase(dirFD int, expectedUID, expectedGID uint32) (int, unix.Stat_t, error) {
	fd, err := unix.Openat(dirFD, liveDBName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("open live database without following links: %w", err)
	}
	var stat, dir unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}
	if err := unix.Fstat(dirFD, &dir); err != nil {
		unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}
	if dir.Uid != expectedUID || dir.Gid != expectedGID || stat.Uid != expectedUID || stat.Gid != expectedGID ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o7777 != 0o640 || stat.Nlink != 1 || validateSourceDatabaseFile(dir, stat) != nil {
		unix.Close(fd)
		return -1, unix.Stat_t{}, errors.New("live database owner, group, mode or link count is unsafe")
	}
	return fd, stat, nil
}

func ensureLiveSidecarsAbsent(dirFD int) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		fd, err := unix.Openat(dirFD, liveDBName+suffix, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err == nil {
			unix.Close(fd)
			return fmt.Errorf("SQLite sidecar %s exists; resolve it before live restore", suffix)
		}
		if !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("inspect SQLite sidecar %s: %w", suffix, err)
		}
	}
	return nil
}

func requireUnitsInactive(ctx context.Context, units liveRestoreUnits) error {
	for _, unit := range liveRestoreUnitNames {
		state, err := units.ActiveState(ctx, unit)
		if err != nil || state != "inactive" {
			return fmt.Errorf("HomeOS unit %s must already be inactive", unit)
		}
	}
	return nil
}

func requireUnitsNotRuntimeMasked(ctx context.Context, units liveRestoreUnits) error {
	for _, unit := range liveRestoreUnitNames {
		masked, err := units.RuntimeMasked(ctx, unit)
		if err != nil || masked {
			return fmt.Errorf("HomeOS unit %s is already runtime-masked or its state is unknown", unit)
		}
	}
	return nil
}

func maskLiveUnits(ctx context.Context, units liveRestoreUnits) error {
	for _, unit := range liveRestoreUnitNames {
		if err := units.MaskRuntime(ctx, unit); err != nil {
			return fmt.Errorf("runtime-mask HomeOS unit %s: %w", unit, err)
		}
	}
	return nil
}

func unmaskLiveUnits(ctx context.Context, units liveRestoreUnits) error {
	for _, unit := range liveRestoreUnitNames {
		if err := units.UnmaskRuntime(ctx, unit); err != nil {
			return fmt.Errorf("remove transaction runtime mask from HomeOS unit %s: %w", unit, err)
		}
	}
	return nil
}

func identityAt(dirFD int, name string) (liveFileIdentity, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return liveFileIdentity{}, err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return liveFileIdentity{}, err
	}
	return identityForFD(fd, stat)
}

func createLiveRollbackSnapshot(ctx context.Context, livePath, backupName string, stateFD int) (liveFileIdentity, error) {
	tempDir, err := os.MkdirTemp("/run", "homeos-db-live-rollback-")
	if err != nil {
		return liveFileIdentity{}, err
	}
	defer os.RemoveAll(tempDir)
	if err := os.Chmod(tempDir, 0o700); err != nil {
		return liveFileIdentity{}, err
	}
	snapshotPath := filepath.Join(tempDir, "snapshot.db")
	if err := backup(ctx, livePath, snapshotPath); err != nil {
		return liveFileIdentity{}, err
	}
	snapshotFD, err := unix.Open(snapshotPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return liveFileIdentity{}, err
	}
	snapshot := os.NewFile(uintptr(snapshotFD), snapshotPath)
	defer snapshot.Close()
	var before unix.Stat_t
	if err := unix.Fstat(snapshotFD, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&0o7777 != 0o600 {
		return liveFileIdentity{}, errors.New("temporary rollback snapshot is not a private root-owned regular file")
	}
	targetFD, err := unix.Openat(stateFD, backupName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return liveFileIdentity{}, err
	}
	target := os.NewFile(uintptr(targetFD), backupName)
	if _, err := io.Copy(target, snapshot); err != nil {
		_ = target.Close()
		_ = unix.Unlinkat(stateFD, backupName, 0)
		return liveFileIdentity{}, err
	}
	if err := target.Sync(); err != nil {
		_ = target.Close()
		_ = unix.Unlinkat(stateFD, backupName, 0)
		return liveFileIdentity{}, err
	}
	if err := target.Close(); err != nil {
		_ = unix.Unlinkat(stateFD, backupName, 0)
		return liveFileIdentity{}, err
	}
	var after unix.Stat_t
	if err := unix.Fstat(snapshotFD, &after); err != nil || !sameDatabaseFile(&before, &after) {
		_ = unix.Unlinkat(stateFD, backupName, 0)
		return liveFileIdentity{}, errors.New("temporary rollback snapshot changed while copying")
	}
	if err := unix.Fsync(stateFD); err != nil {
		return liveFileIdentity{}, err
	}
	identity, err := identityAt(stateFD, backupName)
	if err != nil || identity.UID != 0 || identity.Mode != 0o600 {
		return liveFileIdentity{}, errors.Join(errors.New("published rollback snapshot failed its private-file check"), err)
	}
	if err := verifyDatabaseNamed(ctx, stateFD, backupName); err != nil {
		return liveFileIdentity{}, err
	}
	return identity, nil
}

func identityForFD(fd int, before unix.Stat_t) (liveFileIdentity, error) {
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Size < 1 || before.Size > maxDatabaseBackupPlainBytes {
		return liveFileIdentity{}, errors.New("database file identity is invalid")
	}
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		return liveFileIdentity{}, err
	}
	hash := sha256.New()
	buffer := make([]byte, 64<<10)
	for offset := int64(0); offset < before.Size; {
		want := int64(len(buffer))
		if remaining := before.Size - offset; remaining < want {
			want = remaining
		}
		count, err := unix.Pread(fd, buffer[:want], offset)
		if err != nil || count == 0 {
			return liveFileIdentity{}, errors.Join(errors.New("read database while hashing its identity"), err)
		}
		_, _ = hash.Write(buffer[:count])
		offset += int64(count)
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !sameDatabaseFile(&before, &after) {
		return liveFileIdentity{}, errors.New("database file changed while hashing")
	}
	return liveFileIdentity{Device: uint64(before.Dev), Inode: before.Ino, Size: before.Size,
		SHA256: hex.EncodeToString(hash.Sum(nil)), UID: before.Uid, GID: before.Gid, Mode: before.Mode & 0o7777}, nil
}

func stageVerifiedDatabase(ctx context.Context, bundlePath, identityPath, trustDir string, dirFD int, stageName string, oldStat unix.Stat_t) (_ liveFileIdentity, returnErr error) {
	verifyDir, err := os.MkdirTemp("/run", "homeos-db-live-verify-")
	if err != nil {
		return liveFileIdentity{}, err
	}
	defer func() {
		if err := os.RemoveAll(verifyDir); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove private decrypted database: %w", err))
		}
	}()
	if err := os.Chmod(verifyDir, 0o700); err != nil {
		return liveFileIdentity{}, err
	}
	verifyFD, err := appbackup.OpenProtectedDirectory(verifyDir)
	if err != nil {
		return liveFileIdentity{}, errors.New("private verification directory is unsafe")
	}
	defer unix.Close(verifyFD)
	if _, err := verifyEncryptedDatabaseBackup(ctx, bundlePath, identityPath, trustDir, verifyFD); err != nil {
		return liveFileIdentity{}, err
	}
	sourceFD, err := unix.Openat(verifyFD, "snapshot.db", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return liveFileIdentity{}, err
	}
	source := os.NewFile(uintptr(sourceFD), "verified-snapshot")
	defer source.Close()
	var sourceStat unix.Stat_t
	if err := unix.Fstat(sourceFD, &sourceStat); err != nil || sourceStat.Mode&unix.S_IFMT != unix.S_IFREG || sourceStat.Uid != 0 || sourceStat.Mode&0o7777 != 0o600 {
		return liveFileIdentity{}, errors.New("verified database snapshot is unsafe")
	}
	stageFD, err := unix.Openat(dirFD, stageName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return liveFileIdentity{}, fmt.Errorf("create exclusive live database staging file: %w", err)
	}
	stage := os.NewFile(uintptr(stageFD), stageName)
	cleanup := func() { _ = stage.Close(); _ = unix.Unlinkat(dirFD, stageName, 0); _ = unix.Fsync(dirFD) }
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return liveFileIdentity{}, err
	}
	if _, err := io.Copy(stage, source); err != nil {
		cleanup()
		return liveFileIdentity{}, err
	}
	if err := unix.Fchown(stageFD, int(oldStat.Uid), int(oldStat.Gid)); err != nil {
		cleanup()
		return liveFileIdentity{}, err
	}
	if err := unix.Fchmod(stageFD, oldStat.Mode&0o7777); err != nil {
		cleanup()
		return liveFileIdentity{}, err
	}
	if err := stage.Sync(); err != nil {
		cleanup()
		return liveFileIdentity{}, err
	}
	if err := stage.Close(); err != nil {
		_ = unix.Unlinkat(dirFD, stageName, 0)
		return liveFileIdentity{}, err
	}
	if err := verifyDatabaseNamed(ctx, dirFD, stageName); err != nil {
		_ = unix.Unlinkat(dirFD, stageName, 0)
		return liveFileIdentity{}, fmt.Errorf("staged database failed SQLite integrity check: %w", err)
	}
	return identityAt(dirFD, stageName)
}

func verifyDatabaseNamed(ctx context.Context, dirFD int, name string) error {
	database, err := sql.Open("sqlite", sqliteURI(procPath(dirFD, name)))
	if err != nil {
		return err
	}
	defer database.Close()
	rows, err := database.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil || result != "ok" {
			return errors.New("SQLite integrity check failed")
		}
		count++
	}
	if err := rows.Err(); err != nil || count != 1 {
		return errors.New("SQLite integrity check returned an invalid result")
	}
	return nil
}

func writeLiveJournal(dirFD int, journal liveRestoreJournal) error {
	if err := validateLiveJournal(journal); err != nil {
		return err
	}
	data, err := json.Marshal(journal)
	if err != nil || len(data) > 16<<10 {
		return errors.New("live database journal is too large")
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := liveJournalName + ".tmp-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(dirFD, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), temp)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = unix.Unlinkat(dirFD, temp, 0)
		return errors.Join(writeErr, syncErr, closeErr)
	}
	if err := unix.Renameat(dirFD, temp, dirFD, liveJournalName); err != nil {
		_ = unix.Unlinkat(dirFD, temp, 0)
		return err
	}
	return unix.Fsync(dirFD)
}

func validateLiveJournal(j liveRestoreJournal) error {
	if j.Version != 1 || !liveTransactionName.MatchString(j.TransactionID) {
		return errors.New("live database journal header is invalid")
	}
	stage, backup, _ := liveNames(j.TransactionID)
	if j.StageName != stage || j.BackupName != backup {
		return errors.New("live database journal names are invalid")
	}
	switch j.Phase {
	case livePhaseMasking:
		if j.OldLive == nil || j.OldBackup != nil || j.NewLive != nil {
			return errors.New("masking journal fields are invalid")
		}
	case livePhaseStaging:
		if j.OldLive == nil || j.OldBackup == nil || j.NewLive != nil {
			return errors.New("staging journal fields are invalid")
		}
	case livePhasePrepared, livePhaseExchanged, livePhaseCommitted, livePhaseRolling, livePhaseRolled, livePhaseAccepting:
		if j.OldLive == nil || j.OldBackup == nil || j.NewLive == nil {
			return errors.New("database transaction identities are missing")
		}
	default:
		return errors.New("live database journal phase is invalid")
	}
	switch j.Phase {
	case livePhaseStaging, livePhasePrepared, livePhaseExchanged, livePhaseRolling, livePhaseAccepting:
		if !j.MaskHeld {
			return errors.New("database-mutating journal phase must retain runtime-mask ownership")
		}
	}
	for _, identity := range []*liveFileIdentity{j.OldLive, j.NewLive, j.OldBackup, j.AcceptedLive} {
		if identity == nil {
			continue
		}
		if identity.Device == 0 || identity.Inode == 0 || identity.Size < 1 || identity.Size > maxDatabaseBackupPlainBytes ||
			!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(identity.SHA256) || identity.Mode&^uint32(0o7777) != 0 {
			return errors.New("live database journal identity is invalid")
		}
	}
	if j.Phase == livePhaseAccepting && j.AcceptedLive == nil {
		return errors.New("accept journal is missing the accepted database identity")
	}
	return nil
}

func readLiveJournal(dirFD int) (liveRestoreJournal, error) {
	fd, err := unix.Openat(dirFD, liveJournalName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return liveRestoreJournal{}, err
	}
	file := os.NewFile(uintptr(fd), liveJournalName)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 || stat.Size < 2 || stat.Size > 16<<10 {
		return liveRestoreJournal{}, errors.New("live database journal is unsafe")
	}
	data, err := io.ReadAll(io.LimitReader(file, (16<<10)+1))
	if err != nil || int64(len(data)) != stat.Size || len(data) > 16<<10 {
		return liveRestoreJournal{}, errors.New("live database journal size is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var journal liveRestoreJournal
	if err := decoder.Decode(&journal); err != nil || decoder.Decode(new(any)) != io.EOF {
		return liveRestoreJournal{}, errors.New("live database journal encoding is invalid")
	}
	if err := validateLiveJournal(journal); err != nil {
		return liveRestoreJournal{}, err
	}
	return journal, nil
}

func removeIdentityAt(dirFD int, name string, expected liveFileIdentity) error {
	actual, err := identityAt(dirFD, name)
	if err != nil || actual != expected {
		return errors.New("refusing to remove a file whose identity differs from the journal")
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil {
		return err
	}
	return nil
}

func verifyLiveExchange(dirFD int, j liveRestoreJournal) error {
	live, err := identityAt(dirFD, liveDBName)
	if err != nil || j.NewLive == nil || live != *j.NewLive {
		return errors.New("new live database identity does not match the journal")
	}
	old, err := identityAt(dirFD, j.StageName)
	if err != nil || j.OldLive == nil || old != *j.OldLive {
		return errors.New("old database exchange identity does not match the journal")
	}
	backup, err := identityAt(dirFD, j.BackupName)
	if err != nil || j.OldBackup == nil || backup != *j.OldBackup {
		return errors.New("rollback database identity does not match the journal")
	}
	return nil
}

func faultAt(cfg liveRestoreConfig, point string) error {
	if cfg.fault != nil {
		return cfg.fault(point)
	}
	return nil
}

func recoverLiveDatabase(ctx context.Context, cfg liveRestoreConfig) error {
	if os.Geteuid() != 0 {
		return errors.New("live database recovery requires root")
	}
	if cfg.stateDir == "" || cfg.units == nil || cfg.lockPath == "" {
		return errors.New("live database recovery configuration is invalid")
	}
	unlock, err := acquireLiveMaintenanceLock(cfg)
	if err != nil {
		return err
	}
	defer unlock()
	dirFD, err := openLiveStateDirectory(cfg.stateDir, cfg.expectedUID, cfg.expectedGID)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	j, err := readLiveJournal(dirFD)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := requireRecoveryUnitStates(ctx, cfg.units, j); err != nil {
		return err
	}
	if j.Phase == livePhaseMasking {
		if err := removeIncompletePrivateSnapshotAt(dirFD, j.BackupName); err != nil {
			return err
		}
		if j.MaskHeld {
			if err := unmaskPresentLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
		}
		return removeLiveJournalOnly(dirFD)
	}
	if j.Phase == livePhaseStaging {
		live, err := identityAt(dirFD, liveDBName)
		if err != nil || j.OldLive == nil || live != *j.OldLive {
			return errors.New("database changed during an interrupted staging operation")
		}
		if err := removeIncompleteStageAt(dirFD, j.StageName, *j.OldLive); err != nil {
			return err
		}
		if err := removeIdentityAt(dirFD, j.BackupName, *j.OldBackup); err != nil {
			return err
		}
		if j.MaskHeld {
			if err := unmaskPresentLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
		}
		if err := unix.Fsync(dirFD); err != nil {
			return err
		}
		return removeLiveJournalOnly(dirFD)
	}
	switch j.Phase {
	case livePhasePrepared, livePhaseExchanged:
		if err := recoverUncommittedExchange(dirFD, j); err != nil {
			return err
		}
		if err := removeIdentityAt(dirFD, j.BackupName, *j.OldBackup); err != nil {
			return err
		}
		if err := unix.Fsync(dirFD); err != nil {
			return err
		}
		if j.MaskHeld {
			if err := unmaskPresentLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
		}
		return removeLiveJournalOnly(dirFD)
	case livePhaseCommitted:
		if err := verifyCommittedState(dirFD, j); err != nil {
			return err
		}
		if stage, err := identityAt(dirFD, j.StageName); err == nil {
			if j.OldLive == nil || stage != *j.OldLive {
				return errors.New("committed stage identity is ambiguous")
			}
			if err := removeIdentityAt(dirFD, j.StageName, stage); err != nil {
				return err
			}
			if err := unix.Fsync(dirFD); err != nil {
				return err
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return errors.New("committed stage path is unsafe")
		}
		if j.MaskHeld {
			if err := unmaskPresentLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
			j.MaskHeld = false
			return writeLiveJournal(dirFD, j)
		}
		return nil
	case livePhaseRolling:
		if err := recoverInterruptedRollback(dirFD, &j); err != nil {
			return err
		}
		if j.MaskHeld {
			if err := unmaskPresentLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
			j.MaskHeld = false
		}
		return writeLiveJournal(dirFD, j)
	case livePhaseRolled:
		if err := verifyRolledBackState(dirFD, j); err != nil {
			return err
		}
		if j.MaskHeld {
			if err := unmaskLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
			j.MaskHeld = false
			return writeLiveJournal(dirFD, j)
		}
		return nil
	case livePhaseAccepting:
		if err := finishAcceptLive(dirFD, &j); err != nil {
			return err
		}
		if j.MaskHeld {
			if err := unmaskLiveUnits(ctx, cfg.units); err != nil {
				return err
			}
		}
		return removeLiveJournalOnly(dirFD)
	default:
		return errors.New("live database transaction phase is not recoverable")
	}
}

func requireRecoveryUnitStates(ctx context.Context, units liveRestoreUnits, journal liveRestoreJournal) error {
	hostState, err := units.ActiveState(ctx, "homeos-host.service")
	if err != nil {
		return errors.New("could not inspect HomeOS host-helper state for database recovery")
	}
	apiState, err := units.ActiveState(ctx, "homeos.service")
	if err != nil {
		return errors.New("could not inspect HomeOS API state for database recovery")
	}
	// The host-helper unit invokes recovery from ExecStartPre while systemd marks
	// that unit activating; the API remains inactive because it is ordered after it.
	if hostState == "activating" && apiState == "inactive" {
		return nil
	}
	if hostState != "inactive" || apiState != "inactive" {
		return errors.New("HomeOS database recovery requires both services stopped or the host-helper startup gate")
	}
	if journal.MaskHeld && recoveryRequiresCompleteMask(journal.Phase) {
		for _, unit := range liveRestoreUnitNames {
			masked, err := units.RuntimeMasked(ctx, unit)
			if err != nil || !masked {
				return errors.New("interrupted HomeOS database recovery requires both transaction runtime masks")
			}
		}
	}
	return nil
}

func recoveryRequiresCompleteMask(phase liveRestorePhase) bool {
	switch phase {
	case livePhaseStaging, livePhasePrepared, livePhaseExchanged, livePhaseRolling, livePhaseAccepting:
		return true
	default:
		// In masking, committed, and rolled-back phases, the database is either
		// untouched or already in a durable terminal state. A partial mask can
		// therefore be safely removed during recovery.
		return false
	}
}

func unmaskPresentLiveUnits(ctx context.Context, units liveRestoreUnits) error {
	for _, unit := range liveRestoreUnitNames {
		masked, err := units.RuntimeMasked(ctx, unit)
		if err != nil {
			return fmt.Errorf("inspect transaction runtime mask for HomeOS unit %s: %w", unit, err)
		}
		if !masked {
			continue
		}
		if err := units.UnmaskRuntime(ctx, unit); err != nil {
			return fmt.Errorf("remove transaction runtime mask from HomeOS unit %s: %w", unit, err)
		}
	}
	return nil
}

func recoverUncommittedExchange(dirFD int, j liveRestoreJournal) error {
	if j.OldLive == nil || j.NewLive == nil || j.OldBackup == nil {
		return errors.New("incomplete database transaction journal")
	}
	live, err := identityAt(dirFD, liveDBName)
	if err != nil {
		return err
	}
	stage, err := identityAt(dirFD, j.StageName)
	if err != nil {
		return err
	}
	backup, err := identityAt(dirFD, j.BackupName)
	if err != nil || backup != *j.OldBackup {
		return errors.New("rollback snapshot identity is ambiguous")
	}
	if live == *j.OldLive && stage == *j.NewLive {
		// The exchange did not occur.
	} else if live == *j.NewLive && stage == *j.OldLive {
		if err := unix.Renameat2(dirFD, j.StageName, dirFD, liveDBName, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		if err := unix.Fsync(dirFD); err != nil {
			return err
		}
	} else {
		return errors.New("database exchange is ambiguous; preserving every file")
	}
	if err := removeIdentityAt(dirFD, j.StageName, *j.NewLive); err != nil {
		return err
	}
	return unix.Fsync(dirFD)
}

func verifyCommittedState(dirFD int, j liveRestoreJournal) error {
	if j.NewLive == nil || j.OldBackup == nil {
		return errors.New("committed database journal is incomplete")
	}
	live, err := identityAt(dirFD, liveDBName)
	if err != nil || live != *j.NewLive {
		return errors.New("committed live database identity is ambiguous")
	}
	backup, err := identityAt(dirFD, j.BackupName)
	if err != nil || backup != *j.OldBackup {
		return errors.New("committed rollback database identity is ambiguous")
	}
	return nil
}

func verifyRolledBackState(dirFD int, j liveRestoreJournal) error {
	if j.OldBackup == nil || j.NewLive == nil {
		return errors.New("rolled-back database journal is incomplete")
	}
	live, err := identityAt(dirFD, liveDBName)
	if err != nil || live != *j.OldBackup {
		return errors.New("rolled-back live database identity is ambiguous")
	}
	newDB, err := identityAt(dirFD, j.BackupName)
	if err != nil || newDB != *j.NewLive {
		return errors.New("retained new database identity is ambiguous")
	}
	return nil
}

func rollbackLiveDatabase(ctx context.Context, cfg liveRestoreConfig) error {
	return operateOnCommittedLiveDatabase(ctx, cfg, livePhaseRolling)
}

func acceptLiveDatabase(ctx context.Context, cfg liveRestoreConfig) error {
	return operateOnCommittedLiveDatabase(ctx, cfg, livePhaseAccepting)
}

func operateOnCommittedLiveDatabase(ctx context.Context, cfg liveRestoreConfig, operation liveRestorePhase) error {
	if os.Geteuid() != 0 {
		return errors.New("live database operation requires root")
	}
	unlock, err := acquireLiveMaintenanceLock(cfg)
	if err != nil {
		return err
	}
	defer unlock()
	dirFD, err := openLiveStateDirectory(cfg.stateDir, cfg.expectedUID, cfg.expectedGID)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	if err := requireUnitsInactive(ctx, cfg.units); err != nil {
		return err
	}
	if err := requireUnitsNotRuntimeMasked(ctx, cfg.units); err != nil {
		return err
	}
	j, err := readLiveJournal(dirFD)
	if err != nil {
		return errors.New("no valid committed live restore exists")
	}
	if operation == livePhaseRolling {
		if j.Phase != livePhaseCommitted {
			return errors.New("only a committed live restore can be rolled back")
		}
		if err := verifyCommittedState(dirFD, j); err != nil {
			return err
		}
	} else {
		if j.Phase != livePhaseCommitted && j.Phase != livePhaseRolled {
			return errors.New("only a committed or rolled-back live restore can be accepted")
		}
		if j.Phase == livePhaseCommitted {
			if err := verifyCommittedState(dirFD, j); err != nil {
				return err
			}
			j.AcceptedLive = j.NewLive
		} else {
			if err := verifyRolledBackState(dirFD, j); err != nil {
				return err
			}
			j.AcceptedLive = j.OldBackup
		}
		if err := verifyDatabaseNamed(ctx, dirFD, liveDBName); err != nil {
			return fmt.Errorf("live HomeOS database failed integrity check: %w", err)
		}
	}
	j.MaskHeld = true
	if err := writeLiveJournal(dirFD, j); err != nil {
		return err
	}
	if err := maskLiveUnits(ctx, cfg.units); err != nil {
		return err
	}
	if err := requireUnitsInactive(ctx, cfg.units); err != nil {
		return err
	}
	if operation == livePhaseRolling {
		j.Phase = livePhaseRolling
		if err := writeLiveJournal(dirFD, j); err != nil {
			return err
		}
		if err := faultAt(cfg, "rollback-journal-durable"); err != nil {
			return err
		}
		if err := unix.Renameat2(dirFD, liveDBName, dirFD, j.BackupName, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		if err := faultAt(cfg, "rollback-exchanged"); err != nil {
			return err
		}
		if err := unix.Fsync(dirFD); err != nil {
			return err
		}
		j.Phase = livePhaseRolled
		if err := writeLiveJournal(dirFD, j); err != nil {
			return err
		}
		if err := verifyRolledBackState(dirFD, j); err != nil {
			return err
		}
		if err := unmaskLiveUnits(ctx, cfg.units); err != nil {
			return err
		}
		j.MaskHeld = false
		return writeLiveJournal(dirFD, j)
	}
	j.Phase = livePhaseAccepting
	if err := writeLiveJournal(dirFD, j); err != nil {
		return err
	}
	if err := faultAt(cfg, "accept-journal-durable"); err != nil {
		return err
	}
	if err := finishAcceptLive(dirFD, &j); err != nil {
		return err
	}
	if err := faultAt(cfg, "accept-rollback-removed"); err != nil {
		return err
	}
	if err := unmaskLiveUnits(ctx, cfg.units); err != nil {
		return err
	}
	return removeLiveJournalOnly(dirFD)
}

func recoverInterruptedRollback(dirFD int, j *liveRestoreJournal) error {
	if j.NewLive == nil || j.OldBackup == nil {
		return errors.New("rollback journal is incomplete")
	}
	live, err := identityAt(dirFD, liveDBName)
	if err != nil {
		return err
	}
	backup, err := identityAt(dirFD, j.BackupName)
	if err != nil {
		return err
	}
	if live == *j.NewLive && backup == *j.OldBackup {
		if err := unix.Renameat2(dirFD, liveDBName, dirFD, j.BackupName, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		if err := unix.Fsync(dirFD); err != nil {
			return err
		}
	} else if live != *j.OldBackup || backup != *j.NewLive {
		return errors.New("rollback exchange identities are ambiguous; preserving both databases")
	}
	j.Phase = livePhaseRolled
	return writeLiveJournal(dirFD, *j)
}

func finishAcceptLive(dirFD int, j *liveRestoreJournal) error {
	if j.AcceptedLive == nil {
		return errors.New("accept journal is missing its live identity")
	}
	live, err := identityAt(dirFD, liveDBName)
	if err != nil || live != *j.AcceptedLive {
		return errors.New("accepted live database identity is ambiguous")
	}
	expected := j.OldBackup
	if j.Phase == livePhaseAccepting && j.OldBackup != nil && *j.AcceptedLive == *j.OldBackup {
		expected = j.NewLive
	}
	if expected == nil {
		return errors.New("accepted rollback identity is missing")
	}
	backup, err := identityAt(dirFD, j.BackupName)
	if errors.Is(err, unix.ENOENT) {
		return unix.Fsync(dirFD)
	}
	if err != nil || backup != *expected {
		return errors.New("retained database identity is ambiguous; preserving it")
	}
	if err := removeIdentityAt(dirFD, j.BackupName, *expected); err != nil {
		return err
	}
	return unix.Fsync(dirFD)
}

func removeIncompleteStageAt(dirFD int, name string, original liveFileIdentity) error {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return errors.New("incomplete database stage is unsafe; preserving it")
	}
	var stat unix.Stat_t
	statErr := unix.Fstat(fd, &stat)
	closeErr := unix.Close(fd)
	if statErr != nil || closeErr != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 {
		return errors.New("incomplete database stage identity is unsafe; preserving it")
	}
	partial := stat.Uid == 0 && stat.Gid == 0 && stat.Mode&0o7777 == 0o600
	completeBoundary := stat.Uid == original.UID && stat.Gid == original.GID && stat.Mode&0o7777 == original.Mode
	if !partial && !completeBoundary {
		return errors.New("incomplete database stage ownership is unexpected; preserving it")
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil {
		return err
	}
	return unix.Fsync(dirFD)
}

func removeIncompletePrivateSnapshotAt(dirFD int, name string) error {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return errors.New("incomplete rollback snapshot is unsafe; preserving it")
	}
	var stat unix.Stat_t
	statErr := unix.Fstat(fd, &stat)
	closeErr := unix.Close(fd)
	if statErr != nil || closeErr != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != 0o600 || stat.Nlink != 1 {
		return errors.New("incomplete rollback snapshot ownership is unexpected; preserving it")
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil {
		return err
	}
	return unix.Fsync(dirFD)
}

func removeLiveJournalOnly(dirFD int) error {
	if err := unix.Unlinkat(dirFD, liveJournalName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Fsync(dirFD)
}
