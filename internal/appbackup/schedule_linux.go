//go:build linux

package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/manifest"
)

const (
	ScheduleConfigVersion       = 1
	ScheduleStateVersion        = 1
	MaxScheduledApps            = 64
	MinRetainedBackups          = 2
	MaxRetainedBackups          = 52
	MaxScheduledMetadataBackups = 512
	maxScheduleBytes            = 64 << 10
	maxScheduleStateBytes       = 1 << 20
	DefaultScheduleConfigPath   = "/etc/homeos/backup-schedule.json"
	DefaultScheduleStatePath    = "/var/lib/homeos-app-backup/schedule-state.json"
	DefaultScheduledBackupRoot  = "/mnt/homeos-backups"
)

var scheduledBackupName = regexp.MustCompile(`^homeos-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$`)
var scheduledMetadataBackupName = regexp.MustCompile(`^homeos-db-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}$`)
var scheduledAppID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var linuxBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func IsScheduledMetadataBackupName(name string) bool {
	return scheduledMetadataBackupName.MatchString(name)
}

func validBootID(value string) bool { return linuxBootID.MatchString(value) }

func currentBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if !validBootID(value) {
		return "", errors.New("kernel boot ID has an invalid format")
	}
	return value, nil
}

type ScheduleConfig struct {
	Version        int      `json:"version"`
	BackupRoot     string   `json:"backupRoot"`
	RecipientFile  string   `json:"recipientFile"`
	AppIDs         []string `json:"appIds"`
	RetainPerApp   int      `json:"retainPerApp"`
	MetadataRetain int      `json:"metadataRetain,omitempty"`
}

type ScheduledBackup struct {
	AppID         string    `json:"appId"`
	BackupName    string    `json:"backupName"`
	CreatedAt     time.Time `json:"createdAt"`
	Device        uint64    `json:"device"`
	Inode         uint64    `json:"inode"`
	PendingDelete bool      `json:"pendingDelete,omitempty"`
}

type ScheduledMetadataBackup struct {
	BackupName    string    `json:"backupName"`
	CreatedAt     time.Time `json:"createdAt"`
	Device        uint64    `json:"device"`
	Inode         uint64    `json:"inode"`
	PendingDelete bool      `json:"pendingDelete,omitempty"`
}

type ScheduleState struct {
	Version         int                       `json:"version"`
	Backups         []ScheduledBackup         `json:"backups"`
	MetadataBackups []ScheduledMetadataBackup `json:"metadataBackups,omitempty"`
	Recovery        *ServiceRecoveryRecord    `json:"serviceRecovery,omitempty"`
}

type ServiceRecoveryRecord struct {
	HomeOSWasActive bool      `json:"homeosWasActive"`
	HostWasActive   bool      `json:"hostWasActive"`
	StartedAt       time.Time `json:"startedAt"`
	BootID          string    `json:"bootId"`
}

type UnitController interface {
	ActiveState(context.Context, string) (string, error)
	Stop(context.Context, string) error
	Start(context.Context, string) error
}

type ScheduledBackupRunner interface {
	Preflight(context.Context, ScheduleConfig) error
	Create(context.Context, string, string) (string, error)
}

type ScheduledMetadataBackupRunner interface {
	CreateMetadata(context.Context, string) (string, error)
}

type Scheduler struct {
	Config               ScheduleConfig
	StatePath            string
	Units                UnitController
	Backups              ScheduledBackupRunner
	StopTimeout          time.Duration
	StartTimeout         time.Duration
	Now                  func() time.Time
	EffectiveUID         func() int
	openBackupRoot       func(string) (int, error)
	pruneBackups         func(string, string, int) error
	pruneMetadataBackups func(string, string, int) error
}

func LoadScheduleConfig(path string) (ScheduleConfig, error) {
	data, err := readScheduleFile(path, maxScheduleBytes, 0o600)
	if err != nil {
		return ScheduleConfig{}, fmt.Errorf("read protected backup schedule: %w", err)
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return ScheduleConfig{}, errors.New("backup schedule JSON is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var config ScheduleConfig
	if err := decoder.Decode(&config); err != nil {
		return ScheduleConfig{}, errors.New("backup schedule fields are invalid")
	}
	if err := config.Validate(); err != nil {
		return ScheduleConfig{}, err
	}
	if _, err := LoadRecipientStrings(config.RecipientFile); err != nil {
		return ScheduleConfig{}, errors.New("backup schedule recipient file is invalid")
	}
	return config, nil
}

func (c ScheduleConfig) Validate() error {
	if c.Version != ScheduleConfigVersion || c.BackupRoot != DefaultScheduledBackupRoot ||
		!filepath.IsAbs(c.RecipientFile) || filepath.Clean(c.RecipientFile) != c.RecipientFile || len(c.AppIDs) == 0 || len(c.AppIDs) > MaxScheduledApps ||
		c.RetainPerApp < MinRetainedBackups || c.RetainPerApp > MaxRetainedBackups ||
		c.MetadataRetain < 0 || c.MetadataRetain == 1 || c.MetadataRetain > MaxRetainedBackups {
		return errors.New("backup schedule version, paths, app count, or retention is invalid")
	}
	seen := make(map[string]struct{}, len(c.AppIDs))
	for _, appID := range c.AppIDs {
		if !scheduledAppID.MatchString(appID) {
			return errors.New("backup schedule contains an invalid app ID")
		}
		if _, ok := seen[appID]; ok {
			return errors.New("backup schedule contains duplicate app IDs")
		}
		seen[appID] = struct{}{}
	}
	return nil
}

// ValidateScheduleTargets checks all paths and public encryption recipients
// before the coordinator pauses either HomeOS service.
func ValidateScheduleTargets(config ScheduleConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	if _, err := LoadRecipientStrings(config.RecipientFile); err != nil {
		return errors.New("backup schedule recipient file is invalid")
	}
	fd, err := openAbsoluteDirectory(config.BackupRoot)
	if err != nil {
		return errors.New("scheduled backup root is unavailable")
	}
	defer unix.Close(fd)
	filesystem := systemOutputFilesystem{}
	if _, err := filesystem.ValidateDirectory(fd); err != nil {
		return err
	}
	return nil
}

func LoadScheduleState(path string) (ScheduleState, error) {
	data, err := readScheduleFile(path, maxScheduleStateBytes, 0o600)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
		return ScheduleState{Version: ScheduleStateVersion, Backups: []ScheduledBackup{}}, nil
	}
	if err != nil {
		return ScheduleState{}, fmt.Errorf("read backup schedule state: %w", err)
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return ScheduleState{}, errors.New("backup schedule state JSON is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var state ScheduleState
	if err := decoder.Decode(&state); err != nil || state.Version != ScheduleStateVersion || len(state.Backups) > MaxScheduledApps*MaxRetainedBackups || len(state.MetadataBackups) > MaxScheduledMetadataBackups {
		return ScheduleState{}, errors.New("backup schedule state is invalid")
	}
	if state.Recovery != nil && (state.Recovery.StartedAt.IsZero() || !validBootID(state.Recovery.BootID)) {
		return ScheduleState{}, errors.New("backup schedule service recovery state is invalid")
	}
	seen := make(map[string]struct{}, len(state.Backups))
	seenBackupNames := make(map[string]struct{}, len(state.Backups))
	for _, backup := range state.Backups {
		if !validScheduledBackup(backup) {
			return ScheduleState{}, errors.New("backup schedule state contains an invalid backup identity")
		}
		key := backup.AppID + "\x00" + backup.BackupName
		if _, ok := seen[key]; ok {
			return ScheduleState{}, errors.New("backup schedule state contains duplicate entries")
		}
		seen[key] = struct{}{}
		if _, ok := seenBackupNames[backup.BackupName]; ok {
			return ScheduleState{}, errors.New("backup schedule state binds one directory to multiple apps")
		}
		seenBackupNames[backup.BackupName] = struct{}{}
	}
	for _, backup := range state.MetadataBackups {
		if !validScheduledMetadataBackup(backup) {
			return ScheduleState{}, errors.New("backup schedule state contains an invalid metadata backup identity")
		}
		if _, ok := seenBackupNames[backup.BackupName]; ok {
			return ScheduleState{}, errors.New("backup schedule state binds one directory to multiple backups")
		}
		seenBackupNames[backup.BackupName] = struct{}{}
	}
	return state, nil
}

func SaveScheduleState(path string, state ScheduleState) error {
	if state.Version != ScheduleStateVersion || len(state.Backups) > MaxScheduledApps*MaxRetainedBackups || len(state.MetadataBackups) > MaxScheduledMetadataBackups {
		return errors.New("backup schedule state is invalid")
	}
	if state.Recovery != nil && (state.Recovery.StartedAt.IsZero() || !validBootID(state.Recovery.BootID)) {
		return errors.New("backup schedule service recovery state is invalid")
	}
	seen := make(map[string]struct{}, len(state.Backups))
	seenBackupNames := make(map[string]struct{}, len(state.Backups))
	for _, backup := range state.Backups {
		if !validScheduledBackup(backup) {
			return errors.New("backup schedule state contains an invalid backup identity")
		}
		key := backup.AppID + "\x00" + backup.BackupName
		if _, ok := seen[key]; ok {
			return errors.New("backup schedule state contains duplicate entries")
		}
		seen[key] = struct{}{}
		if _, ok := seenBackupNames[backup.BackupName]; ok {
			return errors.New("backup schedule state binds one directory to multiple apps")
		}
		seenBackupNames[backup.BackupName] = struct{}{}
	}
	for _, backup := range state.MetadataBackups {
		if !validScheduledMetadataBackup(backup) {
			return errors.New("backup schedule state contains an invalid metadata backup identity")
		}
		if _, ok := seenBackupNames[backup.BackupName]; ok {
			return errors.New("backup schedule state binds one directory to multiple backups")
		}
		seenBackupNames[backup.BackupName] = struct{}{}
	}
	if err := validateAbsolutePath(path); err != nil {
		return errors.New("backup schedule state path must be absolute and normalized")
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maxScheduleStateBytes {
		return errors.New("backup schedule state exceeds its size limit")
	}
	directoryFD, err := OpenProtectedDirectory(filepath.Dir(path))
	if err != nil {
		return errors.New("backup schedule state directory is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	if err := verifyExistingScheduleFile(directoryFD, filepath.Base(path), 0o600, true); err != nil {
		return err
	}
	token, err := randomToken(8)
	if err != nil {
		return err
	}
	temporary := ".schedule-state-" + token + ".tmp"
	if err := writeDurableFileAt(directoryFD, temporary, data, 0o600); err != nil {
		return fmt.Errorf("write backup schedule state: %w", err)
	}
	if err := unix.Renameat(directoryFD, temporary, directoryFD, filepath.Base(path)); err != nil {
		_ = unix.Unlinkat(directoryFD, temporary, 0)
		return fmt.Errorf("publish backup schedule state: %w", err)
	}
	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync backup schedule state directory: %w", err)
	}
	return nil
}

func readScheduleFile(path string, limit int64, exactMode uint32) ([]byte, error) {
	if err := validateAbsolutePath(path); err != nil {
		return nil, errors.New("schedule file path must be absolute and normalized")
	}
	directoryFD, err := OpenProtectedDirectory(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("schedule file parent is unavailable or unprotected")
	}
	defer unix.Close(directoryFD)
	fd, err := unix.Openat(directoryFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&0o7777 != exactMode || before.Nlink != 1 || before.Size <= 0 || before.Size > limit {
		return nil, errors.New("schedule file must be a bounded root-owned protected regular file")
	}
	data := make([]byte, int(before.Size))
	if _, err := io.ReadFull(unixFileReader{fd: fd}, data); err != nil {
		return nil, errors.New("schedule file could not be read completely")
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !sameObjectStat(&before, &after) {
		return nil, errors.New("schedule file changed while it was read")
	}
	return data, nil
}

func verifyExistingScheduleFile(directoryFD int, name string, mode uint32, allowMissing bool) error {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if allowMissing && errors.Is(err, unix.ENOENT) {
			return nil
		}
		return errors.New("backup schedule state target is not a protected regular file")
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != 0 || stat.Mode&0o7777 != mode || stat.Nlink != 1 {
		return errors.New("backup schedule state target is not a protected regular file")
	}
	return nil
}

func validScheduledBackup(backup ScheduledBackup) bool {
	return scheduledAppID.MatchString(backup.AppID) &&
		scheduledBackupName.MatchString(backup.BackupName) && !backup.CreatedAt.IsZero() && backup.Device > 0 && backup.Inode > 0
}

func validScheduledMetadataBackup(backup ScheduledMetadataBackup) bool {
	return scheduledMetadataBackupName.MatchString(backup.BackupName) && !backup.CreatedAt.IsZero() && backup.Device > 0 && backup.Inode > 0
}

func PruneScheduledBackups(root, statePath string, retainPerApp int) error {
	return pruneScheduledBackups(root, statePath, retainPerApp, SaveScheduleState, removeScheduledBackupAt)
}

func pruneScheduledBackups(
	root, statePath string,
	retainPerApp int,
	saveState func(string, ScheduleState) error,
	removeBackup func(int, ScheduledBackup) error,
) error {
	if retainPerApp < MinRetainedBackups || retainPerApp > MaxRetainedBackups {
		return errors.New("scheduled backup retention is outside the allowed range")
	}
	if saveState == nil || removeBackup == nil {
		return errors.New("scheduled backup retention dependencies are incomplete")
	}
	rootFD, err := openAbsoluteDirectory(root)
	if err != nil {
		return errors.New("scheduled backup root is unavailable")
	}
	defer unix.Close(rootFD)
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil || rootStat.Uid != 0 || rootStat.Mode&0o7777 != 0o700 {
		return errors.New("scheduled backup root must be root-owned mode 0700")
	}
	state, err := LoadScheduleState(statePath)
	if err != nil {
		return err
	}
	for index := 0; index < len(state.Backups); {
		backup := state.Backups[index]
		if !backup.PendingDelete {
			index++
			continue
		}
		if err := removeBackup(rootFD, backup); err != nil {
			return err
		}
		state.Backups = append(state.Backups[:index], state.Backups[index+1:]...)
		if err := saveState(statePath, state); err != nil {
			return err
		}
	}
	byApp := make(map[string][]ScheduledBackup)
	for _, backup := range state.Backups {
		byApp[backup.AppID] = append(byApp[backup.AppID], backup)
	}
	appIDs := make([]string, 0, len(byApp))
	for appID := range byApp {
		appIDs = append(appIDs, appID)
	}
	sort.Strings(appIDs)
	for _, appID := range appIDs {
		backups := byApp[appID]
		if len(backups) <= retainPerApp {
			continue
		}
		sort.Slice(backups, func(i, j int) bool {
			if backups[i].CreatedAt.Equal(backups[j].CreatedAt) {
				return backups[i].BackupName < backups[j].BackupName
			}
			return backups[i].CreatedAt.After(backups[j].CreatedAt)
		})
		for _, backup := range backups[retainPerApp:] {
			for index := range state.Backups {
				if state.Backups[index].AppID == backup.AppID && state.Backups[index].BackupName == backup.BackupName {
					state.Backups[index].PendingDelete = true
				}
			}
		}
	}
	if err := saveState(statePath, state); err != nil {
		return err
	}
	for index := 0; index < len(state.Backups); {
		backup := state.Backups[index]
		if !backup.PendingDelete {
			index++
			continue
		}
		if err := removeBackup(rootFD, backup); err != nil {
			return err
		}
		state.Backups = append(state.Backups[:index], state.Backups[index+1:]...)
		if err := saveState(statePath, state); err != nil {
			return err
		}
	}
	return nil
}

func removeScheduledBackupAt(rootFD int, backup ScheduledBackup) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(rootFD, backup.BackupName, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return errors.New("scheduled backup identity could not be inspected")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 || uint64(stat.Dev) != backup.Device || stat.Ino != backup.Inode {
		return errors.New("scheduled backup identity changed; preserving it for manual review")
	}
	return removeTreeAtExpected(rootFD, backup.BackupName, backup.Device, backup.Inode)
}

func PruneScheduledMetadataBackups(root, statePath string, retain int) error {
	return pruneScheduledMetadataBackups(root, statePath, retain, SaveScheduleState, removeScheduledMetadataBackupAt)
}

func pruneScheduledMetadataBackups(
	root, statePath string,
	retain int,
	saveState func(string, ScheduleState) error,
	removeBackup func(int, ScheduledMetadataBackup) error,
) error {
	if retain < MinRetainedBackups || retain > MaxRetainedBackups {
		return errors.New("scheduled metadata backup retention is outside the allowed range")
	}
	if saveState == nil || removeBackup == nil {
		return errors.New("scheduled metadata retention dependencies are incomplete")
	}
	rootFD, err := openAbsoluteDirectory(root)
	if err != nil {
		return errors.New("scheduled backup root is unavailable")
	}
	defer unix.Close(rootFD)
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil || rootStat.Uid != 0 || rootStat.Mode&0o7777 != 0o700 {
		return errors.New("scheduled backup root must be root-owned mode 0700")
	}
	state, err := LoadScheduleState(statePath)
	if err != nil {
		return err
	}
	for index := 0; index < len(state.MetadataBackups); {
		backup := state.MetadataBackups[index]
		if !backup.PendingDelete {
			index++
			continue
		}
		if err := removeBackup(rootFD, backup); err != nil {
			return err
		}
		state.MetadataBackups = append(state.MetadataBackups[:index], state.MetadataBackups[index+1:]...)
		if err := saveState(statePath, state); err != nil {
			return err
		}
	}
	backups := append([]ScheduledMetadataBackup(nil), state.MetadataBackups...)
	if len(backups) > retain {
		sort.Slice(backups, func(i, j int) bool {
			if backups[i].CreatedAt.Equal(backups[j].CreatedAt) {
				return backups[i].BackupName < backups[j].BackupName
			}
			return backups[i].CreatedAt.After(backups[j].CreatedAt)
		})
		remove := make(map[string]bool, len(backups)-retain)
		for _, backup := range backups[retain:] {
			remove[backup.BackupName] = true
		}
		for index := range state.MetadataBackups {
			if remove[state.MetadataBackups[index].BackupName] {
				state.MetadataBackups[index].PendingDelete = true
			}
		}
	}
	if err := saveState(statePath, state); err != nil {
		return err
	}
	for index := 0; index < len(state.MetadataBackups); {
		backup := state.MetadataBackups[index]
		if !backup.PendingDelete {
			index++
			continue
		}
		if err := removeBackup(rootFD, backup); err != nil {
			return err
		}
		state.MetadataBackups = append(state.MetadataBackups[:index], state.MetadataBackups[index+1:]...)
		if err := saveState(statePath, state); err != nil {
			return err
		}
	}
	return nil
}

func removeScheduledMetadataBackupAt(rootFD int, backup ScheduledMetadataBackup) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(rootFD, backup.BackupName, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return errors.New("scheduled metadata backup identity could not be inspected")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 || uint64(stat.Dev) != backup.Device || stat.Ino != backup.Inode {
		return errors.New("scheduled metadata backup identity changed; preserving it for manual review")
	}
	return removeTreeAtExpected(rootFD, backup.BackupName, backup.Device, backup.Inode)
}

func (s Scheduler) Run(ctx context.Context) (returnErr error) {
	getUID := s.EffectiveUID
	if getUID == nil {
		getUID = unix.Geteuid
	}
	if getUID() != 0 {
		return errors.New("scheduled app backups require root")
	}
	if s.Units == nil || s.Backups == nil {
		return errors.New("scheduled backup dependencies are incomplete")
	}
	if err := s.Config.Validate(); err != nil {
		return err
	}
	metadataRunner, supportsMetadata := s.Backups.(ScheduledMetadataBackupRunner)
	if s.Config.MetadataRetain > 0 && !supportsMetadata {
		return errors.New("scheduled metadata backup runner is unavailable")
	}
	statePath := s.StatePath
	if statePath == "" {
		statePath = DefaultScheduleStatePath
	}
	state, err := LoadScheduleState(statePath)
	if err != nil {
		return err
	}
	units := []string{"homeos.service", "homeos-host.service"}
	if err := RestorePriorServices(ctx, statePath, state, s.Units); err != nil {
		return fmt.Errorf("recover interrupted service pause before scheduled backup: %w", err)
	}
	state, err = LoadScheduleState(statePath)
	if err != nil {
		return err
	}
	if err := s.Backups.Preflight(ctx, s.Config); err != nil {
		return fmt.Errorf("scheduled backup preflight failed: %w", err)
	}
	wasActive := make(map[string]bool, len(units))
	for _, unit := range units {
		active, stateErr := s.Units.ActiveState(ctx, unit)
		if stateErr != nil || active != "active" && active != "inactive" {
			return fmt.Errorf("cannot determine prior state of %s", unit)
		}
		wasActive[unit] = active == "active"
	}
	bootID, err := currentBootID()
	if err != nil {
		return errors.New("cannot read current boot identity before scheduled maintenance")
	}
	state.Recovery = &ServiceRecoveryRecord{HomeOSWasActive: wasActive["homeos.service"],
		HostWasActive: wasActive["homeos-host.service"], StartedAt: time.Now().UTC(), BootID: bootID}
	if s.Now != nil {
		state.Recovery.StartedAt = s.Now().UTC()
	}
	if err := SaveScheduleState(statePath, state); err != nil {
		return fmt.Errorf("record prior HomeOS service state before maintenance: %w", err)
	}
	startTimeout := s.StartTimeout
	if startTimeout <= 0 {
		startTimeout = 90 * time.Second
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
		defer cancel()
		returnErr = errors.Join(returnErr, RestorePriorServices(cleanupCtx, statePath, state, s.Units))
	}()
	stopTimeout := s.StopTimeout
	if stopTimeout <= 0 {
		stopTimeout = 90 * time.Second
	}
	for _, unit := range units {
		if !wasActive[unit] {
			continue
		}
		stopCtx, cancel := context.WithTimeout(ctx, stopTimeout)
		err := s.Units.Stop(stopCtx, unit)
		cancel()
		if err != nil {
			return fmt.Errorf("stop HomeOS service %s for scheduled backup: %w", unit, err)
		}
	}
	var backupErrors []error
	if s.Config.MetadataRetain > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		backupPath, backupErr := metadataRunner.CreateMetadata(ctx, s.Config.BackupRoot)
		if backupErr != nil {
			backupErrors = append(backupErrors, fmt.Errorf("scheduled HomeOS metadata backup failed: %w", backupErr))
		} else {
			backupName := filepath.Base(backupPath)
			if !scheduledMetadataBackupName.MatchString(backupName) {
				backupErrors = append(backupErrors, errors.New("scheduled metadata backup returned an unexpected published directory name"))
			} else {
				openRoot := s.openBackupRoot
				if openRoot == nil {
					openRoot = openAbsoluteDirectory
				}
				rootFD, openErr := openRoot(s.Config.BackupRoot)
				if openErr != nil {
					backupErrors = append(backupErrors, errors.New("scheduled backup root became unavailable after metadata publication"))
				} else {
					var stat unix.Stat_t
					statErr := unix.Fstatat(rootFD, backupName, &stat, unix.AT_SYMLINK_NOFOLLOW)
					_ = unix.Close(rootFD)
					if statErr != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 {
						backupErrors = append(backupErrors, errors.New("published scheduled metadata bundle failed directory identity checks"))
					} else {
						createdAt := time.Now().UTC()
						if s.Now != nil {
							createdAt = s.Now().UTC()
						}
						state.MetadataBackups = append(state.MetadataBackups, ScheduledMetadataBackup{BackupName: backupName,
							CreatedAt: createdAt, Device: uint64(stat.Dev), Inode: stat.Ino})
						if err := SaveScheduleState(statePath, state); err != nil {
							return fmt.Errorf("record scheduled metadata backup: %w", err)
						}
						prune := s.pruneMetadataBackups
						if prune == nil {
							prune = PruneScheduledMetadataBackups
						}
						if err := prune(s.Config.BackupRoot, statePath, s.Config.MetadataRetain); err != nil {
							return fmt.Errorf("retain scheduled metadata backups: %w", err)
						}
						state, err = LoadScheduleState(statePath)
						if err != nil {
							return err
						}
					}
				}
			}
		}
	}
	for _, appID := range s.Config.AppIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		backupPath, backupErr := s.Backups.Create(ctx, appID, s.Config.BackupRoot)
		if backupErr != nil {
			backupErrors = append(backupErrors, fmt.Errorf("scheduled backup failed for app %s: %w", appID, backupErr))
			continue
		}
		backupName := filepath.Base(backupPath)
		if !scheduledBackupName.MatchString(backupName) {
			backupErrors = append(backupErrors, fmt.Errorf("scheduled backup for app %s returned an unexpected published directory name", appID))
			continue
		}
		openRoot := s.openBackupRoot
		if openRoot == nil {
			openRoot = openAbsoluteDirectory
		}
		rootFD, openErr := openRoot(s.Config.BackupRoot)
		if openErr != nil {
			backupErrors = append(backupErrors, errors.New("scheduled backup root became unavailable"))
			continue
		}
		var stat unix.Stat_t
		statErr := unix.Fstatat(rootFD, backupName, &stat, unix.AT_SYMLINK_NOFOLLOW)
		_ = unix.Close(rootFD)
		if statErr != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&0o7777 != 0o700 {
			backupErrors = append(backupErrors, fmt.Errorf("published scheduled backup directory for app %s failed identity checks", appID))
			continue
		}
		createdAt := time.Now().UTC()
		if s.Now != nil {
			createdAt = s.Now().UTC()
		}
		state.Backups = append(state.Backups, ScheduledBackup{AppID: appID, BackupName: backupName,
			CreatedAt: createdAt, Device: uint64(stat.Dev), Inode: stat.Ino})
		if err := SaveScheduleState(statePath, state); err != nil {
			return fmt.Errorf("record scheduled backup for app %s: %w", appID, err)
		}
		prune := s.pruneBackups
		if prune == nil {
			prune = PruneScheduledBackups
		}
		if err := prune(s.Config.BackupRoot, statePath, s.Config.RetainPerApp); err != nil {
			return fmt.Errorf("retain scheduled backups for app %s: %w", appID, err)
		}
		state, err = LoadScheduleState(statePath)
		if err != nil {
			return err
		}
	}
	return errors.Join(backupErrors...)
}

// RestorePriorServices resumes only units recorded active before the
// scheduled maintenance window and clears the durable recovery marker after
// every required start has completed.
func RestorePriorServices(ctx context.Context, statePath string, state ScheduleState, units UnitController) error {
	if units == nil {
		return errors.New("scheduled backup service controller is unavailable")
	}
	if state.Recovery == nil {
		return nil
	}
	bootID, err := currentBootID()
	if err != nil {
		return errors.New("cannot read current boot identity during service recovery")
	}
	if state.Recovery.BootID != bootID {
		// A prior-boot marker must not override service choices made after reboot.
		state.Recovery = nil
		if err := SaveScheduleState(statePath, state); err != nil {
			return fmt.Errorf("clear stale service recovery marker: %w", err)
		}
		return nil
	}
	priorActive := map[string]bool{"homeos.service": state.Recovery.HomeOSWasActive, "homeos-host.service": state.Recovery.HostWasActive}
	for _, unit := range []string{"homeos-host.service", "homeos.service"} {
		if !priorActive[unit] {
			continue
		}
		active, err := units.ActiveState(ctx, unit)
		if err != nil || active != "active" && active != "inactive" {
			return fmt.Errorf("cannot determine current state of %s during recovery", unit)
		}
		if active == "inactive" {
			if err := units.Start(ctx, unit); err != nil {
				return fmt.Errorf("restore previously active service %s: %w", unit, err)
			}
		}
	}
	state.Recovery = nil
	if err := SaveScheduleState(statePath, state); err != nil {
		return fmt.Errorf("clear completed service recovery marker: %w", err)
	}
	return nil
}
