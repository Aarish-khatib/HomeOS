//go:build linux

package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

func TestScheduleConfigRequiresProtectedStrictDocument(t *testing.T) {
	root := scheduleTestDir(t)
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPath := filepath.Join(root, "recipients.txt")
	writeScheduleFile(t, recipientPath, []byte(identity.Recipient().String()+"\n"), 0o600)
	configPath := filepath.Join(root, "backup-schedule.json")
	valid := ScheduleConfig{Version: ScheduleConfigVersion, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: recipientPath, AppIDs: []string{"minecraft", "home-assistant"}, RetainPerApp: 8}
	data, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	writeScheduleFile(t, configPath, data, 0o600)
	loaded, err := LoadScheduleConfig(configPath)
	if err != nil || len(loaded.AppIDs) != 2 || loaded.RetainPerApp != 8 {
		t.Fatalf("loaded schedule = %#v, %v", loaded, err)
	}
	for name, invalid := range map[string]string{
		"duplicate JSON key": `{"version":1,"version":1}`,
		"unknown field":      `{"version":1,"unexpected":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			writeScheduleFile(t, configPath, []byte(invalid), 0o600)
			if _, err := LoadScheduleConfig(configPath); err == nil {
				t.Fatal("invalid schedule was accepted")
			}
		})
	}
	invalidConfigs := []ScheduleConfig{
		{Version: 1, BackupRoot: "/tmp/backups", RecipientFile: recipientPath, AppIDs: []string{"minecraft"}, RetainPerApp: 4},
		{Version: 1, BackupRoot: DefaultScheduledBackupRoot, RecipientFile: recipientPath, AppIDs: []string{"Minecraft"}, RetainPerApp: 4},
		{Version: 1, BackupRoot: DefaultScheduledBackupRoot, RecipientFile: recipientPath, AppIDs: []string{"minecraft", "minecraft"}, RetainPerApp: 4},
		{Version: 1, BackupRoot: DefaultScheduledBackupRoot, RecipientFile: recipientPath, AppIDs: []string{"minecraft"}, RetainPerApp: 1},
		{Version: 1, BackupRoot: DefaultScheduledBackupRoot, RecipientFile: recipientPath, AppIDs: []string{"minecraft"}, RetainPerApp: 2, MetadataRetain: 1},
		{Version: 1, BackupRoot: DefaultScheduledBackupRoot, RecipientFile: recipientPath, AppIDs: []string{"minecraft"}, RetainPerApp: 2, MetadataRetain: MaxRetainedBackups + 1},
	}
	for _, invalid := range invalidConfigs {
		if err := invalid.Validate(); err == nil {
			t.Errorf("invalid config accepted: %#v", invalid)
		}
	}
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScheduleConfig(configPath); err == nil {
		t.Fatal("group/world-readable schedule was accepted")
	}
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(recipientPath, configPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScheduleConfig(configPath); err == nil {
		t.Fatal("schedule symlink was accepted")
	}
}

func TestScheduledMetadataBackupsUseIndependentRetention(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	created := time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC)
	state := ScheduleState{Version: ScheduleStateVersion}
	for index := 1; index <= 3; index++ {
		name := "homeos-db-20261115T02000" + string(rune('0'+index)) + "Z-000000000000000" + string(rune('0'+index))
		state.MetadataBackups = append(state.MetadataBackups, makeScheduledMetadataTestBackup(t, backupRoot, name, created.Add(time.Duration(index)*time.Hour)))
	}
	appBackup := makeScheduledTestBackup(t, backupRoot, "homeos-20261115T040000Z-0000000000000004")
	state.Backups = []ScheduledBackup{appBackup}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	if err := PruneScheduledMetadataBackups(backupRoot, statePath, 2); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadScheduleState(statePath)
	if err != nil || len(loaded.MetadataBackups) != 2 || len(loaded.Backups) != 1 {
		t.Fatalf("independent metadata pruning changed app backups: %#v, %v", loaded, err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, state.MetadataBackups[0].BackupName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest metadata bundle was not pruned: %v", err)
	}
}

func TestScheduledMetadataPruneDeleteInterruptionIsRecoverable(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	created := time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC)
	state := ScheduleState{Version: ScheduleStateVersion}
	for index := 1; index <= 3; index++ {
		name := "homeos-db-20261115T03000" + string(rune('0'+index)) + "Z-000000000000000" + string(rune('0'+index))
		state.MetadataBackups = append(state.MetadataBackups, makeScheduledMetadataTestBackup(t, backupRoot, name, created.Add(time.Duration(index)*time.Hour)))
	}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	writeFailure := errors.New("injected metadata state-write interruption")
	saves := 0
	err := pruneScheduledMetadataBackups(backupRoot, statePath, 2, func(path string, next ScheduleState) error {
		saves++
		if saves == 2 {
			return writeFailure
		}
		return SaveScheduleState(path, next)
	}, removeScheduledMetadataBackupAt)
	if !errors.Is(err, writeFailure) {
		t.Fatalf("metadata retention interruption = %v", err)
	}
	pending, err := LoadScheduleState(statePath)
	if err != nil || len(pending.MetadataBackups) != 3 || !pending.MetadataBackups[0].PendingDelete {
		t.Fatalf("interrupted metadata deletion was not journaled: %#v, %v", pending, err)
	}
	if err := PruneScheduledMetadataBackups(backupRoot, statePath, 2); err != nil {
		t.Fatalf("metadata retention retry failed: %v", err)
	}
	completed, err := LoadScheduleState(statePath)
	if err != nil || len(completed.MetadataBackups) != 2 {
		t.Fatalf("metadata retention retry did not converge: %#v, %v", completed, err)
	}
}

func TestScheduledMetadataPrunePreservesChangedDirectoryIdentity(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "homeos-db-20261115T020000Z-0000000000000001"
	backup := makeScheduledMetadataTestBackup(t, backupRoot, name, time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC))
	backup.PendingDelete = true
	if err := os.Rename(filepath.Join(backupRoot, name), filepath.Join(backupRoot, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(backupRoot, name), 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	if err := SaveScheduleState(statePath, ScheduleState{Version: ScheduleStateVersion, MetadataBackups: []ScheduledMetadataBackup{backup}}); err != nil {
		t.Fatal(err)
	}
	if err := PruneScheduledMetadataBackups(backupRoot, statePath, 2); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("replacement metadata directory was not preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, name)); err != nil {
		t.Fatalf("replacement metadata directory was removed: %v", err)
	}
}

func TestScheduleStateRoundTripAndRejectsReplacementIdentity(t *testing.T) {
	root := scheduleTestDir(t)
	statePath := filepath.Join(root, "state.json")
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	backup := makeScheduledTestBackup(t, backupRoot, "homeos-20261115T020000Z-0000000000000001")
	state := ScheduleState{Version: ScheduleStateVersion, Backups: []ScheduledBackup{backup}}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadScheduleState(statePath)
	if err != nil || len(loaded.Backups) != 1 || loaded.Backups[0] != backup {
		t.Fatalf("schedule state round trip = %#v, %v", loaded, err)
	}
	if err := SaveScheduleState(statePath, ScheduleState{Version: 9}); err == nil {
		t.Fatal("unsupported schedule state version was written")
	}
	writeScheduleFile(t, statePath, []byte(`{"version":1,"backups":[],"backups":[]}`), 0o600)
	if _, err := LoadScheduleState(statePath); err == nil {
		t.Fatal("duplicate schedule state field was accepted")
	}
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "missing"), statePath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScheduleState(statePath); err == nil {
		t.Fatal("schedule state symlink was accepted")
	}
}

func TestServiceRecoveryJournalRestartsPriorActiveUnitsIdempotently(t *testing.T) {
	root := scheduleTestDir(t)
	statePath := filepath.Join(root, "state.json")
	state := ScheduleState{Version: ScheduleStateVersion, Backups: []ScheduledBackup{}, Recovery: &ServiceRecoveryRecord{
		HomeOSWasActive: true, HostWasActive: true, StartedAt: time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC),
		BootID: testBootID(t),
	}}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "inactive", "homeos-host.service": "inactive"}}
	if err := RestorePriorServices(context.Background(), statePath, state, units); err != nil {
		t.Fatal(err)
	}
	want := []string{"state:homeos-host.service", "start:homeos-host.service", "state:homeos.service", "start:homeos.service"}
	if strings.Join(units.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("service recovery order = %#v, want %#v", units.calls, want)
	}
	loaded, err := LoadScheduleState(statePath)
	if err != nil || loaded.Recovery != nil {
		t.Fatalf("completed recovery journal was retained: %#v, %v", loaded, err)
	}
	before := len(units.calls)
	if err := RestorePriorServices(context.Background(), statePath, loaded, units); err != nil || len(units.calls) != before {
		t.Fatalf("recovery was not idempotent: calls=%#v err=%v", units.calls, err)
	}
}

func TestServiceRecoveryDoesNotOverrideStateFromAnEarlierBoot(t *testing.T) {
	root := scheduleTestDir(t)
	statePath := filepath.Join(root, "state.json")
	state := ScheduleState{Version: ScheduleStateVersion, Backups: []ScheduledBackup{}, Recovery: &ServiceRecoveryRecord{
		HomeOSWasActive: true, HostWasActive: true, StartedAt: time.Now().UTC(), BootID: "00000000-0000-0000-0000-000000000000",
	}}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "inactive", "homeos-host.service": "inactive"}}
	if err := RestorePriorServices(context.Background(), statePath, state, units); err != nil {
		t.Fatal(err)
	}
	if len(units.calls) != 0 {
		t.Fatalf("stale recovery marker changed current-boot service state: %#v", units.calls)
	}
	loaded, err := LoadScheduleState(statePath)
	if err != nil || loaded.Recovery != nil {
		t.Fatalf("stale recovery marker was not cleared: %#v, %v", loaded, err)
	}
}

func testBootID(t *testing.T) string {
	t.Helper()
	value, err := currentBootID()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestScheduledBackupRetentionIsPerAppAndUsesRecordedDirectoryIdentity(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	created := time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC)
	state := ScheduleState{Version: ScheduleStateVersion}
	for i := 1; i <= 3; i++ {
		state.Backups = append(state.Backups, makeScheduledTestBackup(t, backupRoot,
			"homeos-20261115T02000"+string(rune('0'+i))+"Z-000000000000000"+string(rune('0'+i)), "minecraft", created.Add(time.Duration(i)*time.Hour)))
	}
	other := makeScheduledTestBackup(t, backupRoot, "homeos-20261115T060000Z-0000000000000004", "files", created.Add(4*time.Hour))
	state.Backups = append(state.Backups, other)
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	if err := PruneScheduledBackups(backupRoot, statePath, 2); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadScheduleState(statePath)
	if err != nil || len(loaded.Backups) != 3 {
		t.Fatalf("retained state = %#v, %v", loaded, err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, state.Backups[0].BackupName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest over-limit backup remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, other.BackupName)); err != nil {
		t.Fatalf("another app backup was pruned: %v", err)
	}

	pending := makeScheduledTestBackup(t, backupRoot, "homeos-20261115T070000Z-0000000000000005", "minecraft", created.Add(5*time.Hour))
	pending.PendingDelete = true
	loaded.Backups = append(loaded.Backups, pending)
	if err := SaveScheduleState(statePath, loaded); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(backupRoot, pending.BackupName)); err != nil {
		t.Fatal(err)
	}
	if err := PruneScheduledBackups(backupRoot, statePath, 2); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadScheduleState(statePath)
	if err != nil || len(loaded.Backups) != 3 {
		t.Fatalf("missing pending backup was not reconciled: %#v, %v", loaded, err)
	}
}

func TestScheduledBackupPrunePreservesChangedDirectoryIdentity(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "homeos-20261115T020000Z-0000000000000001"
	backup := makeScheduledTestBackup(t, backupRoot, name)
	backup.PendingDelete = true
	if err := os.Rename(filepath.Join(backupRoot, name), filepath.Join(backupRoot, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(backupRoot, name), 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	if err := SaveScheduleState(statePath, ScheduleState{Version: ScheduleStateVersion, Backups: []ScheduledBackup{backup}}); err != nil {
		t.Fatal(err)
	}
	if err := PruneScheduledBackups(backupRoot, statePath, 2); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("replacement backup directory was not preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, name)); err != nil {
		t.Fatalf("replacement backup directory was removed: %v", err)
	}
}

func TestScheduledBackupPruneStateWriteInterruptionIsRepeatable(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	created := time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC)
	state := ScheduleState{Version: ScheduleStateVersion}
	for index := 1; index <= 3; index++ {
		name := "homeos-20261115T02000" + string(rune('0'+index)) + "Z-000000000000000" + string(rune('0'+index))
		state.Backups = append(state.Backups, makeScheduledTestBackup(t, backupRoot, name, "minecraft", created.Add(time.Duration(index)*time.Hour)))
	}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	oldest := filepath.Join(backupRoot, state.Backups[0].BackupName)
	writeFailure := errors.New("injected state-write interruption")

	// Failure to persist delete intent must not remove any backup.
	if err := pruneScheduledBackups(backupRoot, statePath, 2,
		func(string, ScheduleState) error { return writeFailure }, removeScheduledBackupAt); !errors.Is(err, writeFailure) {
		t.Fatalf("initial intent write failure = %v", err)
	}
	if _, err := os.Stat(oldest); err != nil {
		t.Fatalf("backup was removed before delete intent was durable: %v", err)
	}

	// Failure to persist completion leaves a pending record. A retry recognizes
	// the already-removed directory and completes the journal transition.
	saves := 0
	err := pruneScheduledBackups(backupRoot, statePath, 2, func(path string, next ScheduleState) error {
		saves++
		if saves == 2 {
			return writeFailure
		}
		return SaveScheduleState(path, next)
	}, removeScheduledBackupAt)
	if !errors.Is(err, writeFailure) {
		t.Fatalf("completion write failure = %v", err)
	}
	if _, err := os.Stat(oldest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest over-limit backup was not removed after durable intent: %v", err)
	}
	pending, err := LoadScheduleState(statePath)
	if err != nil || len(pending.Backups) != 3 || !pending.Backups[0].PendingDelete {
		t.Fatalf("interrupted completion was not left recoverable: %#v, %v", pending, err)
	}
	if err := PruneScheduledBackups(backupRoot, statePath, 2); err != nil {
		t.Fatalf("retry after interrupted state write: %v", err)
	}
	completed, err := LoadScheduleState(statePath)
	if err != nil || len(completed.Backups) != 2 {
		t.Fatalf("retry did not complete retention journal: %#v, %v", completed, err)
	}
}

func TestScheduledBackupPruneDeleteInterruptionKeepsDurableIntent(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	created := time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC)
	state := ScheduleState{Version: ScheduleStateVersion}
	for index := 1; index <= 3; index++ {
		name := "homeos-20261115T03000" + string(rune('0'+index)) + "Z-000000000000000" + string(rune('0'+index))
		state.Backups = append(state.Backups, makeScheduledTestBackup(t, backupRoot, name, "minecraft", created.Add(time.Duration(index)*time.Hour)))
	}
	if err := SaveScheduleState(statePath, state); err != nil {
		t.Fatal(err)
	}
	deleteFailure := errors.New("injected directory-delete interruption")
	err := pruneScheduledBackups(backupRoot, statePath, 2, SaveScheduleState,
		func(int, ScheduledBackup) error { return deleteFailure })
	if !errors.Is(err, deleteFailure) {
		t.Fatalf("directory-delete interruption = %v", err)
	}
	pending, err := LoadScheduleState(statePath)
	if err != nil || len(pending.Backups) != 3 || !pending.Backups[0].PendingDelete {
		t.Fatalf("delete interruption did not preserve durable intent: %#v, %v", pending, err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, pending.Backups[0].BackupName)); err != nil {
		t.Fatalf("injected delete failure unexpectedly removed the backup: %v", err)
	}
	if err := PruneScheduledBackups(backupRoot, statePath, 2); err != nil {
		t.Fatalf("retry after interrupted directory delete: %v", err)
	}
	completed, err := LoadScheduleState(statePath)
	if err != nil || len(completed.Backups) != 2 {
		t.Fatalf("retry did not complete interrupted delete: %#v, %v", completed, err)
	}
}

func TestScheduledBackupPruneRefusesNestedMount(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "homeos-20261115T020000Z-0000000000000001"
	backup := makeScheduledTestBackup(t, backupRoot, name)
	backup.PendingDelete = true
	nested := filepath.Join(backupRoot, name, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", nested, "tmpfs", 0, "size=1m,mode=700"); err != nil {
		t.Skipf("nested tmpfs mount is unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(nested, 0); err != nil {
			t.Errorf("unmount disposable nested tmpfs: %v", err)
		}
	})
	marker := filepath.Join(nested, "preserve-me")
	if err := os.WriteFile(marker, []byte("mounted data"), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	if err := SaveScheduleState(statePath, ScheduleState{Version: ScheduleStateVersion, Backups: []ScheduledBackup{backup}}); err != nil {
		t.Fatal(err)
	}
	if err := PruneScheduledBackups(backupRoot, statePath, 2); err == nil || !strings.Contains(err.Error(), "mount boundary") {
		t.Fatalf("nested mount was not rejected: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "mounted data" {
		t.Fatalf("mounted data was changed or removed: %q, %v", data, err)
	}
}

func TestSchedulerRestoresPriorServicesOnBackupFailure(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "active", "homeos-host.service": "active"}}
	backups := &fakeScheduledRunner{root: backupRoot, errFor: map[string]error{"minecraft": errors.New("app must already be stopped")}}
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft", "files"}, RetainPerApp: 4},
		StatePath: statePath, Units: units, Backups: backups, EffectiveUID: func() int { return 0 },
		openBackupRoot: func(string) (int, error) { return openAbsoluteDirectory(backupRoot) },
		pruneBackups:   func(_, _ string, _ int) error { return nil }}
	if err := scheduler.Run(context.Background()); err == nil {
		t.Fatal("failed app backup was reported as successful")
	}
	wantCalls := []string{"state:homeos.service", "state:homeos-host.service", "stop:homeos.service", "stop:homeos-host.service",
		"state:homeos-host.service", "start:homeos-host.service", "state:homeos.service", "start:homeos.service"}
	if strings.Join(units.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("service coordination order = %#v, want %#v", units.calls, wantCalls)
	}
	if len(backups.created) != 2 || backups.created[0] != "minecraft" || backups.created[1] != "files" {
		t.Fatalf("scheduler did not continue through the selected apps: %#v", backups.created)
	}
	if _, err := LoadScheduleState(statePath); err != nil {
		t.Fatalf("successful sibling backup was not journaled: %v", err)
	}
}

func TestSchedulerContinuesAppBackupsWhenMetadataBackupFails(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "active", "homeos-host.service": "active"}}
	backups := &fakeMetadataScheduledRunner{fakeScheduledRunner: &fakeScheduledRunner{root: backupRoot}, metadataErr: errors.New("key unavailable")}
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft", "files"}, RetainPerApp: 4, MetadataRetain: 4},
		StatePath: statePath, Units: units, Backups: backups, EffectiveUID: func() int { return 0 },
		openBackupRoot: func(string) (int, error) { return openAbsoluteDirectory(backupRoot) },
		pruneBackups:   func(string, string, int) error { return nil }}
	if err := scheduler.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "metadata backup failed") {
		t.Fatalf("metadata failure was not reported: %v", err)
	}
	if len(backups.created) != 2 || backups.created[0] != "minecraft" || backups.created[1] != "files" {
		t.Fatalf("app backups did not continue after metadata failure: %#v", backups.created)
	}
	if !backups.metadataCalled {
		t.Fatal("scheduled metadata backup was not attempted")
	}
}

func TestSchedulerJournalsMetadataBeforeSelectedAppBackups(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	metadataName := "homeos-db-20261115T020000Z-0123456789abcdef"
	backups := &fakeMetadataScheduledRunner{fakeScheduledRunner: &fakeScheduledRunner{root: backupRoot}, metadataName: metadataName}
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "inactive", "homeos-host.service": "inactive"}}
	statePath := filepath.Join(root, "state.json")
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft"}, RetainPerApp: 4, MetadataRetain: 4},
		StatePath: statePath, Units: units, Backups: backups, EffectiveUID: func() int { return 0 },
		openBackupRoot:       func(string) (int, error) { return openAbsoluteDirectory(backupRoot) },
		pruneBackups:         func(string, string, int) error { return nil },
		pruneMetadataBackups: func(string, string, int) error { return nil }}
	if err := scheduler.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(backups.events, ",") != "metadata,minecraft" {
		t.Fatalf("backup operation order = %#v", backups.events)
	}
	state, err := LoadScheduleState(statePath)
	if err != nil || len(state.MetadataBackups) != 1 || state.MetadataBackups[0].BackupName != metadataName || len(state.Backups) != 1 {
		t.Fatalf("scheduled metadata/app backups were not journaled: %#v, %v", state, err)
	}
}

func TestSchedulerRestoresPriorServicesWhenStoppingHelperFails(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "active", "homeos-host.service": "active"}, errStop: "homeos-host.service"}
	backups := &fakeScheduledRunner{root: backupRoot}
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft"}, RetainPerApp: 4},
		StatePath: filepath.Join(root, "state.json"), Units: units, Backups: backups, EffectiveUID: func() int { return 0 }}
	if err := scheduler.Run(context.Background()); err == nil {
		t.Fatal("helper stop failure was ignored")
	}
	wantCalls := []string{"state:homeos.service", "state:homeos-host.service", "stop:homeos.service", "stop:homeos-host.service",
		"state:homeos-host.service", "state:homeos.service", "start:homeos.service"}
	if strings.Join(units.calls, ",") != strings.Join(wantCalls, ",") || len(backups.created) != 0 {
		t.Fatalf("stop failure handling calls=%#v backups=%#v", units.calls, backups.created)
	}
}

func TestSchedulerLeavesInitiallyInactiveServiceInactive(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "inactive", "homeos-host.service": "active"}}
	backups := &fakeScheduledRunner{root: backupRoot, errFor: map[string]error{"minecraft": errors.New("stopped app required")}}
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft"}, RetainPerApp: 4},
		StatePath: filepath.Join(root, "state.json"), Units: units, Backups: backups, EffectiveUID: func() int { return 0 },
		openBackupRoot: func(string) (int, error) { return openAbsoluteDirectory(backupRoot) },
		pruneBackups:   func(string, string, int) error { return nil }}
	if err := scheduler.Run(context.Background()); err == nil {
		t.Fatal("failed selected app was reported as successful")
	}
	wantCalls := []string{"state:homeos.service", "state:homeos-host.service", "stop:homeos-host.service", "state:homeos-host.service", "start:homeos-host.service"}
	if strings.Join(units.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("inactive service was restarted or stopped: %#v", units.calls)
	}
}

func TestSchedulerRetainsRecoveryMarkerUntilEveryServiceRestarts(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "active", "homeos-host.service": "active"}, errStart: "homeos-host.service"}
	backups := &fakeScheduledRunner{root: backupRoot}
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft"}, RetainPerApp: 4},
		StatePath: statePath, Units: units, Backups: backups, EffectiveUID: func() int { return 0 },
		openBackupRoot: func(string) (int, error) { return openAbsoluteDirectory(backupRoot) },
		pruneBackups:   func(string, string, int) error { return nil }}
	for attempt := 1; attempt <= 2; attempt++ {
		if err := scheduler.Run(context.Background()); err == nil {
			t.Fatal("service restoration failure was reported as success")
		}
		state, err := LoadScheduleState(statePath)
		if err != nil || state.Recovery == nil {
			t.Fatalf("failed service restart attempt %d lost its recovery marker: %#v, %v", attempt, state, err)
		}
		if err := RestorePriorServices(context.Background(), statePath, state, units); err == nil {
			t.Fatalf("recovery attempt %d unexpectedly succeeded", attempt)
		}
		state, err = LoadScheduleState(statePath)
		if err != nil || state.Recovery == nil {
			t.Fatalf("repeated service-start failure %d cleared the recovery marker: %#v, %v", attempt, state, err)
		}
	}
	units.errStart = ""
	state, err := LoadScheduleState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := RestorePriorServices(context.Background(), statePath, state, units); err != nil {
		t.Fatal(err)
	}
	state, err = LoadScheduleState(statePath)
	if err != nil || state.Recovery != nil {
		t.Fatalf("successful retry did not clear the recovery marker: %#v, %v", state, err)
	}
}

func TestSchedulerCancellationUsesUncanceledCleanupContext(t *testing.T) {
	root := scheduleTestDir(t)
	backupRoot := filepath.Join(root, "backups")
	if err := os.Mkdir(backupRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "state.json")
	units := &fakeScheduleUnits{states: map[string]string{"homeos.service": "active", "homeos-host.service": "active"}}
	ctx, cancel := context.WithCancel(context.Background())
	runner := cancelingScheduledRunner{cancel: cancel}
	scheduler := Scheduler{Config: ScheduleConfig{Version: 1, BackupRoot: DefaultScheduledBackupRoot,
		RecipientFile: "/etc/homeos/backup-recipients.txt", AppIDs: []string{"minecraft", "files"}, RetainPerApp: 4},
		StatePath: statePath, Units: units, Backups: runner, EffectiveUID: func() int { return 0 },
		openBackupRoot: func(string) (int, error) { return openAbsoluteDirectory(backupRoot) },
		pruneBackups:   func(string, string, int) error { return nil }}
	if err := scheduler.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scheduler returned %v", err)
	}
	if ctx.Err() != context.Canceled {
		t.Fatal("test context was not canceled")
	}
	wantCalls := []string{"state:homeos.service", "state:homeos-host.service", "stop:homeos.service", "stop:homeos-host.service",
		"state:homeos-host.service", "start:homeos-host.service", "state:homeos.service", "start:homeos.service"}
	if strings.Join(units.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("cancellation cleanup did not restore prior service state: %#v", units.calls)
	}
	state, err := LoadScheduleState(statePath)
	if err != nil || state.Recovery != nil {
		t.Fatalf("successful cancellation cleanup retained its recovery marker: %#v, %v", state, err)
	}
}

type cancelingScheduledRunner struct{ cancel context.CancelFunc }

func (r cancelingScheduledRunner) Preflight(context.Context, ScheduleConfig) error { return nil }

func (r cancelingScheduledRunner) Create(ctx context.Context, _, _ string) (string, error) {
	r.cancel()
	return "", ctx.Err()
}

type fakeScheduleUnits struct {
	states   map[string]string
	calls    []string
	errStop  string
	errStart string
}

func (u *fakeScheduleUnits) ActiveState(_ context.Context, unit string) (string, error) {
	u.calls = append(u.calls, "state:"+unit)
	return u.states[unit], nil
}

func (u *fakeScheduleUnits) Stop(_ context.Context, unit string) error {
	u.calls = append(u.calls, "stop:"+unit)
	if u.errStop == unit {
		return errors.New("injected stop failure")
	}
	u.states[unit] = "inactive"
	return nil
}

func (u *fakeScheduleUnits) Start(_ context.Context, unit string) error {
	u.calls = append(u.calls, "start:"+unit)
	if u.errStart == unit {
		return errors.New("injected start failure")
	}
	u.states[unit] = "active"
	return nil
}

type fakeScheduledRunner struct {
	errFor  map[string]error
	created []string
	root    string
}

type fakeMetadataScheduledRunner struct {
	*fakeScheduledRunner
	metadataErr    error
	metadataCalled bool
	metadataName   string
	events         []string
}

func (r *fakeMetadataScheduledRunner) CreateMetadata(_ context.Context, root string) (string, error) {
	r.metadataCalled = true
	r.events = append(r.events, "metadata")
	if r.metadataErr != nil {
		return "", r.metadataErr
	}
	if r.fakeScheduledRunner.root != "" {
		root = r.fakeScheduledRunner.root
	}
	path := filepath.Join(root, r.metadataName)
	if err := os.Mkdir(path, 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func (r *fakeMetadataScheduledRunner) Create(ctx context.Context, appID, outputDir string) (string, error) {
	r.events = append(r.events, appID)
	return r.fakeScheduledRunner.Create(ctx, appID, outputDir)
}

func (r *fakeScheduledRunner) Preflight(context.Context, ScheduleConfig) error { return nil }

func (r *fakeScheduledRunner) Create(_ context.Context, appID, _ string) (string, error) {
	r.created = append(r.created, appID)
	if err := r.errFor[appID]; err != nil {
		return "", err
	}
	if r.root == "" {
		return "", errors.New("fake backup root is unset")
	}
	name := "homeos-20261115T020000Z-" + strings.Repeat("0", 15) + string(rune('0'+len(r.created)))
	path := filepath.Join(r.root, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func scheduleTestDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("schedule file tests require root-owned protected directories")
	}
	path, err := os.MkdirTemp("/root", "homeos-schedule-test-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(path) })
	return path
}

func writeScheduleFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func makeScheduledTestBackup(t *testing.T, root, name string, optional ...any) ScheduledBackup {
	t.Helper()
	appID := "minecraft"
	createdAt := time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC)
	if len(optional) > 0 {
		appID = optional[0].(string)
	}
	if len(optional) > 1 {
		createdAt = optional[1].(time.Time)
	}
	path := filepath.Join(root, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	return ScheduledBackup{AppID: appID, BackupName: name, CreatedAt: createdAt, Device: uint64(stat.Dev), Inode: stat.Ino}
}

func makeScheduledMetadataTestBackup(t *testing.T, root, name string, created time.Time) ScheduledMetadataBackup {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	return ScheduledMetadataBackup{BackupName: name, CreatedAt: created, Device: uint64(stat.Dev), Inode: stat.Ino}
}
