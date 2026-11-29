//go:build linux

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"homeos/internal/appbackup"
	"homeos/internal/config"
	_ "modernc.org/sqlite"
)

type fixtureLiveUnits struct {
	active map[string]string
	masked map[string]bool
	log    []string
}

func TestLiveModeFlagContractsHaveFixedTargetsAndExplicitConfirmation(t *testing.T) {
	defaults := liveModeOptions{Database: filepath.Join(config.DefaultStateDir, liveDBName),
		Recipient: "/etc/homeos/backup-recipients.txt", SigningKey: appbackup.DefaultSigningKeyPath, TrustDir: appbackup.DefaultSigningKeysDir}
	valid := func(mode string) liveModeOptions {
		options := defaults
		options.Mode = mode
		switch mode {
		case "restore-live":
			options.Bundle, options.Identity, options.Confirm = "/backups/fixture", "/offline/identity", true
		case "rollback-live", "accept-live":
			options.Confirm = true
		}
		return options
	}
	for _, mode := range []string{"restore-live", "recover-live", "rollback-live", "accept-live"} {
		if err := validateLiveModeOptions(valid(mode)); err != nil {
			t.Errorf("valid %s flags rejected: %v", mode, err)
		}
	}
	tests := []struct {
		name string
		edit func(*liveModeOptions)
	}{
		{"restore missing confirmation", func(o *liveModeOptions) { o.Confirm = false }},
		{"restore missing identity", func(o *liveModeOptions) { o.Identity = "" }},
		{"restore output override", func(o *liveModeOptions) { o.Output = "/tmp/elsewhere.db" }},
		{"database target override", func(o *liveModeOptions) { o.Database = "/tmp/elsewhere.db" }},
		{"recipient override", func(o *liveModeOptions) { o.Recipient = "/tmp/recipient" }},
		{"trust override", func(o *liveModeOptions) { o.TrustDir = "/tmp/trust" }},
		{"recovery accepts bundle", func(o *liveModeOptions) { o.Bundle = "/tmp/bundle" }},
		{"recovery accepts confirmation", func(o *liveModeOptions) { o.Confirm = true }},
		{"rollback missing confirmation", func(o *liveModeOptions) { o.Confirm = false }},
		{"accept has identity option", func(o *liveModeOptions) { o.Identity = "/tmp/identity" }},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			mode := "restore-live"
			if strings.HasPrefix(testCase.name, "recovery") {
				mode = "recover-live"
			} else if strings.HasPrefix(testCase.name, "rollback") {
				mode = "rollback-live"
			} else if strings.HasPrefix(testCase.name, "accept") {
				mode = "accept-live"
			}
			options := valid(mode)
			testCase.edit(&options)
			if err := validateLiveModeOptions(options); err == nil {
				t.Fatal("unsafe or incomplete live-mode flags were accepted")
			}
		})
	}
}

func TestProductionLiveRestoreConfigResolvesExactServiceOwnership(t *testing.T) {
	serviceUser, err := user.Lookup("homeos")
	if err != nil {
		t.Skipf("HomeOS package account is unavailable: %v", err)
	}
	backupGroup, err := user.LookupGroup("homeos-backup-read")
	if err != nil {
		t.Skipf("HomeOS backup-read package group is unavailable: %v", err)
	}
	uid, err := strconv.ParseUint(serviceUser.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.ParseUint(backupGroup.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	config, err := productionLiveRestoreConfig()
	if err != nil || config.expectedUID != uint32(uid) || config.expectedGID != uint32(gid) {
		t.Fatalf("production ownership=%d:%d err=%v, want %d:%d", config.expectedUID, config.expectedGID, err, uid, gid)
	}
}

func newFixtureLiveUnits() *fixtureLiveUnits {
	return &fixtureLiveUnits{active: map[string]string{"homeos.service": "inactive", "homeos-host.service": "inactive"}, masked: map[string]bool{}}
}
func (f *fixtureLiveUnits) ActiveState(_ context.Context, unit string) (string, error) {
	f.log = append(f.log, "state:"+unit)
	return f.active[unit], nil
}
func (f *fixtureLiveUnits) RuntimeMasked(_ context.Context, unit string) (bool, error) {
	f.log = append(f.log, "masked:"+unit)
	return f.masked[unit], nil
}
func (f *fixtureLiveUnits) MaskRuntime(_ context.Context, unit string) error {
	f.log = append(f.log, "mask:"+unit)
	f.masked[unit] = true
	return nil
}
func (f *fixtureLiveUnits) UnmaskRuntime(_ context.Context, unit string) error {
	f.log = append(f.log, "unmask:"+unit)
	f.masked[unit] = false
	return nil
}

type liveRestoreFixture struct {
	config      liveRestoreConfig
	bundle      string
	identity    string
	stateDB     string
	backupRoot  string
	transaction string
}

func newLiveRestoreFixture(t *testing.T) liveRestoreFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("live database recovery fixtures require root ownership changes")
	}
	root, err := os.MkdirTemp("/root", "homeos-live-db-restore-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const fixtureUID = 65534
	const fixtureGID = 65534
	if err := writeFixtureDB(t, filepath.Join(stateDir, liveDBName), "old-live-row", fixtureUID, fixtureGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(stateDir, fixtureUID, fixtureGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(root, "keys")
	trust := filepath.Join(root, "trust")
	output := filepath.Join(root, "backups")
	sourceDir := filepath.Join(root, "source")
	lockDir := filepath.Join(root, "lock")
	for _, path := range []string{keys, trust, output, sourceDir, lockDir} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	recipientFile, identityFile, signingKey, trustDir := databaseBackupKeys(t, keys, trust)
	if _, err := appbackup.LoadAgeRecipients(recipientFile); err != nil {
		t.Fatalf("read disposable age recipients: %v", err)
	}
	sourceDB := filepath.Join(sourceDir, liveDBName)
	if err := writeFixtureDB(t, sourceDB, "new-backup-row", fixtureUID, fixtureGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(sourceDir, fixtureUID, fixtureGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sourceDir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	bundle, err := createEncryptedDatabaseBackup(context.Background(), sourceDB, output, recipientFile, signingKey)
	if err != nil {
		t.Fatalf("create encrypted fixture bundle: %v", err)
	}
	return liveRestoreFixture{config: liveRestoreConfig{
		stateDir: stateDir, lockPath: filepath.Join(lockDir, "scheduler.lock"), trustDir: trustDir,
		expectedUID: fixtureUID, expectedGID: fixtureGID, units: newFixtureLiveUnits(),
	}, bundle: bundle, identity: identityFile, stateDB: filepath.Join(stateDir, liveDBName), backupRoot: root}
}

func writeFixtureDB(t *testing.T, path, value string, uid, gid int) error {
	t.Helper()
	database, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	if _, err := database.Exec(`CREATE TABLE fixture(value TEXT NOT NULL); INSERT INTO fixture(value) VALUES(?)`, value); err != nil {
		database.Close()
		return err
	}
	if err := database.Close(); err != nil {
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, 0o640)
}

func fixtureDBValue(t *testing.T, path string) string {
	t.Helper()
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var value string
	if err := database.QueryRow("SELECT value FROM fixture").Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestLiveDatabaseRestoreCommitRollbackAndAccept(t *testing.T) {
	f := newLiveRestoreFixture(t)
	if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
		t.Fatalf("initial live row = %q", got)
	}
	if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err != nil {
		t.Fatalf("restore live fixture: %v", err)
	}
	if got := fixtureDBValue(t, f.stateDB); got != "new-backup-row" {
		t.Fatalf("restored live row = %q", got)
	}
	journal, err := readFixtureLiveJournal(t, f.config.stateDir)
	if err != nil || journal.Phase != livePhaseCommitted || journal.MaskHeld {
		t.Fatalf("committed journal = %#v, err=%v", journal, err)
	}
	rollback := filepath.Join(f.config.stateDir, journal.BackupName)
	if got := fixtureDBValue(t, rollback); got != "old-live-row" {
		t.Fatalf("retained rollback row = %q", got)
	}
	info, err := os.Stat(f.stateDB)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("restored database mode=%v err=%v", info.Mode(), err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 65534 || stat.Gid != 65534 {
		t.Fatalf("restored database owner=%v", info.Sys())
	}
	units := f.config.units.(*fixtureLiveUnits)
	if units.masked["homeos.service"] || units.masked["homeos-host.service"] || units.active["homeos.service"] != "inactive" {
		t.Fatalf("restore changed service state: %#v", units)
	}
	if err := rollbackLiveDatabase(context.Background(), f.config); err != nil {
		t.Fatalf("rollback live fixture: %v", err)
	}
	if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
		t.Fatalf("rolled-back live row = %q", got)
	}
	journal, err = readFixtureLiveJournal(t, f.config.stateDir)
	if err != nil || journal.Phase != livePhaseRolled {
		t.Fatalf("rolled-back journal = %#v, err=%v", journal, err)
	}
	if got := fixtureDBValue(t, filepath.Join(f.config.stateDir, journal.BackupName)); got != "new-backup-row" {
		t.Fatalf("retained replaced database row = %q", got)
	}
	if err := acceptLiveDatabase(context.Background(), f.config); err != nil {
		t.Fatalf("accept rollback fixture: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("accept left transaction journal: %v", err)
	}
}

func TestLiveDatabaseRestoreInterruptedExchangeRecoversOldDatabase(t *testing.T) {
	f := newLiveRestoreFixture(t)
	f.config.fault = func(point string) error {
		if point == "exchanged" {
			return errors.New("simulated process interruption after atomic exchange")
		}
		return nil
	}
	if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil || !strings.Contains(err.Error(), "simulated process interruption") {
		t.Fatalf("faulted restore error = %v", err)
	}
	if got := fixtureDBValue(t, f.stateDB); got != "new-backup-row" {
		t.Fatalf("fixture should reflect exchange boundary before recovery: %q", got)
	}
	f.config.fault = nil
	if err := recoverLiveDatabase(context.Background(), f.config); err != nil {
		t.Fatalf("recover interrupted exchange: %v", err)
	}
	if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
		t.Fatalf("recovered live row = %q", got)
	}
	if _, err := os.Stat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery left journal: %v", err)
	}
	units := f.config.units.(*fixtureLiveUnits)
	if units.masked["homeos.service"] || units.masked["homeos-host.service"] {
		t.Fatalf("recovery left runtime masks: %#v", units.masked)
	}
}

func TestLiveDatabaseRestoreRecoveryAtDurableBoundaries(t *testing.T) {
	for _, testCase := range []struct {
		point string
		want  string
	}{
		{point: "runtime-masked", want: "old-live-row"},
		{point: "rollback-snapshot-synced", want: "old-live-row"},
		{point: "prepared", want: "old-live-row"},
		{point: "exchanged", want: "old-live-row"},
		{point: "exchange-durable", want: "old-live-row"},
		{point: "committed", want: "new-backup-row"},
	} {
		t.Run(testCase.point, func(t *testing.T) {
			f := newLiveRestoreFixture(t)
			f.config.fault = func(point string) error {
				if point == testCase.point {
					return errors.New("injected interruption")
				}
				return nil
			}
			if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
				t.Fatal("injected interruption did not stop restore")
			}
			f.config.fault = nil
			if err := recoverLiveDatabase(context.Background(), f.config); err != nil {
				t.Fatalf("recover after %s: %v", testCase.point, err)
			}
			if got := fixtureDBValue(t, f.stateDB); got != testCase.want {
				t.Fatalf("recovered live row = %q, want %q", got, testCase.want)
			}
			units := f.config.units.(*fixtureLiveUnits)
			if units.masked["homeos.service"] || units.masked["homeos-host.service"] {
				t.Fatalf("recovery left service masks: %#v", units.masked)
			}
		})
	}
}

func TestLiveDatabaseRecoveryRejectsActiveServicesAndAllowsHostStartupGate(t *testing.T) {
	t.Run("active helper blocks recovery", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		f.config.fault = func(point string) error {
			if point == "exchanged" {
				return errors.New("injected process exit")
			}
			return nil
		}
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("restore interruption was not injected")
		}
		f.config.fault = nil
		units := f.config.units.(*fixtureLiveUnits)
		units.active["homeos-host.service"] = "active"
		if err := recoverLiveDatabase(context.Background(), f.config); err == nil {
			t.Fatal("recovery proceeded while the host helper was active")
		}
		if got := fixtureDBValue(t, f.stateDB); got != "new-backup-row" {
			t.Fatalf("rejected recovery changed live DB: %q", got)
		}
	})
	t.Run("host ExecStartPre may recover before helper opens SQLite", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		f.config.fault = func(point string) error {
			if point == "exchanged" {
				return errors.New("injected process exit")
			}
			return nil
		}
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("restore interruption was not injected")
		}
		f.config.fault = nil
		units := f.config.units.(*fixtureLiveUnits)
		units.active["homeos-host.service"] = "activating"
		if err := recoverLiveDatabase(context.Background(), f.config); err != nil {
			t.Fatalf("host startup recovery failed: %v", err)
		}
		if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
			t.Fatalf("host startup recovery left wrong database: %q", got)
		}
	})
}

func TestLiveDatabaseRestoreRequiresExactServiceOwnership(t *testing.T) {
	t.Run("state directory owner or group mismatch", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		f.config.expectedUID++
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("wrong expected HomeOS owner was accepted")
		}
		if _, err := os.Lstat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ownership rejection wrote journal: %v", err)
		}
	})
	t.Run("database group mismatch", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		if err := os.Chown(f.stateDB, int(f.config.expectedUID), int(f.config.expectedGID-1)); err != nil {
			t.Fatal(err)
		}
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("database with the wrong backup-read group was accepted")
		}
		if _, err := os.Lstat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("database group rejection wrote journal: %v", err)
		}
	})
}

func TestLiveDatabaseRollbackAndAcceptRecoverAtInterruptedBoundaries(t *testing.T) {
	t.Run("rollback exchange", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err != nil {
			t.Fatal(err)
		}
		f.config.fault = func(point string) error {
			if point == "rollback-exchanged" {
				return errors.New("injected rollback interruption")
			}
			return nil
		}
		if err := rollbackLiveDatabase(context.Background(), f.config); err == nil {
			t.Fatal("rollback interruption was not injected")
		}
		f.config.fault = nil
		if err := recoverLiveDatabase(context.Background(), f.config); err != nil {
			t.Fatalf("recover interrupted rollback: %v", err)
		}
		if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
			t.Fatalf("recovered rollback row = %q", got)
		}
	})
	t.Run("accept after rollback removal", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err != nil {
			t.Fatal(err)
		}
		if err := rollbackLiveDatabase(context.Background(), f.config); err != nil {
			t.Fatal(err)
		}
		f.config.fault = func(point string) error {
			if point == "accept-rollback-removed" {
				return errors.New("injected accept interruption")
			}
			return nil
		}
		if err := acceptLiveDatabase(context.Background(), f.config); err == nil {
			t.Fatal("accept interruption was not injected")
		}
		f.config.fault = nil
		if err := recoverLiveDatabase(context.Background(), f.config); err != nil {
			t.Fatalf("recover interrupted accept: %v", err)
		}
		if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
			t.Fatalf("accepted old database changed: %q", got)
		}
		if _, err := os.Stat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("accept recovery left journal: %v", err)
		}
	})
}

func TestLiveDatabaseRestoreRejectsActiveUnitSidecarAndTamperedJournal(t *testing.T) {
	t.Run("tampered backup before state mutation", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		before, err := identityAtPath(f.stateDB)
		if err != nil {
			t.Fatal(err)
		}
		payload := filepath.Join(f.bundle, databaseBackupPayloadName)
		if err := os.WriteFile(payload, []byte("tampered backup"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("tampered backup was accepted")
		}
		after, err := identityAtPath(f.stateDB)
		if err != nil || before != after {
			t.Fatalf("tampered backup changed the live database: before=%#v after=%#v err=%v", before, after, err)
		}
		if _, err := os.Lstat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("tampered backup wrote a transaction journal: %v", err)
		}
		units := f.config.units.(*fixtureLiveUnits)
		if units.masked["homeos.service"] || units.masked["homeos-host.service"] {
			t.Fatalf("tampered backup masked HomeOS units: %#v", units.masked)
		}
	})
	t.Run("active service", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		units := f.config.units.(*fixtureLiveUnits)
		units.active["homeos.service"] = "active"
		before, err := identityAtPath(f.stateDB)
		if err != nil {
			t.Fatal(err)
		}
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("active HomeOS service was accepted")
		}
		after, err := identityAtPath(f.stateDB)
		if err != nil || before != after || units.masked["homeos.service"] {
			t.Fatalf("active unit rejection changed state: before=%#v after=%#v units=%#v err=%v", before, after, units, err)
		}
	})
	t.Run("maintenance lock contention", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		before, err := identityAtPath(f.stateDB)
		if err != nil {
			t.Fatal(err)
		}
		release, err := appbackup.AcquireMaintenanceLock(f.config.lockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("restore proceeded while the HomeOS maintenance lock was held")
		}
		after, err := identityAtPath(f.stateDB)
		if err != nil || before != after {
			t.Fatalf("lock contention changed the live database: before=%#v after=%#v err=%v", before, after, err)
		}
		if _, err := os.Lstat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lock contention wrote a transaction journal: %v", err)
		}
	})
	t.Run("sqlite sidecar", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		path := f.stateDB + "-wal"
		if err := os.WriteFile(path, []byte("unresolved sidecar"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err == nil {
			t.Fatal("SQLite sidecar was accepted")
		}
		if _, err := os.Stat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sidecar rejection wrote journal: %v", err)
		}
	})
	t.Run("tampered journal", func(t *testing.T) {
		f := newLiveRestoreFixture(t)
		if err := restoreLiveDatabase(context.Background(), f.bundle, f.identity, f.config); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.config.stateDir, liveJournalName), []byte(`{"version":1,"unexpected":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverLiveDatabase(context.Background(), f.config); err == nil {
			t.Fatal("unknown journal field was accepted")
		}
		if got := fixtureDBValue(t, f.stateDB); got != "new-backup-row" {
			t.Fatalf("invalid journal changed live DB: %q", got)
		}
	})
}

func TestLiveDatabaseRestoreRefusesUnexpectedLiveChangeBeforeExchange(t *testing.T) {
	fixture := newLiveRestoreFixture(t)
	fixture.config.fault = func(point string) error {
		if point != "prepared" {
			return nil
		}
		return os.WriteFile(fixture.stateDB, []byte("unexpected external replacement"), 0o640)
	}
	if err := restoreLiveDatabase(context.Background(), fixture.bundle, fixture.identity, fixture.config); err == nil || !strings.Contains(err.Error(), "changed after the recovery snapshot") {
		t.Fatalf("restore did not reject an unexpected live database change: %v", err)
	}
	contents, err := os.ReadFile(fixture.stateDB)
	if err != nil || string(contents) != "unexpected external replacement" {
		t.Fatalf("unexpected live database was exchanged or lost: %q, %v", contents, err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(fixture.stateDB), liveJournalName)); err != nil {
		t.Fatalf("ambiguous transaction journal was removed instead of held for recovery: %v", err)
	}
	if !fixture.config.units.(*fixtureLiveUnits).masked["homeos.service"] || !fixture.config.units.(*fixtureLiveUnits).masked["homeos-host.service"] {
		t.Fatal("services were unmasked after the live database identity became ambiguous")
	}
}

func TestLiveDatabaseRestoreRefusesReplacedStateDirectoryPathBeforeExchange(t *testing.T) {
	fixture := newLiveRestoreFixture(t)
	movedState := fixture.config.stateDir + ".moved"
	fixture.config.fault = func(point string) error {
		if point != "prepared" {
			return nil
		}
		if err := os.Rename(fixture.config.stateDir, movedState); err != nil {
			return err
		}
		if err := os.Mkdir(fixture.config.stateDir, 0o750); err != nil {
			return err
		}
		if err := os.Chown(fixture.config.stateDir, int(fixture.config.expectedUID), int(fixture.config.expectedGID)); err != nil {
			return err
		}
		return os.Chmod(fixture.config.stateDir, 0o2750)
	}
	err := restoreLiveDatabase(context.Background(), fixture.bundle, fixture.identity, fixture.config)
	if err == nil || !strings.Contains(err.Error(), "state directory path changed before the database exchange") {
		t.Fatalf("restore did not reject a replaced state-directory path: %v", err)
	}
	if got := fixtureDBValue(t, filepath.Join(movedState, liveDBName)); got != "old-live-row" {
		t.Fatalf("pinned state directory was changed before exchange: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(fixture.config.stateDir, liveDBName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement state directory unexpectedly received a database: %v", err)
	}
	if err := os.Remove(fixture.config.stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(movedState, fixture.config.stateDir); err != nil {
		t.Fatal(err)
	}
	fixture.config.fault = nil
	if err := recoverLiveDatabase(context.Background(), fixture.config); err != nil {
		t.Fatalf("recover after restoring the original state-directory path: %v", err)
	}
	if got := fixtureDBValue(t, fixture.stateDB); got != "old-live-row" {
		t.Fatalf("recovered live database = %q", got)
	}
}

func TestHomeOSServiceRunsDatabaseRecoveryBeforeDaemon(t *testing.T) {
	unit, err := os.ReadFile("../../deploy/systemd/homeos.service")
	if err != nil {
		t.Fatal(err)
	}
	contents := string(unit)
	recovery := "ExecStartPre=+/usr/lib/homeos/homeos-db-backup --mode recover-live"
	daemon := "ExecStart=/usr/lib/homeos/homeosd"
	if !strings.Contains(contents, "Requires=homeos-host.service") || !strings.Contains(contents, "After=homeos-host.service") ||
		strings.Count(contents, recovery) != 1 || strings.Count(contents, daemon) != 1 || strings.Index(contents, recovery) > strings.Index(contents, daemon) {
		t.Fatalf("HomeOS recovery gate must run exactly once before daemon startup")
	}
}

func TestLiveRecoveryRequiresStoppedServicesOrHostPreStart(t *testing.T) {
	units := newFixtureLiveUnits()
	journal := liveRestoreJournal{Phase: livePhaseStaging, MaskHeld: true}
	if err := requireRecoveryUnitStates(context.Background(), units, journal); err == nil {
		t.Fatal("unmasked stopped units accepted interrupted recovery")
	}
	units.masked["homeos.service"] = true
	units.masked["homeos-host.service"] = true
	if err := requireRecoveryUnitStates(context.Background(), units, journal); err != nil {
		t.Fatalf("masked stopped units rejected recovery: %v", err)
	}
	units.active["homeos-host.service"] = "activating"
	units.masked["homeos.service"] = false
	units.masked["homeos-host.service"] = false
	if err := requireRecoveryUnitStates(context.Background(), units, journal); err != nil {
		t.Fatalf("host pre-start recovery rejected: %v", err)
	}
	units.active["homeos.service"] = "activating"
	if err := requireRecoveryUnitStates(context.Background(), units, journal); err == nil {
		t.Fatal("recovery accepted while API service was activating")
	}

	units = newFixtureLiveUnits()
	units.masked["homeos.service"] = true
	masking := liveRestoreJournal{Phase: livePhaseMasking, MaskHeld: true}
	if err := requireRecoveryUnitStates(context.Background(), units, masking); err != nil {
		t.Fatalf("partial transaction mask in masking phase rejected recovery: %v", err)
	}
	committed := liveRestoreJournal{Phase: livePhaseCommitted, MaskHeld: true}
	if err := requireRecoveryUnitStates(context.Background(), units, committed); err != nil {
		t.Fatalf("partial transaction mask before terminal-phase cleanup rejected recovery: %v", err)
	}
	if err := requireRecoveryUnitStates(context.Background(), units, journal); err == nil {
		t.Fatal("partial mask accepted for a phase that can mutate the live database")
	}
}

func TestLiveRecoveryCleansUpInterruptionAfterFirstRuntimeMask(t *testing.T) {
	f := newLiveRestoreFixture(t)
	const transactionID = "0123456789abcdef01234567"
	stageName, backupName, err := liveNames(transactionID)
	if err != nil {
		t.Fatal(err)
	}
	dirFD, err := openLiveStateDirectory(f.config.stateDir, f.config.expectedUID, f.config.expectedGID)
	if err != nil {
		t.Fatal(err)
	}
	oldLive, err := identityAt(dirFD, liveDBName)
	if err != nil {
		unix.Close(dirFD)
		t.Fatal(err)
	}
	journal := liveRestoreJournal{Version: 1, TransactionID: transactionID, Phase: livePhaseMasking,
		StageName: stageName, BackupName: backupName, OldLive: &oldLive, MaskHeld: true}
	if err := writeLiveJournal(dirFD, journal); err != nil {
		unix.Close(dirFD)
		t.Fatal(err)
	}
	if err := unix.Close(dirFD); err != nil {
		t.Fatal(err)
	}
	units := f.config.units.(*fixtureLiveUnits)
	units.masked["homeos.service"] = true
	if err := recoverLiveDatabase(context.Background(), f.config); err != nil {
		t.Fatalf("recover interrupted first mask operation: %v", err)
	}
	if units.masked["homeos.service"] || units.masked["homeos-host.service"] {
		t.Fatalf("recovery left a partial runtime mask: %#v", units.masked)
	}
	if got := fixtureDBValue(t, f.stateDB); got != "old-live-row" {
		t.Fatalf("partial-mask recovery changed live database: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(f.config.stateDir, liveJournalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial-mask recovery left its journal: %v", err)
	}
}

func TestHomeOSHostServiceRunsDatabaseRecoveryBeforeHelper(t *testing.T) {
	unit, err := os.ReadFile("../../deploy/systemd/homeos-host.service")
	if err != nil {
		t.Fatal(err)
	}
	contents := string(unit)
	recovery := "ExecStartPre=+/usr/lib/homeos/homeos-db-backup --mode recover-live"
	helper := "ExecStart=/usr/lib/homeos/homeos-host"
	if strings.Count(contents, recovery) != 1 || strings.Count(contents, helper) != 1 || strings.Index(contents, recovery) > strings.Index(contents, helper) {
		t.Fatalf("host-helper recovery gate must run exactly once before helper startup")
	}
}

func TestLiveDatabaseJournalRejectsMalformedAndUnsafeFiles(t *testing.T) {
	identity := liveFileIdentity{Device: 1, Inode: 2, Size: 3, SHA256: strings.Repeat("a", 64), UID: 0, GID: 0, Mode: 0o600}
	stageName, backupName, err := liveNames("0123456789abcdef01234567")
	if err != nil {
		t.Fatal(err)
	}
	valid := liveRestoreJournal{Version: 1, TransactionID: "0123456789abcdef01234567", Phase: livePhaseCommitted,
		StageName: stageName, BackupName: backupName, OldLive: &identity, NewLive: &identity, OldBackup: &identity}
	validData, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		data       []byte
		mode       os.FileMode
		owner      int
		symlink    bool
		hardlink   bool
		wantReject bool
	}{
		{name: "valid", data: validData, mode: 0o600},
		{name: "unknown field", data: append(append([]byte(nil), validData[:len(validData)-1]...), []byte(`,"unexpected":true}`)...), mode: 0o600, wantReject: true},
		{name: "trailing JSON", data: append(append([]byte(nil), validData...), []byte(` {}`)...), mode: 0o600, wantReject: true},
		{name: "invalid phase", data: []byte(strings.Replace(string(validData), `"committed"`, `"unknown"`, 1)), mode: 0o600, wantReject: true},
		{name: "exchange phase without mask ownership", data: []byte(strings.Replace(string(validData), `"committed"`, `"exchanged"`, 1)), mode: 0o600, wantReject: true},
		{name: "invalid transaction name", data: []byte(strings.Replace(string(validData), valid.TransactionID, "bad", 1)), mode: 0o600, wantReject: true},
		{name: "invalid digest", data: []byte(strings.Replace(string(validData), identity.SHA256, "xyz", 1)), mode: 0o600, wantReject: true},
		{name: "oversized", data: make([]byte, (16<<10)+1), mode: 0o600, wantReject: true},
		{name: "wrong mode", data: validData, mode: 0o644, wantReject: true},
		{name: "wrong owner", data: validData, mode: 0o600, owner: 65534, wantReject: true},
		{name: "symlink", symlink: true, wantReject: true},
		{name: "hard link", data: validData, mode: 0o600, hardlink: true, wantReject: true},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			root, err := os.MkdirTemp("/root", "homeos-live-journal-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(root) })
			path := filepath.Join(root, liveJournalName)
			if testCase.symlink {
				target := filepath.Join(root, "target")
				if err := os.WriteFile(target, validData, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, testCase.data, testCase.mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, testCase.mode); err != nil {
					t.Fatal(err)
				}
				if testCase.owner != 0 {
					if err := os.Chown(path, testCase.owner, testCase.owner); err != nil {
						t.Fatal(err)
					}
				}
				if testCase.hardlink {
					if err := os.Link(path, filepath.Join(root, "hardlink")); err != nil {
						t.Fatal(err)
					}
				}
			}
			dirFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(dirFD)
			_, err = readLiveJournal(dirFD)
			if testCase.wantReject && err == nil {
				t.Fatal("unsafe journal was accepted")
			}
			if !testCase.wantReject && err != nil {
				t.Fatalf("valid journal rejected: %v", err)
			}
		})
	}
}

func identityAtPath(path string) (liveFileIdentity, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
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

func readFixtureLiveJournal(t *testing.T, stateDir string) (liveRestoreJournal, error) {
	t.Helper()
	dirFD, err := unix.Open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return liveRestoreJournal{}, err
	}
	defer unix.Close(dirFD)
	return readLiveJournal(dirFD)
}
