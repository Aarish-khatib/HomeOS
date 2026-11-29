//go:build linux

package main

import (
	"bytes"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestDatabaseBackupCLIExecutesFixtureOnlyModes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("database backup CLI fixtures require root-owned protected paths")
	}
	root, err := os.MkdirTemp("/root", "homeos-db-backup-cli-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(root, "keys")
	trust := filepath.Join(root, "trust")
	backupOutput := filepath.Join(root, "encrypted")
	sourceDirectory := filepath.Join(root, "source")
	for _, path := range []string{keys, trust, backupOutput, sourceDirectory} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	recipientFile, identityFile, signingKey, trustDirectory := databaseBackupKeys(t, keys, trust)
	databasePath := filepath.Join(sourceDirectory, "homeos.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TABLE fixture(value TEXT NOT NULL); INSERT INTO fixture(value) VALUES ('fixture-cli-row')`); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(databasePath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sourceDirectory, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}

	snapshotPath := filepath.Join(root, "snapshot.db")
	if err := runDatabaseBackupCLI(t, "--mode", "snapshot", "--database", databasePath, "--output", snapshotPath); err != nil {
		t.Fatalf("snapshot CLI: %v", err)
	}
	assertDatabaseValue(t, snapshotPath, "fixture-cli-row")

	if err := runDatabaseBackupCLI(t, "--mode", "create", "--database", databasePath, "--output-dir", backupOutput,
		"--recipient-file", recipientFile, "--signing-key", signingKey); err != nil {
		t.Fatalf("create CLI: %v", err)
	}
	entries, err := os.ReadDir(backupOutput)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("encrypted backup output entries=%v err=%v", entries, err)
	}
	bundle := filepath.Join(backupOutput, entries[0].Name())
	if err := runDatabaseBackupCLI(t, "--mode", "verify", "--verify", bundle,
		"--identity-file", identityFile, "--trust-directory", trustDirectory); err != nil {
		t.Fatalf("verify CLI: %v", err)
	}
	restoredPath := filepath.Join(root, "restored.db")
	if err := runDatabaseBackupCLI(t, "--mode", "restore", "--verify", bundle,
		"--identity-file", identityFile, "--trust-directory", trustDirectory, "--output", restoredPath); err != nil {
		t.Fatalf("staging restore CLI: %v", err)
	}
	assertDatabaseValue(t, restoredPath, "fixture-cli-row")
	if err := runDatabaseBackupCLI(t, "--mode", "restore", "--verify", bundle,
		"--identity-file", identityFile, "--trust-directory", trustDirectory, "--output", restoredPath); err == nil {
		t.Fatal("restore CLI replaced an existing destination")
	}
}

func TestDatabaseBackupCLILiveModesRejectUnsafeArgumentsBeforeProductionConfig(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "restore without bundle and identity", args: []string{"--mode", "restore-live", "--confirm-live-database"}, want: "requires --verify"},
		{name: "recovery rejects confirmation", args: []string{"--mode", "recover-live", "--confirm-live-database"}, want: "accepts no backup"},
		{name: "rollback requires confirmation", args: []string{"--mode", "rollback-live"}, want: "requires only --confirm-live-database"},
		{name: "accept rejects identity", args: []string{"--mode", "accept-live", "--identity-file", "/tmp/identity", "--confirm-live-database"}, want: "requires only --confirm-live-database"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := runCLI(testCase.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("runCLI error=%v, want message containing %q", err, testCase.want)
			}
			if stdout.Len() != 0 {
				t.Fatalf("rejected live arguments produced success output %q", stdout.String())
			}
		})
	}
}

func TestDatabaseBackupExecutableWiresLiveModeValidationBeforeProductionConfig(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "homeos-db-backup")
	build := exec.Command("go", "build", "-o", executable, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture CLI: %v\n%s", err, output)
	}
	command := exec.Command(executable, "--mode", "restore-live", "--confirm-live-database")
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 1 {
		t.Fatalf("fixture CLI exit=%v stdout=%q stderr=%q, want exit status 1", err, stdout.String(), stderr.String())
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "homeos-db-backup: restore-live requires --verify") {
		t.Fatalf("fixture CLI output stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func runDatabaseBackupCLI(t *testing.T, args ...string) error {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := runCLI(args, &stdout, &stderr); err != nil {
		return err
	}
	if stderr.Len() != 0 || stdout.Len() == 0 {
		t.Fatalf("CLI output stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	return nil
}

func assertDatabaseValue(t *testing.T, path, want string) {
	t.Helper()
	database, err := sql.Open("sqlite", sqliteURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var got string
	if err := database.QueryRow("SELECT value FROM fixture").Scan(&got); err != nil || got != want {
		t.Fatalf("database value=%q err=%v, want %q", got, err, want)
	}
}
