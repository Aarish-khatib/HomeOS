//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"homeos/internal/appbackup"
)

const (
	systemctlPath      = "/usr/bin/systemctl"
	appBackupCommand   = "/usr/lib/homeos/homeos-app-backup"
	backupSchedulePath = appbackup.DefaultScheduleConfigPath
	backupStatePath    = appbackup.DefaultScheduleStatePath
	unitCommandTimeout = 90 * time.Second
)

var databaseBackupCommand = "/usr/lib/homeos/homeos-db-backup"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "homeos-app-backup-scheduler: %v\n", err)
		os.Exit(1)
	}
	if len(os.Args) == 2 && os.Args[1] == "--recover-services" {
		fmt.Println("HomeOS service recovery completed.")
	} else {
		fmt.Println("Scheduled app backups completed.")
	}
}

func run() error {
	if os.Geteuid() != 0 {
		return errors.New("scheduled backups require root")
	}
	recover := len(os.Args) == 2 && os.Args[1] == "--recover-services"
	if !recover && len(os.Args) != 1 {
		return errors.New("scheduled backup command accepts no arguments")
	}
	unlock, err := acquireScheduleLock(backupStatePath)
	if err != nil {
		return err
	}
	defer unlock()
	if recover {
		return recoverServices(context.Background(), backupStatePath, SystemdUnits{})
	}
	return runWith(context.Background(), backupSchedulePath, backupStatePath, SystemdUnits{}, &commandBackupRunner{})
}

func acquireScheduleLock(statePath string) (func(), error) {
	if !filepath.IsAbs(statePath) || filepath.Clean(statePath) != statePath {
		return nil, errors.New("backup schedule state path is invalid")
	}
	return appbackup.AcquireMaintenanceLock(filepath.Join(filepath.Dir(statePath), "scheduler.lock"))
}

func recoverServices(ctx context.Context, statePath string, units appbackup.UnitController) error {
	state, err := appbackup.LoadScheduleState(statePath)
	if err != nil {
		return err
	}
	return appbackup.RestorePriorServices(ctx, statePath, state, units)
}

func runWith(ctx context.Context, configPath, statePath string, units appbackup.UnitController, backups appbackup.ScheduledBackupRunner) error {
	config, err := appbackup.LoadScheduleConfig(configPath)
	if err != nil {
		return err
	}
	return (appbackup.Scheduler{Config: config, StatePath: statePath, Units: units, Backups: backups,
		StopTimeout: unitCommandTimeout, StartTimeout: unitCommandTimeout}).Run(ctx)
}

type SystemdUnits struct {
	Binary string
}

func (s SystemdUnits) commandPath() string {
	if s.Binary == "" {
		return systemctlPath
	}
	return s.Binary
}

func (s SystemdUnits) ActiveState(ctx context.Context, unit string) (string, error) {
	if !validHomeOSUnit(unit) {
		return "", errors.New("scheduled backup requested an unsupported service")
	}
	command := exec.CommandContext(ctx, s.commandPath(), "show", "--property=ActiveState", "--value", unit)
	output, err := command.Output()
	if err != nil {
		return "", errors.New("could not read HomeOS service state")
	}
	return strings.TrimSpace(string(output)), nil
}

func (s SystemdUnits) Stop(ctx context.Context, unit string) error {
	return s.change(ctx, "stop", unit)
}

func (s SystemdUnits) Start(ctx context.Context, unit string) error {
	return s.change(ctx, "start", unit)
}

func (s SystemdUnits) change(ctx context.Context, action, unit string) error {
	if action != "start" && action != "stop" || !validHomeOSUnit(unit) {
		return errors.New("scheduled backup requested an unsupported service operation")
	}
	command := exec.CommandContext(ctx, s.commandPath(), action, unit)
	if err := command.Run(); err != nil {
		return errors.New("HomeOS service state change failed")
	}
	return nil
}

func validHomeOSUnit(unit string) bool {
	return unit == "homeos.service" || unit == "homeos-host.service"
}

type commandBackupRunner struct {
	checkedConfig appbackup.ScheduleConfig
	preflighted   bool
}

func (r *commandBackupRunner) Preflight(_ context.Context, config appbackup.ScheduleConfig) error {
	if err := appbackup.ValidateScheduleTargets(config); err != nil {
		return err
	}
	if config.MetadataRetain > 0 {
		if err := appbackup.ValidateEncryptedDatabaseBackupTargets(config.BackupRoot, config.RecipientFile); err != nil {
			return err
		}
	}
	r.checkedConfig = config
	r.preflighted = true
	return nil
}

func (r *commandBackupRunner) Create(ctx context.Context, appID, outputDir string) (string, error) {
	if !r.preflighted || outputDir != r.checkedConfig.BackupRoot {
		return "", errors.New("scheduled backup command was not preflighted")
	}
	command := exec.CommandContext(ctx, appBackupCommand, "--output-dir", outputDir,
		"--recipient-file", r.checkedConfig.RecipientFile, appID)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", errors.New("encrypted app backup command failed")
	}
	const prefix = "Created app volume backup at "
	result := strings.TrimSpace(string(output))
	if !strings.HasPrefix(result, prefix) || strings.Contains(result, "\n") {
		return "", errors.New("encrypted app backup command returned an invalid result")
	}
	path := strings.TrimPrefix(result, prefix)
	if !strings.HasPrefix(path, outputDir+string(os.PathSeparator)) {
		return "", errors.New("encrypted app backup command returned a path outside the configured backup root")
	}
	return path, nil
}

func (r *commandBackupRunner) CreateMetadata(ctx context.Context, outputDir string) (string, error) {
	if !r.preflighted || r.checkedConfig.MetadataRetain == 0 || outputDir != r.checkedConfig.BackupRoot {
		return "", errors.New("scheduled metadata backup command was not preflighted")
	}
	command := exec.CommandContext(ctx, databaseBackupCommand, "--mode", "create", "--output-dir", outputDir,
		"--recipient-file", r.checkedConfig.RecipientFile)
	output, err := command.CombinedOutput()
	if err != nil {
		return "", errors.New("encrypted metadata backup command failed")
	}
	const prefix = "Created encrypted, signed HomeOS database backup at "
	result := strings.TrimSpace(string(output))
	if !strings.HasPrefix(result, prefix) || strings.Contains(result, "\n") {
		return "", errors.New("encrypted metadata backup command returned an invalid result")
	}
	path := strings.TrimPrefix(result, prefix)
	leaf := filepath.Base(path)
	if !strings.HasPrefix(path, outputDir+string(os.PathSeparator)) || !appbackup.IsScheduledMetadataBackupName(leaf) {
		return "", errors.New("encrypted metadata backup returned a path outside the configured backup root")
	}
	return path, nil
}
