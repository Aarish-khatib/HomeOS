//go:build linux

// homeos-app-update performs root-local, stopped-app updates from signed catalog packages.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	"homeos/internal/appbackup"
	"homeos/internal/appegress"
	"homeos/internal/catalog"
	"homeos/internal/config"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
	"homeos/internal/update"
)

const defaultUpdateJournalRoot = update.DefaultJournalRoot

type commandOptions struct {
	prepare             bool
	applyID             string
	rollback            string
	listHeld            bool
	sourceID            string
	appID               string
	version             string
	backupDir           string
	recipientFile       string
	identityFile        string
	allowUnsignedLegacy bool
	journal             string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "homeos-app-update: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	unix.Umask(0o027)
	options, err := parseCommandOptions(os.Args[1:])
	if err != nil {
		return err
	}
	return runCommand(options)
}

func parseCommandOptions(args []string) (commandOptions, error) {
	options := commandOptions{}
	flags := flag.NewFlagSet("homeos-app-update", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&options.prepare, "prepare", false, "verify a newer signed package and create a stopped-app snapshot")
	flags.StringVar(&options.applyID, "apply", "", "apply a previously prepared transaction ID")
	flags.StringVar(&options.rollback, "rollback", "", "restore the previous app for a held transaction ID")
	flags.BoolVar(&options.listHeld, "reconciliations", false, "list transactions held for root-local reconciliation")
	flags.StringVar(&options.sourceID, "source", "", "signed catalog source ID (with --prepare)")
	flags.StringVar(&options.appID, "app", "", "installed app ID (with --prepare)")
	flags.StringVar(&options.version, "version", "", "target package version (with --prepare)")
	flags.StringVar(&options.backupDir, "backup-dir", "", "pre-existing root-owned mode-0700 backup directory on a separate filesystem")
	flags.StringVar(&options.recipientFile, "recipient-file", "", "protected age X25519 recipients used to encrypt the pre-update snapshot")
	flags.StringVar(&options.identityFile, "identity-file", "", "protected offline age identity used to verify or restore the pre-update snapshot")
	flags.BoolVar(&options.allowUnsignedLegacy, "allow-unsigned-legacy", false, "allow an unsigned schema-2/3 snapshot for an existing update transaction")
	flags.StringVar(&options.journal, "journal-dir", defaultUpdateJournalRoot, "protected update journal directory")
	if err := flags.Parse(args); err != nil {
		return commandOptions{}, err
	}
	selected := 0
	for _, enabled := range []bool{options.prepare, options.applyID != "", options.rollback != "", options.listHeld} {
		if enabled {
			selected++
		}
	}
	if selected != 1 || flags.NArg() != 0 {
		return commandOptions{}, errors.New("choose one operation: --prepare --source SOURCE --app APP --version VERSION --backup-dir DIR; --apply ID; --rollback ID; or --reconciliations")
	}
	if options.prepare {
		if options.sourceID == "" || options.appID == "" || options.version == "" || options.backupDir == "" || options.recipientFile == "" || options.identityFile == "" {
			return commandOptions{}, errors.New("--prepare requires --source, --app, --version, --backup-dir, --recipient-file, and --identity-file")
		}
	} else if options.sourceID != "" || options.appID != "" || options.version != "" || options.backupDir != "" {
		return commandOptions{}, errors.New("candidate and backup options can only be used with --prepare")
	}
	if options.allowUnsignedLegacy && (options.prepare || options.listHeld) {
		return commandOptions{}, errors.New("--allow-unsigned-legacy applies only to --apply or --rollback of an existing transaction")
	}
	if options.prepare {
		if !filepath.IsAbs(options.recipientFile) || filepath.Clean(options.recipientFile) != options.recipientFile ||
			!filepath.IsAbs(options.identityFile) || filepath.Clean(options.identityFile) != options.identityFile {
			return commandOptions{}, errors.New("--prepare requires absolute normalized key paths")
		}
	} else if options.applyID != "" || options.rollback != "" {
		if options.recipientFile != "" || options.identityFile == "" || !filepath.IsAbs(options.identityFile) || filepath.Clean(options.identityFile) != options.identityFile {
			return commandOptions{}, errors.New("--apply and --rollback require an absolute normalized --identity-file")
		}
	} else if options.identityFile != "" || options.recipientFile != "" {
		return commandOptions{}, errors.New("key files can only be used with --prepare, --apply, or --rollback")
	}
	if !filepath.IsAbs(options.journal) || filepath.Clean(options.journal) != options.journal {
		return commandOptions{}, errors.New("journal directory must be an absolute normalized path")
	}
	return options, nil
}

func runCommand(options commandOptions) error {
	if err := requireRoot(os.Geteuid()); err != nil {
		return err
	}
	var recipients []string
	if options.prepare {
		var err error
		recipients, err = appbackup.LoadRecipientStrings(options.recipientFile)
		if err != nil {
			return err
		}
	}
	if options.identityFile != "" {
		if err := appbackup.ValidateIdentityFile(options.identityFile); err != nil {
			return err
		}
	}
	ctx := context.Background()
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return fmt.Errorf("load HomeOS configuration: %w", err)
	}
	if err := requireInactive(ctx); err != nil {
		return err
	}
	databasePath, databaseDirFD, err := openDatabasePath(cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer unix.Close(databaseDirFD)
	database, err := store.OpenHomeOS(ctx, databasePath)
	if err != nil {
		return fmt.Errorf("open HomeOS state database: %w", err)
	}
	defer database.Close()
	finalizedJournals, journalRecoveryErr := update.FinalizeCommittedJournals(ctx, database, options.journal, 1000)
	if finalizedJournals > 0 {
		fmt.Fprintf(os.Stderr, "homeos-app-update: finalized %d app update journal(s) after database commit\n", finalizedJournals)
	}
	if journalRecoveryErr != nil {
		fmt.Fprintf(os.Stderr, "homeos-app-update: some committed app update journals need local inspection: %v\n", journalRecoveryErr)
	}
	keys, err := catalog.LoadTrustedKeys(cfg.CatalogKeysDir)
	if err != nil {
		return fmt.Errorf("load trusted catalog keys: %w", err)
	}
	egressClient := appegress.Client{SocketPath: "/run/homeos-app-egress/control.sock"}
	runner := compose.Runner{Binary: cfg.ComposeBinary, ProjectRoot: cfg.ProjectRoot, Egress: egressClient,
		Policy: compose.Policy{LANBindAddress: cfg.LANBindAddress, HostArchitecture: runtime.GOARCH, SecretRoot: cfg.AppSecretRoot,
			MaxMemoryMiB: cfg.MaxMemoryBytes / (1 << 20), MaxDiskMiB: cfg.MaxDiskBytes / (1 << 20)}}
	backupManager := appbackup.Manager{Apps: database, Executor: compose.ExecRunner{}, ComposeBin: cfg.ComposeBinary, ProjectRoot: cfg.ProjectRoot, Egress: egressClient,
		ComposePolicy: compose.Policy{LANBindAddress: cfg.LANBindAddress, HostArchitecture: runtime.GOARCH,
			SecretRoot: cfg.AppSecretRoot, MaxMemoryMiB: cfg.MaxMemoryBytes / (1 << 20), MaxDiskMiB: cfg.MaxDiskBytes / (1 << 20), MaxCPUCores: float64(runtime.NumCPU())},
		Recipients: recipients, IdentityFile: options.identityFile}
	backupManager.TrustedKeys, err = appbackup.LoadTrustedSigningKeys(appbackup.DefaultSigningKeysDir)
	if err != nil {
		return fmt.Errorf("load trusted backup signing keys: %w", err)
	}
	backupManager.RequireSignedBackups = true
	if options.prepare {
		backupManager.SigningKey, err = appbackup.LoadSigningPrivateKey(appbackup.DefaultSigningKeyPath)
		if err != nil {
			return err
		}
	}
	manager := update.Manager{Repository: database, Backups: update.LocalBackupManager{Manager: backupManager, AllowUnsignedLegacy: options.allowUnsignedLegacy}, TrustedKeys: keys,
		CatalogCacheDir: cfg.CatalogCacheDir, BackupDirectory: options.backupDir, JournalRoot: options.journal,
		RequireInactive: requireInactive, Compose: runner}
	if options.prepare {
		transaction, err := manager.Prepare(ctx, update.CandidateInput{SourceID: options.sourceID, AppID: options.appID, Version: options.version})
		if err != nil {
			return err
		}
		fmt.Printf("Prepared update %s: %s %s -> %s; verified snapshot: %s\n", transaction.ID, transaction.AppID, transaction.OldVersion, transaction.NewVersion, transaction.BackupPath)
		fmt.Printf("Apply only after reviewing transaction %s; use --apply with the same --identity-file path to reverify its encrypted snapshot.\n", transaction.ID)
		return nil
	}
	if options.applyID != "" {
		if err := manager.Apply(ctx, options.applyID, store.AuditEvent{ActorSubject: "local-root", Action: "app.update", Target: ""}); err != nil {
			return err
		}
		fmt.Printf("Update transaction %s committed. The app remains stopped.\n", options.applyID)
		return nil
	}
	if options.rollback != "" {
		if err := manager.ReconcileRollback(ctx, options.rollback, store.AuditEvent{ActorSubject: "local-root", Action: "app.update", Target: ""}); err != nil {
			return err
		}
		fmt.Printf("Update transaction %s was rolled back. The app remains stopped.\n", options.rollback)
		return nil
	}
	held, err := database.ListAppUpdatesNeedingReconciliation(ctx, 100)
	if err != nil {
		return fmt.Errorf("list held app updates: %w", err)
	}
	for _, tx := range held {
		fmt.Printf("%s\t%s\t%s -> %s\t%s\n", tx.ID, tx.AppID, tx.OldVersion, tx.NewVersion, tx.LastError)
	}
	if len(held) == 0 {
		fmt.Println("No app updates need reconciliation.")
	}
	return nil
}

func requireInactive(ctx context.Context) error {
	return requireInactiveUsing(ctx, func(ctx context.Context, unit string) (string, error) {
		command := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit)
		output, err := command.Output()
		if err != nil {
			return "", err
		}
		return string(output), nil
	})
}

func requireRoot(effectiveUID int) error {
	if effectiveUID != 0 {
		return errors.New("run this command as root")
	}
	return nil
}

func requireInactiveUsing(ctx context.Context, inspect func(context.Context, string) (string, error)) error {
	for _, unit := range []string{"homeos.service", "homeos-host.service"} {
		state, err := inspect(ctx, unit)
		if err != nil {
			return fmt.Errorf("check that %s is inactive: %w", unit, err)
		}
		if strings.TrimSpace(state) != "inactive" {
			return fmt.Errorf("%s must be inactive before updating an app", unit)
		}
	}
	return nil
}

// openDatabasePath pins the existing database parent and rejects symlinked or
// writable path components before SQLite opens the file through the pinned FD.
func openDatabasePath(path string) (string, int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", -1, errors.New("database path must be absolute and normalized")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", -1, err
	}
	components := strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/")
	for _, component := range components {
		if component == "" || component == "." || component == ".." {
			unix.Close(fd)
			return "", -1, errors.New("database path contains an invalid directory component")
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if openErr != nil {
			return "", -1, fmt.Errorf("open database directory without following symlinks: %w", openErr)
		}
		fd = next
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 {
			unix.Close(fd)
			return "", -1, errors.New("database path contains a writable or invalid directory")
		}
	}
	fileFD, err := unix.Openat(fd, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		unix.Close(fd)
		return "", -1, fmt.Errorf("open database without following symlinks: %w", err)
	}
	var fileStat, dirStat unix.Stat_t
	fileErr, dirErr := unix.Fstat(fileFD, &fileStat), unix.Fstat(fd, &dirStat)
	unix.Close(fileFD)
	if fileErr != nil || dirErr != nil || fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Uid != dirStat.Uid || fileStat.Mode&0o077 != 0 {
		unix.Close(fd)
		return "", -1, errors.New("database must be a protected regular file owned with its parent directory")
	}
	return fmt.Sprintf("/proc/self/fd/%d/%s", fd, filepath.Base(path)), fd, nil
}
