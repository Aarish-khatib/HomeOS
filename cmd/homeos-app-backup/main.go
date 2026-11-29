//go:build linux

// homeos-app-backup manages root-only backup, restore, export, and import
// operations for already stopped HomeOS apps.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	"homeos/internal/appbackup"
	"homeos/internal/appegress"
	"homeos/internal/config"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "homeos-app-backup: %v\n", err)
		os.Exit(1)
	}
}

// newRunManager is replaceable by command-level tests so they can exercise the
// real operation with disposable metadata and Docker resources.
var newRunManager = newManager

func run() error {
	outputDir := flag.String("output-dir", "", "pre-existing root-owned mode-0700 directory on a filesystem separate from /")
	portableExport := flag.String("export", "", "export one exact manifest-declared user-data export name")
	portableImport := flag.String("import", "", "import one exact manifest-declared user-data export name")
	outputPath := flag.String("output", "", "absolute new .tar.age output file for --export")
	inputPath := flag.String("input", "", "absolute encrypted .tar.age input file for --import")
	verifyDir := flag.String("verify", "", "verify an existing backup directory without extracting it")
	restoreDir := flag.String("restore", "", "restore a verified backup to the matching stopped app")
	confirmAppID := flag.String("confirm", "", "app ID confirmation required with --restore")
	recoverRestore := flag.Bool("recover-restore", false, "recover interrupted app volume restore transactions")
	recoverImport := flag.Bool("recover-import", false, "recover interrupted portable app-data import transactions")
	recipientFile := flag.String("recipient-file", "", "protected root-owned file containing age X25519 recipients (one per line)")
	identityFile := flag.String("identity-file", "", "protected root-owned age identity file for encrypted verify or restore")
	signingKeyFile := flag.String("signing-key", appbackup.DefaultSigningKeyPath, "protected root-owned backup creator signing key")
	trustDirectory := flag.String("trust-dir", appbackup.DefaultSigningKeysDir, "protected directory of trusted backup creator public keys")
	allowUnsignedLegacy := flag.Bool("allow-unsigned-legacy", false, "explicitly allow restoring unsigned schema-2/3 migration backups")
	plaintext := flag.Bool("plaintext", false, "create a plaintext backup for explicit migration compatibility")
	flag.Parse()
	if *portableImport != "" || *inputPath != "" {
		if *portableImport == "" || *inputPath == "" || *portableExport != "" || *outputPath != "" || *outputDir != "" || *verifyDir != "" || *restoreDir != "" || *confirmAppID != "" || *recoverRestore || *recoverImport || *plaintext || *allowUnsignedLegacy || *recipientFile != "" || *signingKeyFile != appbackup.DefaultSigningKeyPath || *trustDirectory != appbackup.DefaultSigningKeysDir || *identityFile == "" || flag.NArg() != 1 {
			return errors.New("usage: homeos-app-backup --import EXPORT_NAME --input ABSOLUTE_FILE --identity-file ABSOLUTE_FILE APP_ID")
		}
		manager, closeReader, err := newRunManager()
		if err != nil {
			return err
		}
		defer closeReader()
		manager.IdentityFile = *identityFile
		result, err := manager.Import(context.Background(), flag.Arg(0), *portableImport, *inputPath)
		if err != nil {
			return fmt.Errorf("import portable app data: %w", err)
		}
		fmt.Printf("Imported %s/%s (%d entries, %d data bytes, %d archive bytes). The app remains stopped.\n", result.AppID, result.ExportName, result.Entries, result.DataBytes, result.ArchiveBytes)
		return nil
	}
	if *portableExport != "" || *outputPath != "" {
		if *portableExport == "" || *outputPath == "" || *inputPath != "" || *outputDir != "" || *verifyDir != "" || *restoreDir != "" || *confirmAppID != "" || *recoverRestore || *recoverImport || *plaintext || *allowUnsignedLegacy || *identityFile != "" || *signingKeyFile != appbackup.DefaultSigningKeyPath || *trustDirectory != appbackup.DefaultSigningKeysDir || flag.NArg() != 1 {
			return errors.New("usage: homeos-app-backup --export EXPORT_NAME --output ABSOLUTE_FILE --recipient-file ABSOLUTE_FILE APP_ID")
		}
		if *recipientFile == "" {
			return errors.New("--recipient-file is required for portable app exports")
		}
		manager, closeReader, err := newRunManager()
		if err != nil {
			return err
		}
		defer closeReader()
		manager.Recipients, err = appbackup.LoadRecipientStrings(*recipientFile)
		if err != nil {
			return err
		}
		result, err := manager.Export(context.Background(), flag.Arg(0), *portableExport, *outputPath)
		if err != nil {
			return fmt.Errorf("create portable app data export: %w", err)
		}
		fmt.Printf("Exported %s/%s to encrypted file %s (%d entries, %d data bytes, %d archive bytes, %d encrypted bytes).\n",
			result.AppID, result.ExportName, result.OutputName, result.Entries, result.DataBytes, result.ArchiveBytes, result.CipherBytes)
		return nil
	}
	if *recoverImport {
		if *outputDir != "" || *portableExport != "" || *portableImport != "" || *outputPath != "" || *inputPath != "" || *verifyDir != "" || *restoreDir != "" || *confirmAppID != "" || *recoverRestore || *recipientFile != "" || *identityFile != "" || *plaintext || *allowUnsignedLegacy || *signingKeyFile != appbackup.DefaultSigningKeyPath || *trustDirectory != appbackup.DefaultSigningKeysDir || flag.NArg() != 0 {
			return errors.New("usage: homeos-app-backup --recover-import")
		}
		manager, closeReader, err := newRunManager()
		if err != nil {
			return err
		}
		defer closeReader()
		if err := manager.RecoverImports(context.Background()); err != nil {
			return fmt.Errorf("recover interrupted portable app-data import: %w", err)
		}
		fmt.Println("Interrupted portable app-data import transactions recovered.")
		return nil
	}
	if *outputPath != "" {
		return errors.New("--output can only be used with --export")
	}
	if *inputPath != "" {
		return errors.New("--input can only be used with --import")
	}
	if *verifyDir != "" {
		if *outputDir != "" || *restoreDir != "" || *confirmAppID != "" || *recoverRestore || *recoverImport || *recipientFile != "" || *plaintext || *allowUnsignedLegacy || *signingKeyFile != appbackup.DefaultSigningKeyPath || flag.NArg() != 0 {
			return errors.New("usage: homeos-app-backup --verify ABSOLUTE_BACKUP_DIRECTORY [--identity-file ABSOLUTE_FILE] [--trust-dir ABSOLUTE_DIRECTORY]")
		}
		trustedKeys, err := appbackup.LoadTrustedSigningKeys(*trustDirectory)
		if err != nil {
			return err
		}
		var result appbackup.Verification
		if *identityFile != "" {
			result, err = appbackup.VerifyWithIdentityAndTrustedKeys(*verifyDir, *identityFile, trustedKeys)
		} else {
			result, err = appbackup.VerifyWithTrustedKeys(*verifyDir, trustedKeys)
		}
		if err != nil {
			return fmt.Errorf("verify app volume backup: %w", err)
		}
		fmt.Printf("Backup contents verified for app %s: %d volumes, %d entries, %d data bytes, %d archive bytes. Creator authenticated: %t (key %s). This does not qualify native restore.\n",
			result.AppID, result.Volumes, result.Entries, result.DataBytes, result.ArchiveBytes, result.CreatorAuthenticated, result.SigningKeyID)
		return nil
	}
	if *restoreDir != "" || *recoverRestore {
		if *outputDir != "" || flag.NArg() != 0 || (*restoreDir != "" && *recoverRestore) || *recoverImport || *recipientFile != "" || *plaintext || (*recoverRestore && *allowUnsignedLegacy) || *signingKeyFile != appbackup.DefaultSigningKeyPath {
			return errors.New("choose one operation: --restore ABSOLUTE_BACKUP_DIRECTORY --confirm APP_ID [--allow-unsigned-legacy], or --recover-restore")
		}
		if (*restoreDir == "") != (*confirmAppID == "") {
			return errors.New("--restore and --confirm must be provided together")
		}
		if *recoverRestore && *identityFile != "" {
			return errors.New("--identity-file cannot be used with --recover-restore")
		}
		manager, closeReader, err := newRunManager()
		if err != nil {
			return err
		}
		defer closeReader()
		manager.IdentityFile = *identityFile
		manager.TrustedKeys, err = appbackup.LoadTrustedSigningKeys(*trustDirectory)
		if err != nil {
			return err
		}
		manager.RequireSignedBackups = true
		manager.AllowUnsignedLegacy = *allowUnsignedLegacy
		if *recoverRestore {
			if err := manager.RecoverRestores(context.Background()); err != nil {
				return fmt.Errorf("recover interrupted app volume restore: %w", err)
			}
			fmt.Println("Interrupted app volume restore transactions recovered.")
			return nil
		}
		if err := manager.Restore(context.Background(), *restoreDir, *confirmAppID); err != nil {
			return fmt.Errorf("restore app volume backup: %w", err)
		}
		fmt.Printf("Restored app %s. The app remains stopped.\n", *confirmAppID)
		return nil
	}
	if *confirmAppID != "" {
		return errors.New("--confirm can only be used with --restore")
	}
	if *allowUnsignedLegacy {
		return errors.New("--allow-unsigned-legacy can only be used with --restore")
	}
	if *trustDirectory != appbackup.DefaultSigningKeysDir {
		return errors.New("--trust-dir can only be used with --verify or --restore")
	}
	if *identityFile != "" {
		return errors.New("--identity-file can only be used with --verify or --restore")
	}
	if flag.NArg() != 1 {
		return errors.New("usage: homeos-app-backup --output-dir ABSOLUTE_DIRECTORY APP_ID")
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return fmt.Errorf("load HomeOS configuration: %w", err)
	}
	egressSocketPath, err := appEgressControlSocketPath()
	if err != nil {
		return err
	}
	reader := &lazyStoreReader{databasePath: cfg.DatabasePath}
	defer reader.close()
	manager := appbackup.Manager{
		Apps: reader, Executor: compose.ExecRunner{}, ComposeBin: cfg.ComposeBinary,
		ProjectRoot: cfg.ProjectRoot, Egress: appegress.Client{SocketPath: egressSocketPath}, ComposePolicy: compose.Policy{LANBindAddress: cfg.LANBindAddress, HostArchitecture: runtime.GOARCH,
			SecretRoot: cfg.AppSecretRoot, MaxMemoryMiB: cfg.MaxMemoryBytes / (1 << 20), MaxDiskMiB: cfg.MaxDiskBytes / (1 << 20), MaxCPUCores: float64(runtime.NumCPU())},
		Plaintext: *plaintext,
	}
	manager.SigningKey, err = appbackup.LoadSigningPrivateKey(*signingKeyFile)
	if err != nil {
		return err
	}
	if *recipientFile != "" {
		if *plaintext {
			return errors.New("--recipient-file and --plaintext cannot be combined")
		}
		manager.Recipients, err = appbackup.LoadRecipientStrings(*recipientFile)
		if err != nil {
			return err
		}
	}
	path, err := manager.Create(context.Background(), flag.Arg(0), *outputDir)
	if err != nil {
		return fmt.Errorf("create app volume backup: %w", err)
	}
	fmt.Printf("Created creator-signed app volume backup at %s (key %s)\n", path, appbackup.SigningKeyID(manager.SigningKey.Public().(ed25519.PublicKey)))
	return nil
}

func newManager() (appbackup.Manager, func(), error) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return appbackup.Manager{}, func() {}, fmt.Errorf("load HomeOS configuration: %w", err)
	}
	egressSocketPath, err := appEgressControlSocketPath()
	if err != nil {
		return appbackup.Manager{}, func() {}, err
	}
	reader := &lazyStoreReader{databasePath: cfg.DatabasePath}
	manager := appbackup.Manager{Apps: reader, Executor: compose.ExecRunner{}, ComposeBin: cfg.ComposeBinary, ProjectRoot: cfg.ProjectRoot, Egress: appegress.Client{SocketPath: egressSocketPath},
		ComposePolicy: compose.Policy{LANBindAddress: cfg.LANBindAddress, HostArchitecture: runtime.GOARCH,
			SecretRoot: cfg.AppSecretRoot, MaxMemoryMiB: cfg.MaxMemoryBytes / (1 << 20), MaxDiskMiB: cfg.MaxDiskBytes / (1 << 20), MaxCPUCores: float64(runtime.NumCPU())}}
	return manager, reader.close, nil
}

type lazyStoreReader struct {
	databasePath string
	database     *store.Store
	snapshotDir  string
	snapshotPath string
}

func (r *lazyStoreReader) GetApp(ctx context.Context, appID string) (store.App, error) {
	if r.database == nil {
		if err := validateDatabasePath(r.databasePath); err != nil {
			return store.App{}, err
		}
		directory, err := os.MkdirTemp("/run", "homeos-appbackup-db-")
		if err != nil {
			return store.App{}, fmt.Errorf("create private metadata snapshot directory: %w", err)
		}
		r.snapshotDir = directory
		r.snapshotPath = filepath.Join(directory, "metadata.db")
		command := exec.CommandContext(ctx, "/usr/lib/homeos/homeos-db-backup", "--database", r.databasePath, "--output", r.snapshotPath)
		output, err := command.CombinedOutput()
		if err != nil {
			return store.App{}, fmt.Errorf("create SQLite metadata snapshot: %w: %s", err, strings.TrimSpace(string(output)))
		}
		if err := validateRootSnapshot(directory, r.snapshotPath); err != nil {
			return store.App{}, err
		}
		database, err := store.Open(ctx, r.snapshotPath)
		if err != nil {
			return store.App{}, fmt.Errorf("open root-owned metadata snapshot: %w", err)
		}
		r.database = database
	}
	return r.database.GetApp(ctx, appID)
}

func (r *lazyStoreReader) close() {
	if r.database != nil {
		_ = r.database.Close()
	}
	if r.snapshotPath != "" {
		_ = os.Remove(r.snapshotPath)
	}
	if r.snapshotDir != "" {
		_ = os.RemoveAll(r.snapshotDir)
	}
}

func validateDatabasePath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("configured database path must be absolute and normalized")
	}
	dirFD, err := appbackup.OpenProtectedDirectory(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open configured database directory without following symlinks: %w", err)
	}
	defer unix.Close(dirFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(dirFD, &directoryStat); err != nil {
		return fmt.Errorf("inspect configured database directory: %w", err)
	}
	if directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || directoryStat.Mode&0o7777 != 0o2750 {
		return errors.New("configured database directory must be mode 02750")
	}
	name := filepath.Base(path)
	fileFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open configured database without following symlinks: %w", err)
	}
	defer unix.Close(fileFD)
	var fileStat unix.Stat_t
	if err := unix.Fstat(fileFD, &fileStat); err != nil {
		return fmt.Errorf("inspect configured database: %w", err)
	}
	if err := validateMetadataDatabaseStat(directoryStat, fileStat); err != nil {
		return err
	}
	if err := validateMetadataDatabaseSidecars(dirFD, directoryStat, name); err != nil {
		return err
	}
	return nil
}

func validateMetadataDatabaseStat(directoryStat, fileStat unix.Stat_t) error {
	if fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Mode&0o7777 != 0o640 ||
		fileStat.Uid != directoryStat.Uid || fileStat.Gid != directoryStat.Gid {
		return errors.New("configured database must be a regular mode-0640 file owned by its mode-02750 directory")
	}
	return nil
}

func validateMetadataDatabaseSidecars(directoryFD int, directoryStat unix.Stat_t, databaseName string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		name := databaseName + suffix
		fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open SQLite %s sidecar without following symlinks: %w", suffix, err)
		}
		var stat unix.Stat_t
		statErr := unix.Fstat(fd, &stat)
		closeErr := unix.Close(fd)
		if statErr != nil || closeErr != nil {
			return errors.Join(statErr, closeErr)
		}
		if err := validateMetadataDatabaseStat(directoryStat, stat); err != nil {
			return fmt.Errorf("SQLite %s sidecar: %w", suffix, err)
		}
	}
	return nil
}

func validateRootSnapshot(directory, path string) error {
	dirFD, err := appbackup.OpenProtectedDirectory(directory)
	if err != nil {
		return fmt.Errorf("open temporary metadata snapshot directory without following symlinks: %w", err)
	}
	defer unix.Close(dirFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(dirFD, &directoryStat); err != nil || directoryStat.Uid != 0 || directoryStat.Mode&0o7777 != 0o700 {
		return errors.New("temporary metadata snapshot directory is not root-owned mode 0700")
	}
	fileFD, err := unix.Openat(dirFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open metadata snapshot without following symlinks: %w", err)
	}
	defer unix.Close(fileFD)
	var fileStat unix.Stat_t
	if err := unix.Fstat(fileFD, &fileStat); err != nil || fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Uid != 0 || fileStat.Mode&0o077 != 0 {
		return errors.New("metadata snapshot is not a protected root-owned regular file")
	}
	return nil
}
