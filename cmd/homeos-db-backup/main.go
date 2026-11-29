package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"homeos/internal/appbackup"
	"homeos/internal/config"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

func main() {
	if err := runCLI(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fatal("%v", err)
	}
}

func runCLI(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("homeos-db-backup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	mode := flags.String("mode", "snapshot", "snapshot (internal), create, verify, restore, restore-live, recover-live, rollback-live, or accept-live")
	databasePath := flags.String("database", filepath.Join(config.DefaultStateDir, "homeos.db"), "HomeOS SQLite database path")
	outputPath := flags.String("output", "", "new absolute backup file path; existing files are never overwritten")
	outputDir := flags.String("output-dir", "", "existing protected root directory for a new encrypted bundle")
	bundlePath := flags.String("verify", "", "encrypted database backup directory to verify or restore")
	recipientFile := flags.String("recipient-file", "/etc/homeos/backup-recipients.txt", "protected age recipient file")
	signingKey := flags.String("signing-key", appbackup.DefaultSigningKeyPath, "root-managed backup signing key")
	trustDirectory := flags.String("trust-directory", appbackup.DefaultSigningKeysDir, "root-managed backup signing keys")
	identityFile := flags.String("identity-file", "", "offline age identity file for verify or restore")
	confirmLiveDatabase := flags.Bool("confirm-live-database", false, "explicitly confirm a root-only live HomeOS database replacement or acceptance")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	ctx := context.Background()
	switch *mode {
	case "snapshot":
		if *outputPath == "" || *outputDir != "" || *bundlePath != "" || *identityFile != "" || *confirmLiveDatabase || *recipientFile != "/etc/homeos/backup-recipients.txt" || *signingKey != appbackup.DefaultSigningKeyPath || *trustDirectory != appbackup.DefaultSigningKeysDir {
			return errors.New("snapshot mode requires --output and accepts no encrypted bundle options")
		}
		if err := backup(ctx, *databasePath, *outputPath); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Created verified HomeOS database snapshot at %s\n", *outputPath)
	case "create":
		if *outputDir == "" || *outputPath != "" || *bundlePath != "" || *identityFile != "" || *confirmLiveDatabase || *trustDirectory != appbackup.DefaultSigningKeysDir {
			return errors.New("create mode requires --output-dir and accepts no verify/restore options")
		}
		path, err := createEncryptedDatabaseBackup(ctx, *databasePath, *outputDir, *recipientFile, *signingKey)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Created encrypted, signed HomeOS database backup at %s\n", path)
	case "verify":
		if *bundlePath == "" || *identityFile == "" || *outputPath != "" || *outputDir != "" || *confirmLiveDatabase || *databasePath != filepath.Join(config.DefaultStateDir, "homeos.db") || *recipientFile != "/etc/homeos/backup-recipients.txt" || *signingKey != appbackup.DefaultSigningKeyPath {
			return errors.New("verify mode requires --verify and --identity-file")
		}
		if err := verifyEncryptedDatabaseBackupToTemp(ctx, *bundlePath, *identityFile, *trustDirectory); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Encrypted HomeOS database backup signature, decryption, and SQLite integrity are valid.")
	case "restore":
		if *bundlePath == "" || *identityFile == "" || *outputPath == "" || *outputDir != "" || *databasePath != filepath.Join(config.DefaultStateDir, "homeos.db") || *recipientFile != "/etc/homeos/backup-recipients.txt" || *signingKey != appbackup.DefaultSigningKeyPath || *confirmLiveDatabase {
			return errors.New("restore mode requires --verify, --identity-file, and --output")
		}
		if err := restoreEncryptedDatabaseBackup(ctx, *bundlePath, *identityFile, *trustDirectory, *outputPath); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Restored verified HomeOS database to new staging path %s\n", *outputPath)
	case "restore-live":
		if err := validateLiveModeOptions(liveModeOptions{Mode: *mode, Bundle: *bundlePath, Identity: *identityFile, Output: *outputPath,
			OutputDir: *outputDir, Database: *databasePath, Recipient: *recipientFile, SigningKey: *signingKey,
			TrustDir: *trustDirectory, Confirm: *confirmLiveDatabase}); err != nil {
			return err
		}
		liveConfig, err := productionLiveRestoreConfig()
		if err != nil {
			return err
		}
		if err := restoreLiveDatabase(ctx, *bundlePath, *identityFile, liveConfig); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Verified HomeOS database restore committed; prior database retained. Review service health, then explicitly run accept-live or rollback-live.")
	case "recover-live":
		if err := validateLiveModeOptions(liveModeOptions{Mode: *mode, Bundle: *bundlePath, Identity: *identityFile, Output: *outputPath,
			OutputDir: *outputDir, Database: *databasePath, Recipient: *recipientFile, SigningKey: *signingKey,
			TrustDir: *trustDirectory, Confirm: *confirmLiveDatabase}); err != nil {
			return err
		}
		liveConfig, err := productionLiveRestoreConfig()
		if err != nil {
			return err
		}
		if err := recoverLiveDatabase(ctx, liveConfig); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "HomeOS database transaction recovery completed.")
	case "rollback-live":
		if err := validateLiveModeOptions(liveModeOptions{Mode: *mode, Bundle: *bundlePath, Identity: *identityFile, Output: *outputPath,
			OutputDir: *outputDir, Database: *databasePath, Recipient: *recipientFile, SigningKey: *signingKey,
			TrustDir: *trustDirectory, Confirm: *confirmLiveDatabase}); err != nil {
			return err
		}
		liveConfig, err := productionLiveRestoreConfig()
		if err != nil {
			return err
		}
		if err := rollbackLiveDatabase(ctx, liveConfig); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "The previous HomeOS database is live again; the replaced database remains available until accept-live.")
	case "accept-live":
		if err := validateLiveModeOptions(liveModeOptions{Mode: *mode, Bundle: *bundlePath, Identity: *identityFile, Output: *outputPath,
			OutputDir: *outputDir, Database: *databasePath, Recipient: *recipientFile, SigningKey: *signingKey,
			TrustDir: *trustDirectory, Confirm: *confirmLiveDatabase}); err != nil {
			return err
		}
		liveConfig, err := productionLiveRestoreConfig()
		if err != nil {
			return err
		}
		if err := acceptLiveDatabase(ctx, liveConfig); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "The verified rollback database was removed after the explicit acceptance checks.")
	default:
		return errors.New("--mode must be snapshot, create, verify, restore, restore-live, recover-live, rollback-live, or accept-live")
	}
	return nil
}
func backup(ctx context.Context, databasePath, outputPath string) (returnErr error) {
	if err := validateAbsolutePath("database", databasePath); err != nil {
		return err
	}
	if err := validateAbsolutePath("output", outputPath); err != nil {
		return err
	}
	if databasePath == outputPath {
		return errors.New("backup output must not be the source database")
	}

	sourceDirectory, sourceDirectoryStat, err := openDirectory(filepath.Dir(databasePath))
	if err != nil {
		return fmt.Errorf("open source database directory: %w", err)
	}
	defer sourceDirectory.Close()
	sourceName := filepath.Base(databasePath)
	sourceFD, err := unix.Openat(int(sourceDirectory.Fd()), sourceName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open source database without following symlinks: %w", err)
	}
	var sourceStat unix.Stat_t
	if err := unix.Fstat(sourceFD, &sourceStat); err != nil {
		unix.Close(sourceFD)
		return fmt.Errorf("inspect source database: %w", err)
	}
	if err := validateSourceDatabase(int(sourceDirectory.Fd()), sourceName, sourceDirectoryStat, sourceStat); err != nil {
		unix.Close(sourceFD)
		return err
	}
	if err := unix.Close(sourceFD); err != nil {
		return fmt.Errorf("close source database inspection handle: %w", err)
	}
	sourceURI := sqliteURI(procPath(int(sourceDirectory.Fd()), sourceName))
	database, err := sql.Open("sqlite", sourceURI)
	if err != nil {
		return fmt.Errorf("open source database: %w", err)
	}
	database.SetMaxOpenConns(1)
	if err := database.PingContext(ctx); err != nil {
		database.Close()
		return fmt.Errorf("connect to source database: %w", err)
	}

	outputDirectory, _, err := openDirectory(filepath.Dir(outputPath))
	if err != nil {
		database.Close()
		return fmt.Errorf("open output directory: %w", err)
	}
	defer outputDirectory.Close()
	var outputDirectoryStat unix.Stat_t
	if err := unix.Fstat(int(outputDirectory.Fd()), &outputDirectoryStat); err != nil {
		database.Close()
		return fmt.Errorf("inspect output directory: %w", err)
	}
	if outputDirectoryStat.Mode&0o022 != 0 || !trustedDirectoryOwner(outputDirectoryStat.Uid) {
		database.Close()
		return errors.New("output directory must be owned by root or the invoking user and not writable by group or other users")
	}
	outputName := filepath.Base(outputPath)
	if outputName == "." || outputName == ".." || strings.ContainsAny(outputName, `/\\`) {
		database.Close()
		return errors.New("output filename is invalid")
	}
	if err := ensureAbsentAt(int(outputDirectory.Fd()), outputName); err != nil {
		database.Close()
		return err
	}

	temporaryName, temporaryDirectory, err := createTemporaryDirectory(int(outputDirectory.Fd()))
	if err != nil {
		database.Close()
		return err
	}
	published := false
	defer func() {
		cleanupErr := cleanupTemporaryDirectory(int(outputDirectory.Fd()), temporaryName, &temporaryDirectory)
		if cleanupErr == nil {
			return
		}
		if returnErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("clean temporary backup files: %w", cleanupErr))
		} else if published {
			returnErr = fmt.Errorf("backup was published at %s, but temporary backup cleanup failed: %w", outputPath, cleanupErr)
		} else {
			returnErr = fmt.Errorf("clean temporary backup files: %w", cleanupErr)
		}
	}()
	temporaryPath := procPath(temporaryDirectory, "snapshot.db")
	oldMask := unix.Umask(0o077)
	_, vacuumErr := database.ExecContext(ctx, "VACUUM INTO '"+strings.ReplaceAll(temporaryPath, "'", "''")+"'")
	unix.Umask(oldMask)
	closeErr := database.Close()
	if vacuumErr != nil {
		return fmt.Errorf("create consistent SQLite snapshot: %w", vacuumErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close source database after snapshot: %w", closeErr)
	}
	if err := verifyDatabase(ctx, temporaryDirectory); err != nil {
		return err
	}
	if err := syncPrivateSnapshot(temporaryDirectory); err != nil {
		return err
	}
	if err := unix.Renameat2(temporaryDirectory, "snapshot.db", int(outputDirectory.Fd()), outputName, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return errors.New("backup output already exists")
		}
		return fmt.Errorf("publish backup atomically without overwriting an existing file: %w", err)
	}
	published = true
	if err := unix.Fsync(int(outputDirectory.Fd())); err != nil {
		return fmt.Errorf("backup was published at %s but output-directory sync failed; inspect it before retrying: %w", outputPath, err)
	}
	return nil
}

func validateSourceDatabase(directoryFD int, databaseName string, directoryStat, databaseStat unix.Stat_t) error {
	if directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || directoryStat.Mode&0o7777 != 0o2750 {
		return errors.New("source database directory must be mode 02750")
	}
	if err := validateSourceDatabaseFile(directoryStat, databaseStat); err != nil {
		return fmt.Errorf("source database must be a regular mode-0640 file owned by its mode-02750 directory: %w", err)
	}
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
		if err := validateSourceDatabaseFile(directoryStat, stat); err != nil {
			return fmt.Errorf("SQLite %s sidecar: %w", suffix, err)
		}
	}
	return nil
}

func validateSourceDatabaseFile(directoryStat, fileStat unix.Stat_t) error {
	if fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Mode&0o7777 != 0o640 ||
		fileStat.Uid != directoryStat.Uid || fileStat.Gid != directoryStat.Gid {
		return errors.New("file ownership or permissions do not match the protected database boundary")
	}
	return nil
}

func cleanupTemporaryDirectory(parentFD int, name string, directoryFD *int) error {
	var cleanupErr error
	if *directoryFD >= 0 {
		if err := unix.Unlinkat(*directoryFD, "snapshot.db", 0); err != nil && !errors.Is(err, unix.ENOENT) {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove temporary snapshot link: %w", err))
		}
		if err := unix.Close(*directoryFD); err != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("close temporary backup directory: %w", err))
		}
		*directoryFD = -1
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove temporary backup directory: %w", err))
	} else if err == nil {
		if syncErr := unix.Fsync(parentFD); syncErr != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("sync output directory after cleanup: %w", syncErr))
		}
	}
	return cleanupErr
}

func openDirectory(path string) (*os.File, unix.Stat_t, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return nil, unix.Stat_t{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o022 != 0 {
		unix.Close(fd)
		return nil, unix.Stat_t{}, errors.New("directory must be real and not writable by group or other users")
	}
	return os.NewFile(uintptr(fd), path), stat, nil
}

func createTemporaryDirectory(parentFD int) (string, int, error) {
	for attempt := 0; attempt < 8; attempt++ {
		var random [12]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", -1, fmt.Errorf("create temporary backup name: %w", err)
		}
		name := ".homeos-backup-" + hex.EncodeToString(random[:])
		if err := unix.Mkdirat(parentFD, name, 0o700); err != nil {
			if errors.Is(err, unix.EEXIST) {
				continue
			}
			return "", -1, fmt.Errorf("create private temporary backup directory: %w", err)
		}
		if err := unix.Fsync(parentFD); err != nil {
			unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
			return "", -1, fmt.Errorf("sync output directory after temporary directory creation: %w", err)
		}
		fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
			return "", -1, fmt.Errorf("open private temporary backup directory: %w", err)
		}
		return name, fd, nil
	}
	return "", -1, errors.New("could not create a unique temporary backup directory")
}

func syncPrivateSnapshot(directoryFD int) error {
	fd, err := unix.Openat(directoryFD, "snapshot.db", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open snapshot for durability: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		unix.Close(fd)
		return fmt.Errorf("inspect snapshot: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return errors.New("snapshot must be a regular file")
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		unix.Close(fd)
		return fmt.Errorf("restrict backup permissions: %w", err)
	}
	if err := unix.Fsync(fd); err != nil {
		unix.Close(fd)
		return fmt.Errorf("sync snapshot: %w", err)
	}
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("close snapshot: %w", err)
	}
	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync temporary snapshot directory: %w", err)
	}
	return nil
}

func verifyDatabase(ctx context.Context, directoryFD int) error {
	uri := sqliteURI(procPath(directoryFD, "snapshot.db"))
	database, err := sql.Open("sqlite", uri)
	if err != nil {
		return fmt.Errorf("open backup for integrity check: %w", err)
	}
	rows, queryErr := database.QueryContext(ctx, "PRAGMA integrity_check")
	if queryErr != nil {
		closeErr := database.Close()
		return errors.Join(fmt.Errorf("check backup integrity: %w", queryErr), closeErr)
	}
	count := 0
	var resultErr error
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			resultErr = fmt.Errorf("read backup integrity result: %w", err)
			break
		}
		count++
		if result != "ok" {
			resultErr = fmt.Errorf("backup integrity check failed: %s", result)
			break
		}
	}
	resultErr = errors.Join(resultErr, rows.Err(), rows.Close(), database.Close())
	if resultErr != nil {
		return resultErr
	}
	if count != 1 {
		return errors.New("backup integrity check returned an unexpected result count")
	}
	return nil
}

func ensureAbsentAt(directoryFD int, name string) error {
	fd, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err == nil {
		unix.Close(fd)
		return errors.New("backup output already exists")
	}
	if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("inspect backup output: %w", err)
	}
	return nil
}

func trustedDirectoryOwner(owner uint32) bool {
	if owner == 0 || owner == uint32(os.Geteuid()) || owner == uint32(os.Getuid()) {
		return true
	}
	if value := os.Getenv("SUDO_UID"); value != "" {
		uid, err := strconv.ParseUint(value, 10, 32)
		return err == nil && owner == uint32(uid)
	}
	return false
}

func procPath(directoryFD int, name string) string {
	return "/proc/self/fd/" + strconv.Itoa(directoryFD) + "/" + name
}

func sqliteURI(path string) string {
	return (&url.URL{Scheme: "file", Path: path}).String() + "?mode=ro"
}

func validateAbsolutePath(name, path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%s path must be absolute and normalized", name)
	}
	return nil
}

func fatal(format string, values ...any) {
	fmt.Fprintf(os.Stderr, "homeos-db-backup: "+format+"\n", values...)
	os.Exit(1)
}
