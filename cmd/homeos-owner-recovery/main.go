package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"homeos/internal/config"
	"homeos/internal/store"

	"golang.org/x/sys/unix"
)

type stringList []string

func (s *stringList) String() string         { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error { *s = append(*s, strings.TrimSpace(value)); return nil }

func main() {
	unix.Umask(0o027)
	databasePath := flag.String("database", filepath.Join(config.DefaultStateDir, "homeos.db"), "HomeOS SQLite database path")
	subject := flag.String("subject", "", "exact existing OIDC owner subject")
	output := flag.String("output-file", "", "new private file for the one-time recovery code")
	list := flag.Bool("list-devices", false, "list device IDs for the specified owner")
	var revoke stringList
	flag.Var(&revoke, "revoke-device", "device ID to revoke on successful recovery; repeat for multiple devices")
	flag.Parse()
	if flag.NArg() != 0 {
		fatal("unexpected positional arguments")
	}
	if os.Geteuid() != 0 {
		fatal("this command must run as root")
	}
	if err := servicesInactive(); err != nil {
		fatal("HomeOS services must be inactive: %v", err)
	}
	databaseDirectory, safeDatabasePath, err := openDatabasePath(*databasePath)
	if err != nil {
		fatal("database is not safe to use: %v", err)
	}
	defer databaseDirectory.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := store.OpenHomeOS(ctx, safeDatabasePath)
	if err != nil {
		fatal("open HomeOS state: %v", err)
	}
	defer db.Close()
	if strings.TrimSpace(*subject) == "" {
		fatal("--subject is required")
	}
	if *list {
		if len(revoke) > 0 || *output != "" {
			fatal("--list-devices cannot be combined with grant options")
		}
		devices, err := db.ListOwnerDevices(ctx, *subject)
		if err != nil {
			fatal("list owner devices: %v", err)
		}
		encoded, err := marshalDeviceList(devices)
		if err != nil {
			fatal("encode owner devices: %v", err)
		}
		fmt.Println(string(encoded))
		return
	}
	if len(revoke) == 0 || *output == "" {
		fatal("grant mode requires at least one --revoke-device and --output-file")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		fatal("generate recovery code: %v", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	if err := publishRecoveryCode(*output, token); err != nil {
		fatal("publish recovery-code file: %v", err)
	}
	digest := sha256.Sum256([]byte(token))
	expires := time.Now().UTC().Add(10 * time.Minute)
	if err := db.CreateOwnerRecoveryGrant(ctx, hex.EncodeToString(digest[:]), *subject, revoke, expires); err != nil {
		_ = os.Remove(*output)
		fatal("create owner recovery grant: %v", err)
	}
	fmt.Printf("Created one-time recovery code at %s; it expires at %s UTC. Keep the file private and delete it after use.\n", *output, expires.Format(time.RFC3339))
}

func marshalDeviceList(devices []store.Device) ([]byte, error) {
	type deviceSummary struct {
		ID      string `json:"deviceId"`
		Label   string `json:"label"`
		Revoked bool   `json:"revoked"`
	}
	summaries := make([]deviceSummary, 0, len(devices))
	for _, device := range devices {
		summaries = append(summaries, deviceSummary{ID: device.ID, Label: device.Label, Revoked: device.RevokedAt != nil})
	}
	return json.MarshalIndent(summaries, "", "  ")
}

func servicesInactive() error {
	for _, name := range []string{"homeos.service", "homeos-host.service"} {
		cmd := exec.Command("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", name)
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("check %s: %w", name, err)
		}
		state := strings.TrimSpace(string(out))
		if state != "inactive" && state != "failed" {
			return fmt.Errorf("%s state is %q", name, state)
		}
	}
	return nil
}

func openDatabasePath(path string) (*os.File, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, "", errors.New("database path must be absolute and normalized")
	}
	parentPath := filepath.Dir(path)
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open filesystem root: %w", err)
	}
	components := strings.Split(strings.TrimPrefix(parentPath, string(filepath.Separator)), string(filepath.Separator))
	for index, component := range components {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			unix.Close(fd)
			return nil, "", fmt.Errorf("open database directory component %q without following symlinks: %w", component, openErr)
		}
		unix.Close(fd)
		fd = next
		var directoryStat unix.Stat_t
		if statErr := unix.Fstat(fd, &directoryStat); statErr != nil {
			unix.Close(fd)
			return nil, "", fmt.Errorf("inspect database directory component %q: %w", component, statErr)
		}
		if directoryStat.Mode&unix.S_IFMT != unix.S_IFDIR || directoryStat.Mode&0o022 != 0 ||
			(index < len(components)-1 && directoryStat.Uid != 0) {
			unix.Close(fd)
			return nil, "", fmt.Errorf("database directory component %q is not protected", component)
		}
	}
	var parentStat unix.Stat_t
	if err := unix.Fstat(fd, &parentStat); err != nil {
		unix.Close(fd)
		return nil, "", fmt.Errorf("inspect database parent directory: %w", err)
	}
	name := filepath.Base(path)
	databaseFD, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		unix.Close(fd)
		return nil, "", fmt.Errorf("open database without following symlinks: %w", err)
	}
	var databaseStat unix.Stat_t
	statErr := unix.Fstat(databaseFD, &databaseStat)
	closeErr := unix.Close(databaseFD)
	if statErr != nil || closeErr != nil {
		unix.Close(fd)
		return nil, "", fmt.Errorf("inspect or close database file: %w", errors.Join(statErr, closeErr))
	}
	if databaseStat.Mode&unix.S_IFMT != unix.S_IFREG || databaseStat.Mode&0o022 != 0 || databaseStat.Uid != parentStat.Uid {
		unix.Close(fd)
		return nil, "", errors.New("database must be a protected regular file owned by its protected parent directory")
	}
	directory := os.NewFile(uintptr(fd), parentPath)
	return directory, filepath.Join("/proc/self/fd", strconv.Itoa(fd), name), nil
}

func publishRecoveryCode(path, token string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || token == "" {
		return errors.New("output path or recovery code is invalid")
	}
	directory, err := openProtectedDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	name := filepath.Base(path)
	if name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
		return errors.New("output filename is invalid")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Errorf("generate temporary filename: %w", err)
	}
	temporary := ".homeos-recovery-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(int(directory.Fd()), temporary,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create private temporary file: %w", err)
	}
	file := os.NewFile(uintptr(fd), temporary)
	published := false
	defer func() {
		_ = file.Close()
		if !published {
			_ = unix.Unlinkat(int(directory.Fd()), temporary, 0)
		}
	}()
	if _, err := file.WriteString(token + "\n"); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := unix.Renameat2(int(directory.Fd()), temporary, int(directory.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("publish without overwriting: %w", err)
	}
	published = true
	if err := directory.Sync(); err != nil {
		_ = unix.Unlinkat(int(directory.Fd()), name, 0)
		_ = directory.Sync()
		return fmt.Errorf("sync output directory after publication: %w", err)
	}
	return nil
}

func openProtectedDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("output directory path must be absolute and normalized")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("open output directory component %q without following symlinks: %w", component, openErr)
		}
		unix.Close(fd)
		fd = next
		var stat unix.Stat_t
		if statErr := unix.Fstat(fd, &stat); statErr != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("inspect output directory component %q: %w", component, statErr)
		}
		if stat.Uid != 0 || stat.Mode&0o022 != 0 {
			unix.Close(fd)
			return nil, fmt.Errorf("output path component %q must be root-owned and not group- or world-writable", component)
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "homeos-owner-recovery: "+format+"\n", args...)
	os.Exit(1)
}
