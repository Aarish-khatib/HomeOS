//go:build linux

package supportbundle

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

const maxRecipientFileBytes = 8 << 10

var outputNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,110}\.json\.age$`)

type RunOptions struct {
	EffectiveUID  int
	Terminal      bool
	Collector     Collector
	RecipientFile string
	OutputPath    string
	Input         io.Reader
	Output        io.Writer
	Now           func() time.Time
	Random        io.Reader
}

func Run(ctx context.Context, options RunOptions) error {
	if options.EffectiveUID != 0 {
		return errors.New("this command must run as root")
	}
	if !options.Terminal {
		return errors.New("support bundle export requires an interactive terminal")
	}
	if options.Collector == nil || options.Input == nil || options.Output == nil {
		return errors.New("support bundle configuration is incomplete")
	}
	if !filepath.IsAbs(options.OutputPath) || filepath.Clean(options.OutputPath) != options.OutputPath ||
		!outputNamePattern.MatchString(filepath.Base(options.OutputPath)) {
		return errors.New("support bundle output path is invalid")
	}
	recipients, err := readRecipients(options.RecipientFile)
	if err != nil {
		return err
	}
	directoryFD, outputName, err := openOutputDirectory(options.OutputPath)
	if err != nil {
		return err
	}
	defer unix.Close(directoryFD)

	report, err := options.Collector.Collect(ctx)
	if err != nil {
		return errors.New("support information could not be collected")
	}
	if options.Now != nil {
		report.GeneratedAt = options.Now().UTC()
	}
	plain, err := CanonicalJSON(report)
	if err != nil {
		return err
	}
	randomSource := options.Random
	if randomSource == nil {
		randomSource = rand.Reader
	}
	var nonce [6]byte
	if _, err := io.ReadFull(randomSource, nonce[:]); err != nil {
		return errors.New("support bundle confirmation could not be generated")
	}
	confirmation := "EXPORT HOMEOS SUPPORT " + strings.ToUpper(hex.EncodeToString(nonce[:]))
	if _, err := io.WriteString(options.Output, "Review the complete redacted report below. It will be encrypted only after confirmation.\n"); err != nil {
		return errors.New("support bundle preview could not be displayed")
	}
	if _, err := options.Output.Write(plain); err != nil {
		return errors.New("support bundle preview could not be displayed")
	}
	if _, err := io.WriteString(options.Output, "\n\nType this exact phrase to encrypt and save the reviewed report:\n"+confirmation+"\n> "); err != nil {
		return errors.New("support bundle preview could not be displayed")
	}
	reader := bufio.NewReaderSize(options.Input, len(confirmation)+2)
	line, readErr := reader.ReadSlice('\n')
	if readErr != nil || strings.TrimSuffix(string(line), "\n") != confirmation {
		return errors.New("support bundle confirmation did not match")
	}
	if err := publishEncrypted(outputName, directoryFD, plain, recipients); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(options.Output, "Encrypted support bundle saved as %s (%d bytes).\n", outputName, len(plain)); err != nil {
		return errors.New("support bundle was saved but the receipt could not be displayed")
	}
	return nil
}

func readRecipients(path string) ([]age.Recipient, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("recipient file is invalid")
	}
	directoryFD, err := openDirectoryNoSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("recipient file is unavailable")
	}
	defer unix.Close(directoryFD)
	fd, err := unix.Openat(directoryFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("recipient file is unavailable")
	}
	file := os.NewFile(uintptr(fd), "support-recipient")
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o777 != 0o600 || stat.Size < 1 || stat.Size > maxRecipientFileBytes {
		return nil, errors.New("recipient file permissions or size are invalid")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRecipientFileBytes+1))
	if err != nil || len(data) > maxRecipientFileBytes {
		return nil, errors.New("recipient file is invalid")
	}
	var recipients []age.Recipient
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(recipients) >= 16 {
			return nil, errors.New("recipient count exceeds its limit")
		}
		recipient, err := age.ParseX25519Recipient(line)
		if err != nil {
			return nil, errors.New("recipient entry is invalid")
		}
		recipients = append(recipients, recipient)
	}
	if len(recipients) == 0 {
		return nil, errors.New("recipient file contains no recipients")
	}
	return recipients, nil
}

func openOutputDirectory(outputPath string) (int, string, error) {
	directory := filepath.Dir(outputPath)
	name := filepath.Base(outputPath)
	fd, err := openDirectoryNoSymlinks(directory)
	if err != nil {
		return -1, "", errors.New("support bundle output directory is unavailable")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0o777 != 0o700 || stat.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 {
		_ = unix.Close(fd)
		return -1, "", errors.New("support bundle output directory owner or mode is invalid")
	}
	var existing unix.Stat_t
	if err := unix.Fstatat(fd, name, &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		_ = unix.Close(fd)
		return -1, "", errors.New("support bundle output already exists")
	} else if !errors.Is(err, unix.ENOENT) {
		_ = unix.Close(fd)
		return -1, "", errors.New("support bundle output cannot be checked")
	}
	return fd, name, nil
}

func openDirectoryNoSymlinks(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, errors.New("directory path is invalid")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}

func publishEncrypted(name string, directoryFD int, plain []byte, recipients []age.Recipient) error {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("support bundle staging could not be created")
	}
	temporary := ".homeos-support-" + hex.EncodeToString(nonce[:]) + ".tmp"
	fd, err := unix.Openat(directoryFD, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return errors.New("support bundle staging could not be created")
	}
	published := false
	file := os.NewFile(uintptr(fd), temporary)
	defer func() {
		if !published {
			_ = unix.Unlinkat(directoryFD, temporary, 0)
		}
		if file != nil {
			_ = file.Close()
		}
	}()
	writer, err := age.Encrypt(file, recipients...)
	if err == nil {
		_, err = io.Copy(writer, bytes.NewReader(plain))
	}
	if err != nil {
		if writer != nil {
			_ = writer.Close()
		}
		return errors.New("support bundle encryption failed")
	}
	if err := writer.Close(); err != nil {
		return errors.New("support bundle encryption failed")
	}
	if err := file.Sync(); err != nil {
		return errors.New("support bundle could not be synced")
	}
	if err := unix.Renameat2(directoryFD, temporary, directoryFD, name, unix.RENAME_NOREPLACE); err != nil {
		return errors.New("support bundle output could not be published")
	}
	published = true
	if err := file.Close(); err != nil {
		file = nil
		_ = unix.Unlinkat(directoryFD, name, 0)
		_ = unix.Fsync(directoryFD)
		return errors.New("support bundle file could not be closed")
	}
	file = nil
	if err := unix.Fsync(directoryFD); err != nil {
		_ = unix.Unlinkat(directoryFD, name, 0)
		_ = unix.Fsync(directoryFD)
		return errors.New("support bundle output directory could not be synced")
	}
	return nil
}
