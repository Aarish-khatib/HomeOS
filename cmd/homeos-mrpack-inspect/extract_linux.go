//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
	"homeos/internal/minecraft/mrpack"
)

func extractPackOverridesSafely(archive *os.File, size int64, side mrpack.Side, target string) (string, error) {
	path, _, err := stagePackContentSafely(context.Background(), archive, size, side, target, mrpack.Pack{}, nil, false, mrpack.DownloadOptions{})
	return path, err
}

func stagePackContentSafely(ctx context.Context, archive *os.File, size int64, side mrpack.Side, target string, plan mrpack.Pack, selectedOptional []string, download bool, options mrpack.DownloadOptions) (string, mrpack.DownloadReport, error) {
	var report mrpack.DownloadReport
	var inspected mrpack.Pack
	if download {
		var err error
		inspected, err = mrpack.Inspect(archive, size, side)
		if err != nil {
			return "", report, err
		}
		selected, err := mrpack.SelectFiles(inspected, selectedOptional)
		if err != nil {
			return "", report, err
		}
		selectedPlan := inspected
		selectedPlan.Files = selected
		if !reflect.DeepEqual(selectedPlan, plan) {
			return "", report, errors.New("Modrinth archive or import selection changed after inspection")
		}
	}
	if archive == nil || !filepath.IsAbs(target) || filepath.Clean(target) != target || target == string(filepath.Separator) {
		return "", report, errors.New("content target must be a new absolute normalized directory")
	}
	parentPath, targetName := filepath.Dir(target), filepath.Base(target)
	if targetName == "." || targetName == ".." || strings.ContainsAny(targetName, `/\\`) || targetName == "" {
		return "", report, errors.New("content target directory name is invalid")
	}
	parentFD, err := openOutputParent(parentPath)
	if err != nil {
		return "", report, err
	}
	defer unix.Close(parentFD)
	var existing unix.Stat_t
	if err := unix.Fstatat(parentFD, targetName, &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return "", report, errors.New("content target already exists; refusing to replace it")
	} else if err != unix.ENOENT {
		return "", report, fmt.Errorf("inspect content target: %w", err)
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", report, fmt.Errorf("generate staging directory name: %w", err)
	}
	stageName := ".homeos-mrpack-content-stage-" + hex.EncodeToString(random[:])
	if err := unix.Mkdirat(parentFD, stageName, 0o700); err != nil {
		return "", report, fmt.Errorf("create private content stage: %w", err)
	}
	stageFD, err := unix.Openat(parentFD, stageName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		_ = unix.Unlinkat(parentFD, stageName, unix.AT_REMOVEDIR)
		return "", report, fmt.Errorf("open private content stage: %w", err)
	}
	var stageIdentity unix.Stat_t
	if err := unix.Fstat(stageFD, &stageIdentity); err != nil {
		unix.Close(stageFD)
		_ = unix.Unlinkat(parentFD, stageName, unix.AT_REMOVEDIR)
		return "", report, fmt.Errorf("inspect private content stage: %w", err)
	}
	stagedPack, extractErr := mrpack.ExtractOverridesIntoStage(archive, size, side, stageFD)
	if extractErr == nil && download && !reflect.DeepEqual(inspected, stagedPack) {
		extractErr = errors.New("Modrinth archive changed while content was being staged")
	}
	if extractErr == nil && download {
		selected, selectErr := mrpack.SelectFiles(inspected, selectedOptional)
		if selectErr != nil {
			extractErr = selectErr
		} else {
			inspected.Files = selected
			report, extractErr = mrpack.DownloadSelectedFiles(ctx, inspected, selectedOptional, stageFD, options)
		}
	}
	closeErr := unix.Close(stageFD)
	if err := errors.Join(extractErr, closeErr); err != nil {
		cleanupErr := removeStageIfSame(parentFD, stageName, &stageIdentity)
		return "", report, errors.Join(fmt.Errorf("stage Modrinth content: %w", err), cleanupErr)
	}
	if err := unix.Renameat2(parentFD, stageName, parentFD, targetName, unix.RENAME_NOREPLACE); err != nil {
		cleanupErr := removeStageIfSame(parentFD, stageName, &stageIdentity)
		return "", report, errors.Join(fmt.Errorf("publish staged content without replacing an existing directory: %w", err), cleanupErr)
	}
	if err := unix.Fsync(parentFD); err != nil {
		return target, report, fmt.Errorf("content was published at %s but its parent directory could not be synced: %w", target, err)
	}
	return target, report, nil
}

func openOutputParent(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, errors.New("override target parent must be an absolute normalized directory")
	}
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open filesystem root: %w", err)
	}
	if path == string(filepath.Separator) {
		return fd, nil
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			unix.Close(fd)
			return -1, errors.New("override target parent contains an invalid path component")
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if openErr != nil {
			return -1, fmt.Errorf("open override parent component %q without following links: %w", component, openErr)
		}
		fd = next
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR ||
			(stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) || stat.Mode&0o022 != 0 {
			unix.Close(fd)
			return -1, fmt.Errorf("override target parent component %q is not protected", component)
		}
	}
	return fd, nil
}

func removeStageIfSame(parentFD int, name string, identity *unix.Stat_t) error {
	var current unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if err == unix.ENOENT {
			return nil
		}
		return fmt.Errorf("inspect failed override stage before cleanup: %w", err)
	}
	if current.Mode&unix.S_IFMT != unix.S_IFDIR || current.Dev != identity.Dev || current.Ino != identity.Ino {
		return errors.New("failed override stage identity changed; preserved for manual inspection")
	}
	directoryFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open failed override stage for cleanup: %w", err)
	}
	if err := removeStageContents(directoryFD); err != nil {
		unix.Close(directoryFD)
		return err
	}
	if err := unix.Close(directoryFD); err != nil {
		return err
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && err != unix.ENOENT {
		return fmt.Errorf("remove failed override stage directory: %w", err)
	}
	return nil
}

func removeStageContents(directoryFD int) error {
	duplicate, err := unix.Dup(directoryFD)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(duplicate), "mrpack-stage-cleanup")
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return errors.New("failed override stage contains an unsafe entry; preserved for inspection")
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(directoryFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			nestedFD, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			var nestedStat unix.Stat_t
			statErr := unix.Fstat(nestedFD, &nestedStat)
			if statErr != nil || nestedStat.Dev != stat.Dev || nestedStat.Ino != stat.Ino {
				unix.Close(nestedFD)
				return errors.New("failed override stage changed during cleanup")
			}
			cleanupErr := removeStageContents(nestedFD)
			closeErr := unix.Close(nestedFD)
			if err := errors.Join(cleanupErr, closeErr); err != nil {
				return err
			}
			if err := unix.Unlinkat(directoryFD, name, unix.AT_REMOVEDIR); err != nil {
				return err
			}
		} else if err := unix.Unlinkat(directoryFD, name, 0); err != nil {
			return err
		}
	}
	return nil
}
