package appsecrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const MaxValueBytes = 16 << 10

var logicalName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var appID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// Store holds app secrets outside HomeOS state and catalog data. Root is
// expected to be a dedicated root-owned 0700 directory in production.
type Store struct{ Root string }

func ValidateValue(value []byte) error {
	if len(value) == 0 || len(value) > MaxValueBytes || !utf8.Valid(value) || strings.IndexByte(string(value), 0) >= 0 {
		return errors.New("secret value must be non-empty valid UTF-8 without NUL and at most 16 KiB")
	}
	return nil
}

func (s Store) Set(app, name string, value []byte) error {
	if err := ValidateValue(value); err != nil {
		return err
	}
	path, dir, err := s.paths(app, name)
	if err != nil {
		return err
	}
	if err := s.ensureDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".secret-*.tmp")
	if err != nil {
		return errors.New("create secret temporary file")
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(0444); err == nil {
		_, err = tmp.Write(value)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("write secret file")
	}
	if err = rejectUnsafeFile(path); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return errors.New("activate secret file")
	}
	if err = os.Chmod(path, 0444); err != nil {
		return errors.New("restrict secret file permissions")
	}
	if d, openErr := os.Open(dir); openErr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s Store) Delete(app, name string) error {
	path, dir, err := s.paths(app, name)
	if err != nil {
		return err
	}
	if err := s.ensureDir(dir); err != nil {
		return err
	}
	if err := rejectUnsafeFile(path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("remove secret file")
	}
	if d, openErr := os.Open(dir); openErr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s Store) IsSet(app, name string) (bool, error) {
	path, dir, err := s.paths(app, name)
	if err != nil {
		return false, err
	}
	if err := s.ensureDir(dir); err != nil {
		return false, err
	}
	if err := rejectUnsafeFile(path); err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("inspect secret file")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0444 {
		return false, errors.New("secret file permissions are unsafe")
	}
	return true, nil
}

// Presence checks whether one declared secret has a safe backing file without
// creating directories, changing permissions, or opening the secret contents.
func (s Store) Presence(app, name string) (bool, error) {
	path, dir, err := s.paths(app, name)
	if err != nil {
		return false, err
	}
	rootInfo, err := os.Lstat(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 || rootInfo.Mode().Perm() != 0700 {
		return false, errors.New("secret store root is unsafe")
	}
	dirInfo, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm() != 0700 {
		return false, errors.New("secret app directory is unsafe")
	}
	fileInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 || fileInfo.Mode().Perm() != 0444 {
		return false, errors.New("secret file is unsafe")
	}
	return true, nil
}

func (s Store) paths(app, name string) (string, string, error) {
	if !filepath.IsAbs(s.Root) || filepath.Clean(s.Root) != s.Root || !appID.MatchString(app) || !logicalName.MatchString(name) {
		return "", "", errors.New("secret store path or logical identifier is invalid")
	}
	return filepath.Join(s.Root, app, name), filepath.Join(s.Root, app), nil
}

func (s Store) ensureDir(dir string) error {
	if err := os.MkdirAll(s.Root, 0700); err != nil {
		return errors.New("create secret store")
	}
	for _, p := range []string{s.Root, dir} {
		if err := os.MkdirAll(p, 0700); err != nil {
			return errors.New("create secret directory")
		}
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("secret directory is unsafe")
		}
		if err := os.Chmod(p, 0700); err != nil {
			return errors.New("restrict secret directory")
		}
	}
	return nil
}

func rejectUnsafeFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("inspect secret file")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("secret file target is unsafe")
	}
	return nil
}
