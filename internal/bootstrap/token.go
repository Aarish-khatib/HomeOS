package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"homeos/internal/auth"
)

type Repository interface {
	CountUsers(context.Context) (int, error)
	RegisterBootstrapToken(context.Context, string, time.Time) (bool, error)
}

func EnsureOwnerToken(ctx context.Context, repository Repository, stateDir string) (string, bool, error) {
	if repository == nil || !filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir {
		return "", false, errors.New("bootstrap repository and normalized absolute state directory are required")
	}
	users, err := repository.CountUsers(ctx)
	if err != nil {
		return "", false, err
	}
	path := filepath.Join(stateDir, "bootstrap-token")
	if users > 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", false, fmt.Errorf("remove consumed bootstrap token file: %w", err)
		}
		return path, false, nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", false, fmt.Errorf("create HomeOS state directory: %w", err)
	}
	directoryInfo, err := os.Lstat(stateDir)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return "", false, errors.New("HomeOS state path must be a real directory, not a symbolic link")
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return "", false, fmt.Errorf("restrict HomeOS state directory permissions: %w", err)
	}
	var token string
	created := false
	info, statErr := os.Lstat(path)
	if statErr == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
			return "", false, errors.New("bootstrap token file must be a private regular file")
		}
		file, err := os.Open(path)
		if err != nil {
			return "", false, fmt.Errorf("read bootstrap token file: %w", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(file, 257))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || len(data) > 256 {
			return "", false, errors.New("bootstrap token file could not be read safely")
		}
		token = strings.TrimSpace(string(data))
	} else if errors.Is(statErr, os.ErrNotExist) {
		secret, err := auth.NewSessionSigningKey()
		if err != nil {
			return "", false, err
		}
		token = base64.RawURLEncoding.EncodeToString(secret)
		temp, err := os.CreateTemp(stateDir, ".bootstrap-*.tmp")
		if err != nil {
			return "", false, fmt.Errorf("create bootstrap token file: %w", err)
		}
		defer os.Remove(temp.Name())
		if err := temp.Chmod(0o600); err != nil {
			temp.Close()
			return "", false, err
		}
		if _, err := temp.WriteString(token + "\n"); err != nil {
			temp.Close()
			return "", false, fmt.Errorf("write bootstrap token: %w", err)
		}
		if err := temp.Sync(); err != nil {
			temp.Close()
			return "", false, fmt.Errorf("sync bootstrap token: %w", err)
		}
		if err := temp.Close(); err != nil {
			return "", false, err
		}
		if err := os.Rename(temp.Name(), path); err != nil {
			return "", false, fmt.Errorf("activate bootstrap token: %w", err)
		}
		created = true
	} else {
		return "", false, fmt.Errorf("inspect bootstrap token file: %w", statErr)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return "", false, errors.New("bootstrap token file does not contain a valid token")
	}
	digest := sha256.Sum256([]byte(token))
	_, err = repository.RegisterBootstrapToken(ctx, hex.EncodeToString(digest[:]), time.Now().Add(30*24*time.Hour))
	if err != nil {
		return "", false, fmt.Errorf("register bootstrap token: %w", err)
	}
	return path, created, nil
}
