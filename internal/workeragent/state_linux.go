//go:build linux

package workeragent

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func validateStateDir(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect worker state directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0o700 {
		return errors.New("worker state directory must be owned by this account, mode 0700, and not a symlink")
	}
	return nil
}

func ensureStateDir(directory string) error { return validateStateDir(directory) }

func writePrivateKey(directory string, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("worker private key has an invalid size")
	}
	return writeExclusive(filepath.Join(directory, "worker.key"), key)
}

func writeConfig(directory string, workerConfig config) error {
	encoded, err := json.Marshal(workerConfig)
	if err != nil {
		return fmt.Errorf("encode worker config: %w", err)
	}
	return writeExclusive(filepath.Join(directory, "worker.json"), encoded)
}

func existingPrivateKey(directory string) (ed25519.PrivateKey, bool, error) {
	key, err := readChecked(filepath.Join(directory, "worker.key"), ed25519.PrivateKeySize)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			if _, configErr := readChecked(filepath.Join(directory, "worker.json"), 4096); configErr == nil {
				return nil, false, errors.New("worker config exists without its private key")
			} else if !errors.Is(configErr, unix.ENOENT) {
				return nil, false, errors.New("worker config exists but could not be safely read")
			}
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read existing worker private key: %w", err)
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, false, errors.New("existing worker private key has an invalid size")
	}
	return ed25519.PrivateKey(key), true, nil
}

func existingConfigMatches(directory string, expected config) (bool, error) {
	content, err := readChecked(filepath.Join(directory, "worker.json"), 4096)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("read existing worker config: %w", err)
	}
	var existing config
	if err := json.Unmarshal(content, &existing); err != nil || existing != expected {
		return false, errors.New("existing worker state belongs to a different coordinator or worker ID")
	}
	return true, nil
}

func writeExclusive(filename string, data []byte) error {
	fd, err := unix.Open(filename, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create private worker state: %w", err)
	}
	file := os.NewFile(uintptr(fd), filename)
	if file == nil {
		_ = unix.Close(fd)
		return errors.New("open private worker state")
	}
	remaining := data
	for len(remaining) > 0 {
		count, writeErr := file.Write(remaining)
		if writeErr != nil {
			_ = file.Close()
			_ = os.Remove(filename)
			return fmt.Errorf("write private worker state: %w", writeErr)
		}
		if count == 0 {
			_ = file.Close()
			_ = os.Remove(filename)
			return io.ErrShortWrite
		}
		remaining = remaining[count:]
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(filename)
		return fmt.Errorf("sync private worker state: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(filename)
		return fmt.Errorf("close private worker state: %w", err)
	}
	directoryFD, err := unix.Open(filepath.Dir(filename), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open worker state directory: %w", err)
	}
	defer unix.Close(directoryFD)
	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync worker state directory: %w", err)
	}
	return nil
}

func loadState(directory string) (config, ed25519.PrivateKey, error) {
	if err := validateStateDir(directory); err != nil {
		return config{}, nil, err
	}
	encodedConfig, err := readChecked(filepath.Join(directory, "worker.json"), 4096)
	if err != nil {
		return config{}, nil, fmt.Errorf("read worker config: %w", err)
	}
	var workerConfig config
	if err := json.Unmarshal(encodedConfig, &workerConfig); err != nil || !validWorkerID(workerConfig.WorkerID) {
		return config{}, nil, errors.New("worker config is invalid")
	}
	coordinator, err := validateCoordinator(workerConfig.Coordinator)
	if err != nil || coordinator != workerConfig.Coordinator {
		return config{}, nil, errors.New("worker coordinator config is invalid")
	}
	privateBytes, err := readChecked(filepath.Join(directory, "worker.key"), ed25519.PrivateKeySize)
	if err != nil || len(privateBytes) != ed25519.PrivateKeySize {
		return config{}, nil, errors.New("worker private key is unavailable or invalid")
	}
	return workerConfig, ed25519.PrivateKey(privateBytes), nil
}

func readChecked(filename string, maximum int) ([]byte, error) {
	fd, err := unix.Open(filename, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), filename)
	if file == nil {
		_ = unix.Close(fd)
		return nil, errors.New("open worker state file")
	}
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0o777 != 0o600 || stat.Size > int64(maximum) {
		return nil, errors.New("worker state file must be regular, owned by this account, mode 0600, and bounded")
	}
	content, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(content) > maximum {
		return nil, errors.New("worker state file is unreadable or oversized")
	}
	return content, nil
}

func readOptionalAdmissionPolicy(directory string) ([]byte, bool, error) {
	content, err := readChecked(filepath.Join(directory, "resource-limits.json"), maximumAdmissionPolicyBytes)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return content, true, nil
}
