//go:build windows

package workeragent

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	workerKeyEntropy  = "HomeOS worker identity v1"
	maxWindowsKeyBlob = 16 << 10
)

func currentUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return nil, errors.New("read current Windows user SID")
	}
	return user.User.Sid, nil
}

func privateSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sidText := sid.String()
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("O:%sD:P(A;;FA;;;%s)", sidText, sidText))
	if err != nil {
		return nil, errors.New("create private Windows security descriptor")
	}
	return sd, nil
}

func privateSecurityAttributes() (*windows.SecurityAttributes, error) {
	sd, err := privateSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

func ensureStateDir(directory string) error {
	if !filepath.IsAbs(directory) {
		return errors.New("worker state directory must be absolute")
	}
	base, err := DefaultStateDir()
	if err == nil && strings.EqualFold(filepath.Clean(directory), filepath.Clean(base)) {
		homeOSDir := filepath.Dir(base)
		if err := ensurePrivateDirectory(homeOSDir); err != nil {
			return err
		}
	}
	if err := ensurePrivateDirectory(directory); err != nil {
		return err
	}
	return validateStateDir(directory)
}

func ensurePrivateDirectory(directory string) error {
	if err := validateStateDir(directory); err == nil {
		return nil
	}
	attrs, err := privateSecurityAttributes()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return errors.New("worker state directory path is invalid")
	}
	if err := windows.CreateDirectory(name, attrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("create private worker state directory: %w", err)
	}
	return validateStateDir(directory)
}

func openPath(path string, access uint32, directory bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, errors.New("worker state path is invalid")
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	return windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, flags, 0)
}

func validateHandle(handle windows.Handle, directory bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return errors.New("inspect worker state handle")
	}
	attrs := info.FileAttributes
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return errors.New("worker state path has an unsafe type or reparse point")
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return errors.New("inspect worker state permissions")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return errors.New("inspect worker state owner")
	}
	expected, err := currentUserSID()
	if err != nil || !owner.Equals(expected) {
		return errors.New("worker state must be owned by the current user")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("worker state permissions must block inherited access")
	}
	actualDACL, _, err := sd.DACL()
	if err != nil || actualDACL == nil {
		return errors.New("worker state permissions are unavailable")
	}
	expectedSD, err := privateSecurityDescriptor()
	if err != nil {
		return err
	}
	expectedDACL, _, err := expectedSD.DACL()
	if err != nil || expectedDACL == nil || actualDACL.AceCount != expectedDACL.AceCount {
		return errors.New("worker state permissions grant unexpected access")
	}
	actualText := sd.String()
	expectedText := expectedSD.String()
	if !strings.EqualFold(actualText, expectedText) {
		return errors.New("worker state permissions grant unexpected access")
	}
	return nil
}

func validateStateDir(directory string) error {
	if !filepath.IsAbs(directory) {
		return errors.New("worker state directory must be absolute")
	}
	handle, err := openPath(directory, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, true)
	if err != nil {
		return fmt.Errorf("inspect worker state directory: %w", err)
	}
	defer windows.CloseHandle(handle)
	return validateHandle(handle, true)
}

func writePrivateKey(directory string, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("worker private key has an invalid size")
	}
	ciphertext, err := protectWorkerKey(key)
	if err != nil {
		return err
	}
	defer wipeBytes(ciphertext)
	return writeExclusive(filepath.Join(directory, "worker.key"), ciphertext)
}

func protectWorkerKey(key []byte) ([]byte, error) {
	input := windows.DataBlob{Size: uint32(len(key)), Data: &key[0]}
	entropyBytes := []byte(workerKeyEntropy)
	entropy := windows.DataBlob{Size: uint32(len(entropyBytes)), Data: &entropyBytes[0]}
	var output windows.DataBlob
	if err := windows.CryptProtectData(&input, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return nil, errors.New("protect worker private key with Windows DPAPI")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}

func unprotectWorkerKey(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext) > maxWindowsKeyBlob {
		return nil, errors.New("worker private key blob is invalid")
	}
	input := windows.DataBlob{Size: uint32(len(ciphertext)), Data: &ciphertext[0]}
	entropyBytes := []byte(workerKeyEntropy)
	entropy := windows.DataBlob{Size: uint32(len(entropyBytes)), Data: &entropyBytes[0]}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &output); err != nil {
		return nil, errors.New("worker private key cannot be decrypted for this Windows account")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(output.Data)))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}

func writeConfig(directory string, workerConfig config) error {
	encoded, err := json.Marshal(workerConfig)
	if err != nil {
		return fmt.Errorf("encode worker config: %w", err)
	}
	return writeExclusive(filepath.Join(directory, "worker.json"), encoded)
}

func writeExclusive(filename string, data []byte) error {
	attrs, err := privateSecurityAttributes()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(filename)
	if err != nil {
		return errors.New("worker state filename is invalid")
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ, attrs, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("create private worker state: %w", err)
	}
	file := os.NewFile(uintptr(handle), filename)
	if file == nil {
		_ = windows.CloseHandle(handle)
		_ = os.Remove(filename)
		return errors.New("open private worker state")
	}
	if err := validateHandle(handle, false); err != nil {
		_ = file.Close()
		_ = os.Remove(filename)
		return err
	}
	for len(data) > 0 {
		count, writeErr := file.Write(data)
		if writeErr != nil || count == 0 {
			_ = file.Close()
			_ = os.Remove(filename)
			if writeErr != nil {
				return fmt.Errorf("write private worker state: %w", writeErr)
			}
			return io.ErrShortWrite
		}
		data = data[count:]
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
	return nil
}

func readChecked(filename string, maximum int) ([]byte, error) {
	handle, err := openPath(filename, windows.GENERIC_READ|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, false)
	if err != nil {
		return nil, err
	}
	if err := validateHandle(handle, false); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	file := os.NewFile(uintptr(handle), filename)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("open worker state file")
	}
	// The os.File now owns the handle.
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(content) > maximum {
		return nil, errors.New("worker state file is unreadable or oversized")
	}
	return content, nil
}

func readOptionalAdmissionPolicy(directory string) ([]byte, bool, error) {
	content, err := readChecked(filepath.Join(directory, "resource-limits.json"), maximumAdmissionPolicyBytes)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return content, true, nil
}

func existingPrivateKey(directory string) (ed25519.PrivateKey, bool, error) {
	ciphertext, err := readChecked(filepath.Join(directory, "worker.key"), maxWindowsKeyBlob)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			if _, configErr := readChecked(filepath.Join(directory, "worker.json"), 4096); configErr == nil {
				return nil, false, errors.New("worker config exists without its private key")
			} else if !errors.Is(configErr, windows.ERROR_FILE_NOT_FOUND) {
				return nil, false, errors.New("worker config exists but could not be safely read")
			}
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read existing worker private key: %w", err)
	}
	key, err := unprotectWorkerKey(ciphertext)
	wipeBytes(ciphertext)
	if err != nil || len(key) != ed25519.PrivateKeySize {
		wipeBytes(key)
		return nil, false, errors.New("existing worker private key is invalid or unavailable")
	}
	return ed25519.PrivateKey(key), true, nil
}

func existingConfigMatches(directory string, expected config) (bool, error) {
	content, err := readChecked(filepath.Join(directory, "worker.json"), 4096)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return false, nil
		}
		return false, fmt.Errorf("read existing worker config: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(content)))
	decoder.DisallowUnknownFields()
	var existing config
	if err := decoder.Decode(&existing); err != nil || existing != expected {
		return false, errors.New("existing worker state belongs to a different coordinator or worker ID")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return false, errors.New("existing worker config contains trailing data")
	}
	return true, nil
}

func loadState(directory string) (config, ed25519.PrivateKey, error) {
	if err := validateStateDir(directory); err != nil {
		return config{}, nil, err
	}
	encodedConfig, err := readChecked(filepath.Join(directory, "worker.json"), 4096)
	if err != nil {
		return config{}, nil, fmt.Errorf("read worker config: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(encodedConfig)))
	decoder.DisallowUnknownFields()
	var workerConfig config
	if err := decoder.Decode(&workerConfig); err != nil || !validWorkerID(workerConfig.WorkerID) || decoder.Decode(new(any)) != io.EOF {
		return config{}, nil, errors.New("worker config is invalid")
	}
	coordinator, err := validateCoordinator(workerConfig.Coordinator)
	if err != nil || coordinator != workerConfig.Coordinator {
		return config{}, nil, errors.New("worker coordinator config is invalid")
	}
	ciphertext, err := readChecked(filepath.Join(directory, "worker.key"), maxWindowsKeyBlob)
	if err != nil {
		return config{}, nil, errors.New("worker private key is unavailable or invalid")
	}
	privateBytes, err := unprotectWorkerKey(ciphertext)
	wipeBytes(ciphertext)
	if err != nil || len(privateBytes) != ed25519.PrivateKeySize {
		wipeBytes(privateBytes)
		return config{}, nil, errors.New("worker private key is unavailable or invalid")
	}
	return workerConfig, ed25519.PrivateKey(privateBytes), nil
}
