package hearthside

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"homeos/internal/manifest"
)

const (
	DefaultAdapterPath = "/usr/lib/homeos/modules/minecraft/status.py"
	maxOutputBytes     = 8 << 10
	queryTimeout       = 5 * time.Second
)

var errUnknownStatus = errors.New("Hearthside adapter reported unknown status")

type ServiceStatus struct {
	Unit               string `json:"unit"`
	LoadState          string `json:"loadState"`
	ActiveState        string `json:"activeState"`
	SubState           string `json:"subState"`
	Result             string `json:"result"`
	CgroupVerified     bool   `json:"cgroupVerified"`
	JavaProcessInUnit  bool   `json:"javaProcessInUnit"`
	ExitCode           *int64 `json:"exitCode,omitempty"`
	MemoryCurrentBytes *int64 `json:"memoryCurrentBytes,omitempty"`
}

type Status struct {
	SchemaVersion int            `json:"schemaVersion"`
	ModuleID      string         `json:"moduleId"`
	Provider      string         `json:"provider"`
	ObservedAt    time.Time      `json:"observedAt"`
	State         string         `json:"state"`
	ErrorCode     string         `json:"errorCode,omitempty"`
	Service       *ServiceStatus `json:"service,omitempty"`
}

type StatusReader interface {
	Read(context.Context) (Status, error)
}

type Reader struct {
	adapterPath string
	run         func(context.Context, string) ([]byte, error)
}

func NewReader(adapterPath string) (*Reader, error) {
	if !filepath.IsAbs(adapterPath) || filepath.Clean(adapterPath) != adapterPath {
		return nil, errors.New("Hearthside adapter path must be absolute and normalized")
	}
	if err := validateTrustedAdapterPath(adapterPath); err != nil {
		return nil, err
	}
	return &Reader{adapterPath: adapterPath, run: runAdapter}, nil
}

func (r *Reader) Read(ctx context.Context) (Status, error) {
	if r == nil || r.run == nil || r.adapterPath == "" {
		return Status{}, errors.New("Hearthside status reader is unavailable")
	}
	queryContext, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	output, commandErr := r.run(queryContext, r.adapterPath)
	if len(output) == 0 || len(output) > maxOutputBytes {
		return Status{}, errors.New("Hearthside adapter response size is invalid")
	}
	status, err := DecodeStatus(output)
	if err != nil {
		return Status{}, fmt.Errorf("Hearthside adapter response is invalid: %w", err)
	}
	if commandErr != nil && (status.State != "unknown" || !errors.Is(commandErr, errUnknownStatus)) {
		return Status{}, errors.New("Hearthside status query failed")
	}
	return status, nil
}

func DecodeStatus(data []byte) (Status, error) {
	if len(data) == 0 || len(data) > maxOutputBytes {
		return Status{}, errors.New("status response size is invalid")
	}
	if err := manifest.ValidateJSON(data); err != nil {
		return Status{}, fmt.Errorf("status JSON is invalid: %w", err)
	}
	var evidenceShape struct {
		Service *struct {
			CgroupVerified    json.RawMessage `json:"cgroupVerified"`
			JavaProcessInUnit json.RawMessage `json:"javaProcessInUnit"`
		} `json:"service"`
	}
	if err := json.Unmarshal(data, &evidenceShape); err != nil {
		return Status{}, fmt.Errorf("status JSON shape is invalid: %w", err)
	}
	if evidenceShape.Service != nil && (len(evidenceShape.Service.CgroupVerified) == 0 || len(evidenceShape.Service.JavaProcessInUnit) == 0) {
		return Status{}, errors.New("service status omits required process evidence")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var status Status
	if err := decoder.Decode(&status); err != nil {
		return Status{}, fmt.Errorf("decode status response: %w", err)
	}
	if err := status.Validate(); err != nil {
		return Status{}, err
	}
	return status, nil
}

func (s Status) Validate() error {
	// Schema v2 intentionally rejects older packages that cannot prove the
	// service cgroup's process state; callers must fail closed on schema v1.
	if s.SchemaVersion != 2 || s.ModuleID != "minecraft" || s.Provider != "hearthside" {
		return errors.New("status identity or schema version is invalid")
	}
	if _, err := time.Parse(time.RFC3339Nano, s.ObservedAt.Format(time.RFC3339Nano)); err != nil || s.ObservedAt.IsZero() {
		return errors.New("status observation time is invalid")
	}
	switch s.State {
	case "running", "stopped", "failed", "transitioning", "not-installed":
		if s.Service == nil || s.ErrorCode != "" {
			return errors.New("known status requires service details and no error code")
		}
		if err := s.Service.Validate(); err != nil {
			return err
		}
		switch s.State {
		case "running":
			if s.Service.ActiveState != "active" || !s.Service.JavaProcessInUnit {
				return errors.New("running status conflicts with service process evidence")
			}
		case "stopped":
			if s.Service.ActiveState != "inactive" || s.Service.JavaProcessInUnit {
				return errors.New("stopped status conflicts with service process evidence")
			}
		case "failed":
			if s.Service.ActiveState != "failed" || s.Service.JavaProcessInUnit {
				return errors.New("failed status conflicts with service process evidence")
			}
		case "not-installed":
			if s.Service.LoadState != "not-found" || s.Service.JavaProcessInUnit {
				return errors.New("not-installed status conflicts with service process evidence")
			}
		case "transitioning":
			if s.Service.ActiveState != "activating" && s.Service.ActiveState != "deactivating" && s.Service.ActiveState != "reloading" {
				return errors.New("transitioning status conflicts with systemd state")
			}
		}
		return nil
	case "unknown":
		if s.Service != nil || !validErrorCode(s.ErrorCode) {
			return errors.New("unknown status requires a recognized error code and no service details")
		}
		return nil
	default:
		return errors.New("status state is invalid")
	}
}

func (s ServiceStatus) Validate() error {
	if s.Unit != "minecraft-server-kit.service" || !boundedText(s.LoadState) || !boundedText(s.ActiveState) ||
		!boundedText(s.SubState) || !boundedText(s.Result) || !s.CgroupVerified {
		return errors.New("service status fields are invalid")
	}
	if s.ExitCode != nil && *s.ExitCode < 0 {
		return errors.New("service exit code is invalid")
	}
	if s.MemoryCurrentBytes != nil && *s.MemoryCurrentBytes < 0 {
		return errors.New("service memory value is invalid")
	}
	return nil
}

func validErrorCode(value string) bool {
	switch value {
	case "systemctl_unavailable", "systemctl_query_failed", "systemd_output_too_large", "systemd_output_invalid", "systemd_output_incomplete",
		"process_evidence_unavailable", "process_evidence_conflict":
		return true
	default:
		return false
	}
}

func boundedText(value string) bool {
	if len(value) > 64 {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func runAdapter(ctx context.Context, adapterPath string) ([]byte, error) {
	command := exec.CommandContext(ctx, "/usr/bin/python3", adapterPath)
	command.Dir = "/"
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "PYTHONNOUSERSITE=1", "PYTHONSAFEPATH=1"}
	stdout := &limitedOutput{limit: maxOutputBytes}
	command.Stdout = stdout
	command.Stderr = io.Discard
	err := command.Run()
	if stdout.overflow {
		return nil, errors.New("Hearthside adapter output exceeded the limit")
	}
	if ctx.Err() != nil {
		return nil, errors.New("Hearthside adapter timed out")
	}
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 {
		return stdout.Bytes(), errUnknownStatus
	}
	return stdout.Bytes(), err
}

type limitedOutput struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedOutput) Write(data []byte) (int, error) {
	remaining := b.limit - b.Len()
	if remaining <= 0 {
		b.overflow = true
		return len(data), nil
	}
	if len(data) > remaining {
		b.overflow = true
		_, _ = b.Buffer.Write(data[:remaining])
		return len(data), nil
	}
	return b.Buffer.Write(data)
}

func validateTrustedAdapterPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect Hearthside adapter: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 64<<10 ||
		info.Mode().Perm()&0o022 != 0 || !rootOwned(info) {
		return errors.New("Hearthside adapter must be a root-owned, non-writable regular file")
	}
	for directory := filepath.Dir(path); ; directory = filepath.Dir(directory) {
		directoryInfo, err := os.Lstat(directory)
		if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 ||
			directoryInfo.Mode().Perm()&0o022 != 0 || !rootOwned(directoryInfo) {
			return errors.New("Hearthside adapter directories must be root-owned real directories not writable by group or other users")
		}
		if directory == string(filepath.Separator) {
			break
		}
	}
	pythonInfo, err := os.Stat("/usr/bin/python3")
	if err != nil || !pythonInfo.Mode().IsRegular() || pythonInfo.Mode().Perm()&0o022 != 0 ||
		pythonInfo.Mode().Perm()&0o111 == 0 || !rootOwned(pythonInfo) {
		return errors.New("system Python interpreter is not a trusted regular file")
	}
	return nil
}

func rootOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

var _ StatusReader = (*Reader)(nil)
