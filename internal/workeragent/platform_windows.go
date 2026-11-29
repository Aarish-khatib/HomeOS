//go:build windows

package workeragent

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func platformName() string { return "windows" }

func DefaultStateDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New("LOCALAPPDATA is unavailable or not absolute")
	}
	return filepath.Join(base, "HomeOS", "worker"), nil
}

func lowerWorkerSchedulingPriority() error {
	process := windows.CurrentProcess()
	priority, err := windows.GetPriorityClass(process)
	if err != nil {
		return err
	}
	if priority == windows.IDLE_PRIORITY_CLASS || priority == windows.BELOW_NORMAL_PRIORITY_CLASS {
		return nil
	}
	return windows.SetPriorityClass(process, windows.BELOW_NORMAL_PRIORITY_CLASS)
}
