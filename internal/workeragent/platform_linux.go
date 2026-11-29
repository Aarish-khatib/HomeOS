//go:build linux

package workeragent

import "syscall"

func platformName() string { return "linux" }

func DefaultStateDir() (string, error) { return "/var/lib/homeos-worker", nil }

func lowerWorkerSchedulingPriority() error {
	currentPriority, err := syscall.Getpriority(syscall.PRIO_PROCESS, 0)
	if err != nil {
		return err
	}
	// Linux reports 20 - nice from getpriority. A value at or below 10
	// means the process already runs at nice 10 or lower priority.
	if currentPriority <= 10 {
		return nil
	}
	return syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
}
