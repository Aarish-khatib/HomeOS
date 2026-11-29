//go:build linux

package appbackup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaintenanceLockContentionAndRelease(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("lock ownership policy requires root")
	}
	directory, err := os.MkdirTemp("/root", "homeos-maintenance-lock-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "scheduler.lock")
	unlock, err := AcquireMaintenanceLock(path)
	if err != nil {
		t.Fatalf("AcquireMaintenanceLock() error = %v", err)
	}
	if _, err := AcquireMaintenanceLock(path); err == nil {
		t.Fatal("second maintenance lock unexpectedly succeeded")
	}
	unlock()
	thirdUnlock, err := AcquireMaintenanceLock(path)
	if err != nil {
		t.Fatalf("AcquireMaintenanceLock() after release error = %v", err)
	}
	thirdUnlock()
}
