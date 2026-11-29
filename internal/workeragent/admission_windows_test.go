//go:build windows

package workeragent

import (
	"math"
	"testing"
	"time"
)

func TestWindowsResourceReadingsAreAvailableAndBounded(t *testing.T) {
	cpu, ok := windowsCPUPressure()
	if !ok || cpu < 0 || cpu > 1 {
		t.Fatalf("Windows CPU pressure = %v, readable = %v", cpu, ok)
	}
	memory, ok := windowsAvailableMemoryKiB()
	if !ok || memory == 0 {
		t.Fatalf("Windows available memory = %d KiB, readable = %v", memory, ok)
	}
	if percent, discharging, readable := windowsBatteryStatus(); readable && percent != nil && (*percent < 0 || *percent > 100) {
		t.Fatalf("Windows battery percent = %d, discharging = %v", *percent, discharging)
	}
}

func TestWindowsCPUReaderRejectsFailuresAndUsesBoundedSampleInterval(t *testing.T) {
	calls := 0
	read := func(idle, kernel, user *workerFiletime) bool {
		calls++
		if calls == 1 {
			*kernel, *user, *idle = workerFiletime{Low: 100}, workerFiletime{Low: 100}, workerFiletime{Low: 10}
		} else {
			*kernel, *user, *idle = workerFiletime{Low: 150}, workerFiletime{Low: 150}, workerFiletime{Low: 20}
		}
		return true
	}
	var waited time.Duration
	pressure, ok := windowsCPUPressureWith(read, func(duration time.Duration) { waited = duration })
	if !ok || pressure != 0.9 || waited != windowsCPUSampleInterval || waited > time.Second {
		t.Fatalf("CPU pressure = %v, ok = %v, wait = %v", pressure, ok, waited)
	}
	if _, _, ok := sampleWindowsCPU(func(*workerFiletime, *workerFiletime, *workerFiletime) bool { return false }); ok {
		t.Fatal("failed GetSystemTimes result was accepted")
	}
	if _, _, ok := sampleWindowsCPU(func(_, kernel, user *workerFiletime) bool {
		*kernel = workerFiletime{Low: math.MaxUint32, High: math.MaxUint32}
		*user = workerFiletime{Low: 1}
		return true
	}); ok {
		t.Fatal("overflowing CPU counters were accepted")
	}
}

func TestWindowsMemoryAndBatteryReadersFailClosed(t *testing.T) {
	if _, ok := windowsAvailableMemoryWith(func(*workerMemoryStatusEx) bool { return false }); ok {
		t.Fatal("failed GlobalMemoryStatusEx result was accepted")
	}
	if value, ok := windowsAvailableMemoryWith(func(status *workerMemoryStatusEx) bool {
		status.AvailablePhysical = uint64(minimumAvailableMemoryKiB) * 1024
		return true
	}); !ok || value != minimumAvailableMemoryKiB {
		t.Fatalf("available memory = %d KiB, ok = %v", value, ok)
	}
	if _, _, ok := windowsBatteryStatusWith(func(*workerSystemPowerStatus) bool { return false }); ok {
		t.Fatal("failed GetSystemPowerStatus result was accepted")
	}
	if value, _, ok := windowsBatteryStatusWith(func(status *workerSystemPowerStatus) bool {
		status.BatteryFlag, status.ACLineStatus, status.BatteryLifePercent = 128, 255, 255
		return true
	}); !ok || value != nil {
		t.Fatal("definite no-battery machine was not accepted")
	}
	if _, _, ok := windowsBatteryStatusWith(func(status *workerSystemPowerStatus) bool {
		status.BatteryFlag, status.ACLineStatus, status.BatteryLifePercent = 255, 0, 20
		return true
	}); ok {
		t.Fatal("unknown battery state was accepted")
	}
	if value, discharging, ok := windowsBatteryStatusWith(func(status *workerSystemPowerStatus) bool {
		status.BatteryFlag, status.ACLineStatus, status.BatteryLifePercent = 1, 1, 5
		return true
	}); !ok || value == nil || *value != 5 || discharging {
		t.Fatal("low charging battery should be readable and not discharging")
	}
	if value, discharging, ok := windowsBatteryStatusWith(func(status *workerSystemPowerStatus) bool {
		status.BatteryFlag, status.ACLineStatus, status.BatteryLifePercent = 1, 0, 30
		return true
	}); !ok || value == nil || *value != 30 || !discharging {
		t.Fatal("minimum discharging battery state was not preserved")
	}
}
