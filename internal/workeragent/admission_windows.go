//go:build windows

package workeragent

import (
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32Worker           = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemTimes       = kernel32Worker.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx = kernel32Worker.NewProc("GlobalMemoryStatusEx")
	procGetSystemPowerStatus = kernel32Worker.NewProc("GetSystemPowerStatus")
)

const windowsCPUSampleInterval = 250 * time.Millisecond

type workerFiletime struct{ Low, High uint32 }

type workerMemoryStatusEx struct {
	Length, MemoryLoad               uint32
	TotalPhysical, AvailablePhysical uint64
	TotalPageFile, AvailablePageFile uint64
	TotalVirtual, AvailableVirtual   uint64
	AvailableExtendedVirtual         uint64
}

type workerSystemPowerStatus struct {
	ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag byte
	BatteryLifeTime, BatteryFullLifeTime                            uint32
}

type windowsResourceAPI struct {
	getSystemTimes       func(*workerFiletime, *workerFiletime, *workerFiletime) bool
	globalMemoryStatusEx func(*workerMemoryStatusEx) bool
	getSystemPowerStatus func(*workerSystemPowerStatus) bool
}

var localWindowsResourceAPI = windowsResourceAPI{
	getSystemTimes: func(idle, kernel, user *workerFiletime) bool {
		r1, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(idle)), uintptr(unsafe.Pointer(kernel)), uintptr(unsafe.Pointer(user)))
		return r1 != 0
	},
	globalMemoryStatusEx: func(status *workerMemoryStatusEx) bool {
		r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(status)))
		return r1 != 0
	},
	getSystemPowerStatus: func(status *workerSystemPowerStatus) bool {
		r1, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(status)))
		return r1 != 0
	},
}

func filetimeValue(value workerFiletime) uint64 { return uint64(value.High)<<32 | uint64(value.Low) }

func sampleWindowsCPU(read func(*workerFiletime, *workerFiletime, *workerFiletime) bool) (uint64, uint64, bool) {
	var idle, kernel, user workerFiletime
	if read == nil || !read(&idle, &kernel, &user) {
		return 0, 0, false
	}
	idleTicks := filetimeValue(idle)
	kernelTicks, userTicks := filetimeValue(kernel), filetimeValue(user)
	total := kernelTicks + userTicks
	if total < kernelTicks || total < idleTicks {
		return 0, 0, false
	}
	return total, idleTicks, true
}

func windowsCPUPressure() (float64, bool) {
	return windowsCPUPressureWith(localWindowsResourceAPI.getSystemTimes, time.Sleep)
}

func windowsCPUPressureWith(read func(*workerFiletime, *workerFiletime, *workerFiletime) bool, pause func(time.Duration)) (float64, bool) {
	firstTotal, firstIdle, ok := sampleWindowsCPU(read)
	if !ok {
		return 0, false
	}
	if pause == nil {
		return 0, false
	}
	pause(windowsCPUSampleInterval)
	secondTotal, secondIdle, ok := sampleWindowsCPU(read)
	if !ok || secondTotal <= firstTotal || secondIdle < firstIdle {
		return 0, false
	}
	totalDelta, idleDelta := secondTotal-firstTotal, secondIdle-firstIdle
	if idleDelta > totalDelta {
		return 0, false
	}
	return float64(totalDelta-idleDelta) / float64(totalDelta), true
}

func windowsAvailableMemoryKiB() (uint64, bool) {
	return windowsAvailableMemoryWith(localWindowsResourceAPI.globalMemoryStatusEx)
}

func windowsAvailableMemoryWith(read func(*workerMemoryStatusEx) bool) (uint64, bool) {
	status := workerMemoryStatusEx{Length: uint32(unsafe.Sizeof(workerMemoryStatusEx{}))}
	if read == nil || !read(&status) || status.AvailablePhysical == 0 {
		return 0, false
	}
	return status.AvailablePhysical / 1024, true
}

func windowsBatteryStatus() (*int, bool, bool) {
	return windowsBatteryStatusWith(localWindowsResourceAPI.getSystemPowerStatus)
}

func windowsBatteryStatusWith(read func(*workerSystemPowerStatus) bool) (*int, bool, bool) {
	var status workerSystemPowerStatus
	if read == nil || !read(&status) {
		return nil, false, false
	}
	if status.BatteryFlag == 128 {
		return nil, false, true
	}
	if status.ACLineStatus > 1 || status.BatteryLifePercent > 100 || status.BatteryFlag == 255 {
		return nil, false, false
	}
	percent := int(status.BatteryLifePercent)
	return &percent, status.ACLineStatus == 0, true
}

func localWorkerMayAcceptJob(directory string) bool {
	policy, err := loadAdmissionPolicy(directory)
	if err != nil {
		return false
	}
	cpuPressure, ok := windowsCPUPressure()
	if !ok || runtime.NumCPU() < 1 {
		return false
	}
	available, ok := windowsAvailableMemoryKiB()
	if !ok {
		return false
	}
	batteryPercent, discharging, readable := windowsBatteryStatus()
	if !readable {
		return false
	}
	return workerMayAcceptJob(workerResourceSnapshot{cpuPressureFraction: cpuPressure, availableMemoryKiB: available,
		batteryPercent: batteryPercent, batteryDischarging: discharging}, policy)
}
