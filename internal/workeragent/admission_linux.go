//go:build linux

package workeragent

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func localWorkerMayAcceptJob(directory string) bool {
	policy, err := loadAdmissionPolicy(directory)
	if err != nil {
		return false
	}
	loadData, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return false
	}
	loadFields := strings.Fields(string(loadData))
	if len(loadFields) < 1 {
		return false
	}
	load, err := strconv.ParseFloat(loadFields[0], 64)
	if err != nil {
		return false
	}
	memoryData, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return false
	}
	available, ok := parseMemAvailableKiB(string(memoryData))
	if !ok {
		return false
	}
	batteryPercent, discharging, batteryPresent, batteryReadable := localBatteryStatus()
	if batteryPresent && !batteryReadable {
		return false
	}
	maximumTemperature, thermalPresent, thermalReadable := localMaximumTemperature()
	if thermalPresent && !thermalReadable {
		return false
	}
	cpus := runtime.NumCPU()
	if cpus < 1 {
		return false
	}
	return workerMayAcceptJob(workerResourceSnapshot{cpuPressureFraction: load / float64(cpus),
		availableMemoryKiB: available, batteryPercent: batteryPercent, batteryDischarging: discharging,
		maximumTemperatureC: maximumTemperature}, policy)
}

func parseMemAvailableKiB(contents string) (uint64, bool) {
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "MemAvailable:" && fields[2] == "kB" {
			value, err := strconv.ParseUint(fields[1], 10, 64)
			return value, err == nil
		}
	}
	return 0, false
}

func localBatteryStatus() (*int, bool, bool, bool) {
	paths, err := filepath.Glob("/sys/class/power_supply/*")
	if err != nil {
		return nil, false, true, false
	}
	var lowestDischargingCapacity *int
	batteryPresent := false
	discharging := false
	for _, path := range paths {
		typeData, err := os.ReadFile(filepath.Join(path, "type"))
		if err != nil {
			return nil, false, true, false
		}
		if strings.TrimSpace(string(typeData)) != "Battery" {
			continue
		}
		batteryPresent = true
		capacityData, err := os.ReadFile(filepath.Join(path, "capacity"))
		if err != nil {
			return nil, false, true, false
		}
		capacity, err := strconv.Atoi(strings.TrimSpace(string(capacityData)))
		if err != nil || capacity < 0 || capacity > 100 {
			return nil, false, true, false
		}
		statusData, err := os.ReadFile(filepath.Join(path, "status"))
		if err != nil {
			return nil, false, true, false
		}
		status := strings.TrimSpace(string(statusData))
		if status != "Charging" && status != "Discharging" && status != "Full" && status != "Not charging" && status != "Unknown" {
			return nil, false, true, false
		}
		if status == "Discharging" && (lowestDischargingCapacity == nil || capacity < *lowestDischargingCapacity) {
			copyCapacity := capacity
			lowestDischargingCapacity = &copyCapacity
		}
		discharging = discharging || status == "Discharging"
	}
	return lowestDischargingCapacity, discharging, batteryPresent, true
}

func localMaximumTemperature() (*float64, bool, bool) {
	paths, err := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	if err != nil {
		return nil, true, false
	}
	var maximum *float64
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, true, false
		}
		value, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		if err != nil || value < 0 {
			return nil, true, false
		}
		if value >= 100000 {
			value /= 1000
		} else if value >= 1000 {
			value /= 1000
		}
		if value > 200 {
			return nil, true, false
		}
		if maximum == nil || value > *maximum {
			copyValue := value
			maximum = &copyValue
		}
	}
	return maximum, len(paths) > 0, true
}
