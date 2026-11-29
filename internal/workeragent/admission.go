package workeragent

import "math"

const (
	minimumAvailableMemoryKiB = 512 * 1024
	minimumBatteryPercent     = 30
	maximumWorkerTempC        = 80.0
	maximumCPUPressure        = 0.70
)

type workerResourceSnapshot struct {
	cpuPressureFraction float64
	availableMemoryKiB  uint64
	batteryPercent      *int
	batteryDischarging  bool
	maximumTemperatureC *float64
}

type admissionPolicy struct {
	maximumCPUPressure        float64
	minimumAvailableMemoryKiB uint64
	minimumBatteryPercent     int
	maximumTemperatureC       float64
}

func defaultAdmissionPolicy() admissionPolicy {
	return admissionPolicy{
		maximumCPUPressure:        maximumCPUPressure,
		minimumAvailableMemoryKiB: minimumAvailableMemoryKiB,
		minimumBatteryPercent:     minimumBatteryPercent,
		maximumTemperatureC:       maximumWorkerTempC,
	}
}

func validAdmissionPolicy(policy admissionPolicy) bool {
	return !math.IsNaN(policy.maximumCPUPressure) && !math.IsInf(policy.maximumCPUPressure, 0) &&
		policy.maximumCPUPressure > 0 && policy.maximumCPUPressure <= maximumCPUPressure &&
		policy.minimumAvailableMemoryKiB >= minimumAvailableMemoryKiB && policy.minimumAvailableMemoryKiB <= 65536*1024 &&
		policy.minimumBatteryPercent >= minimumBatteryPercent && policy.minimumBatteryPercent <= 100 &&
		!math.IsNaN(policy.maximumTemperatureC) && !math.IsInf(policy.maximumTemperatureC, 0) &&
		policy.maximumTemperatureC > 0 && policy.maximumTemperatureC <= maximumWorkerTempC
}

func workerMayAcceptJob(snapshot workerResourceSnapshot, policy admissionPolicy) bool {
	if !validAdmissionPolicy(policy) {
		return false
	}
	if math.IsNaN(snapshot.cpuPressureFraction) || math.IsInf(snapshot.cpuPressureFraction, 0) || snapshot.cpuPressureFraction < 0 ||
		snapshot.cpuPressureFraction >= policy.maximumCPUPressure || snapshot.availableMemoryKiB < policy.minimumAvailableMemoryKiB {
		return false
	}
	if snapshot.batteryPercent != nil && (*snapshot.batteryPercent < 0 || *snapshot.batteryPercent > 100) {
		return false
	}
	if snapshot.batteryDischarging && snapshot.batteryPercent != nil && *snapshot.batteryPercent < policy.minimumBatteryPercent {
		return false
	}
	if snapshot.maximumTemperatureC != nil && (math.IsNaN(*snapshot.maximumTemperatureC) || math.IsInf(*snapshot.maximumTemperatureC, 0) ||
		*snapshot.maximumTemperatureC < 0 || *snapshot.maximumTemperatureC >= policy.maximumTemperatureC) {
		return false
	}
	return true
}
