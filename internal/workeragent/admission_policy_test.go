package workeragent

import (
	"math"
	"testing"
)

func TestParseAdmissionPolicyDefaultsAndStricterOverrides(t *testing.T) {
	defaults, err := parseAdmissionPolicy([]byte(`{}`))
	if err != nil || defaults != defaultAdmissionPolicy() {
		t.Fatalf("empty policy = %#v, %v", defaults, err)
	}
	policy, err := parseAdmissionPolicy([]byte(`{"maxCpuPressurePercent":60,"minAvailableMemoryMiB":1024,"minBatteryPercent":50,"maxTemperatureC":75}`))
	if err != nil {
		t.Fatal(err)
	}
	if policy.maximumCPUPressure != 0.60 || policy.minimumAvailableMemoryKiB != 1024*1024 ||
		policy.minimumBatteryPercent != 50 || policy.maximumTemperatureC != 75 {
		t.Fatalf("parsed policy = %#v", policy)
	}
	base := workerResourceSnapshot{cpuPressureFraction: 0.60, availableMemoryKiB: 1024 * 1024,
		batteryPercent: intPointer(50), batteryDischarging: true, maximumTemperatureC: floatPointer(75)}
	if workerMayAcceptJob(base, policy) {
		t.Fatal("CPU, battery and temperature equality boundaries must pause admission")
	}
	base.cpuPressureFraction = 0.59
	base.maximumTemperatureC = floatPointer(74.9)
	if !workerMayAcceptJob(base, policy) {
		t.Fatal("values below the CPU/temperature limits and at the memory/battery minima should be admitted")
	}
}

func TestParseAdmissionPolicyRejectsInvalidJSONAndRanges(t *testing.T) {
	tests := map[string]string{
		"empty":                       "",
		"oversized":                   "{\"maxCpuPressurePercent\":60}" + string(make([]byte, maximumAdmissionPolicyBytes)),
		"not object":                  "[]",
		"malformed":                   "{",
		"UTF-8 byte order mark":       "\ufeff{}",
		"trailing value":              "{} {}",
		"unknown field":               "{\"unknown\":1}",
		"duplicate field":             "{\"maxCpuPressurePercent\":60,\"maxCpuPressurePercent\":50}",
		"fractional":                  "{\"maxCpuPressurePercent\":60.5}",
		"exponent":                    "{\"maxCpuPressurePercent\":6e1}",
		"string":                      "{\"maxCpuPressurePercent\":\"60\"}",
		"null":                        "{\"maxCpuPressurePercent\":null}",
		"cpu too low":                 "{\"maxCpuPressurePercent\":0}",
		"cpu relaxes default":         "{\"maxCpuPressurePercent\":71}",
		"memory too low":              "{\"minAvailableMemoryMiB\":511}",
		"memory too high":             "{\"minAvailableMemoryMiB\":65537}",
		"battery relaxes default":     "{\"minBatteryPercent\":29}",
		"battery too high":            "{\"minBatteryPercent\":101}",
		"temperature too low":         "{\"maxTemperatureC\":0}",
		"temperature relaxes default": "{\"maxTemperatureC\":81}",
		"integer overflow":            "{\"maxCpuPressurePercent\":9223372036854775808}",
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAdmissionPolicy([]byte(input)); err == nil {
				t.Fatal("invalid policy was accepted")
			}
		})
	}
}

func TestParseAdmissionPolicyAcceptsTightestSupportedEndpoints(t *testing.T) {
	policy, err := parseAdmissionPolicy([]byte(`{"maxCpuPressurePercent":1,"minAvailableMemoryMiB":65536,"minBatteryPercent":100,"maxTemperatureC":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if policy.maximumCPUPressure != 0.01 || policy.minimumAvailableMemoryKiB != 65536*1024 ||
		policy.minimumBatteryPercent != 100 || policy.maximumTemperatureC != 1 {
		t.Fatalf("tightest policy endpoints = %#v", policy)
	}
	policy, err = parseAdmissionPolicy([]byte(`{"maxCpuPressurePercent":70,"minAvailableMemoryMiB":512,"minBatteryPercent":30,"maxTemperatureC":80}`))
	if err != nil || policy != defaultAdmissionPolicy() {
		t.Fatalf("default boundary policy = %#v, %v", policy, err)
	}
}

func TestWorkerMayAcceptJobRejectsUnsafePolicyValues(t *testing.T) {
	policy := defaultAdmissionPolicy()
	policy.maximumCPUPressure = math.NaN()
	if workerMayAcceptJob(workerResourceSnapshot{cpuPressureFraction: 0, availableMemoryKiB: minimumAvailableMemoryKiB}, policy) {
		t.Fatal("invalid in-memory policy was accepted")
	}
}

func intPointer(value int) *int { return &value }

func floatPointer(value float64) *float64 { return &value }
