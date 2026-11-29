package workeragent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const maximumAdmissionPolicyBytes = 2048

func parseAdmissionPolicy(data []byte) (admissionPolicy, error) {
	policy := defaultAdmissionPolicy()
	if len(data) == 0 || len(data) > maximumAdmissionPolicyBytes {
		return admissionPolicy{}, errors.New("resource limits file is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return admissionPolicy{}, errors.New("resource limits must be a JSON object")
	}
	seen := make(map[string]struct{}, 4)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return admissionPolicy{}, errors.New("resource limits contain an invalid field name")
		}
		if _, exists := seen[name]; exists {
			return admissionPolicy{}, errors.New("resource limits contain a duplicate field")
		}
		seen[name] = struct{}{}
		valueToken, err := decoder.Token()
		number, isNumber := valueToken.(json.Number)
		if err != nil || !isNumber {
			return admissionPolicy{}, errors.New("resource limit must be an integer")
		}
		fieldLimit, err := number.Int64()
		if err != nil {
			return admissionPolicy{}, errors.New("resource limit must be an integer")
		}
		switch name {
		case "maxCpuPressurePercent":
			if fieldLimit < 1 || fieldLimit > 70 {
				return admissionPolicy{}, errors.New("CPU pressure limit is outside its allowed range")
			}
			policy.maximumCPUPressure = float64(fieldLimit) / 100
		case "minAvailableMemoryMiB":
			if fieldLimit < 512 || fieldLimit > 65536 {
				return admissionPolicy{}, errors.New("available memory limit is outside its allowed range")
			}
			policy.minimumAvailableMemoryKiB = uint64(fieldLimit) * 1024
		case "minBatteryPercent":
			if fieldLimit < 30 || fieldLimit > 100 {
				return admissionPolicy{}, errors.New("battery limit is outside its allowed range")
			}
			policy.minimumBatteryPercent = int(fieldLimit)
		case "maxTemperatureC":
			if fieldLimit < 1 || fieldLimit > 80 {
				return admissionPolicy{}, errors.New("temperature limit is outside its allowed range")
			}
			policy.maximumTemperatureC = float64(fieldLimit)
		default:
			return admissionPolicy{}, errors.New("resource limits contain an unknown field")
		}
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') {
		return admissionPolicy{}, errors.New("resource limits object is incomplete")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return admissionPolicy{}, errors.New("resource limits contain trailing data")
	}
	return policy, nil
}

func loadAdmissionPolicy(directory string) (admissionPolicy, error) {
	data, exists, err := readOptionalAdmissionPolicy(directory)
	if err != nil {
		return admissionPolicy{}, errors.New("resource limits file is unsafe or unreadable")
	}
	if !exists {
		return defaultAdmissionPolicy(), nil
	}
	policy, err := parseAdmissionPolicy(data)
	if err != nil {
		return admissionPolicy{}, err
	}
	return policy, nil
}
