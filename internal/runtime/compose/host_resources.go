package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

// HostResources is a bounded one-shot host snapshot. It deliberately reports
// load averages instead of claiming they are CPU utilization percentages.
type HostResources struct {
	ObservedAt          time.Time `json:"observedAt"`
	LoadAverage1        float64   `json:"loadAverage1m"`
	LoadAverage5        float64   `json:"loadAverage5m"`
	LoadAverage15       float64   `json:"loadAverage15m"`
	MemoryTotal         uint64    `json:"memoryTotalBytes"`
	MemoryFree          uint64    `json:"memoryAvailableBytes"`
	RootTotal           uint64    `json:"rootTotalBytes"`
	RootFree            uint64    `json:"rootAvailableBytes"`
	RootInodesTotal     uint64    `json:"rootInodesTotal"`
	RootInodesAvailable uint64    `json:"rootInodesAvailable"`
}

func ParseHostResources(data []byte) (HostResources, error) {
	if len(data) == 0 || len(data) > 16<<10 {
		return HostResources{}, errors.New("host resource report size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var result HostResources
	if err := decoder.Decode(&result); err != nil {
		return HostResources{}, fmt.Errorf("decode host resource report: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return HostResources{}, errors.New("host resource report has trailing or malformed data")
	}
	if result.ObservedAt.IsZero() || result.MemoryTotal == 0 || result.MemoryFree > result.MemoryTotal ||
		result.RootTotal == 0 || result.RootFree > result.RootTotal ||
		(result.RootInodesTotal == 0 && result.RootInodesAvailable != 0) ||
		(result.RootInodesTotal > 0 && result.RootInodesAvailable > result.RootInodesTotal) ||
		!validLoadAverage(result.LoadAverage1) || !validLoadAverage(result.LoadAverage5) || !validLoadAverage(result.LoadAverage15) {
		return HostResources{}, errors.New("host resource report values are invalid")
	}
	return result, nil
}

func validLoadAverage(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 1e9
}
