package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ContainerStats is the bounded, display-ready subset of Docker's one-shot
// stats report. Docker formats byte and percentage values as strings.
type ContainerStats struct {
	ContainerID   string `json:"containerId"`
	Name          string `json:"name"`
	CPUPercent    string `json:"cpuPercent"`
	MemoryUsage   string `json:"memoryUsage"`
	MemoryPercent string `json:"memoryPercent"`
	NetworkIO     string `json:"networkIO"`
	BlockIO       string `json:"blockIO"`
	PIDs          string `json:"pids"`
}

type dockerStats struct {
	Container   string `json:"Container"`
	ContainerID string `json:"ContainerID"`
	ID          string `json:"ID"`
	Name        string `json:"Name"`
	CPUPerc     string `json:"CPUPerc"`
	MemUsage    string `json:"MemUsage"`
	MemPerc     string `json:"MemPerc"`
	NetIO       string `json:"NetIO"`
	BlockIO     string `json:"BlockIO"`
	PIDs        string `json:"PIDs"`
}

// ParseStats accepts Docker Compose's JSON array or JSON-lines output and
// rejects incomplete, duplicate, oversized, or malformed container records.
func ParseStats(output []byte) ([]ContainerStats, error) {
	if len(output) > MaxCommandOutputBytes {
		return nil, errors.New("Docker stats output is too large")
	}
	trimmed := bytes.TrimSpace(output)
	var records []dockerStats
	if len(trimmed) == 0 {
		return []ContainerStats{}, nil
	}
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &records); err != nil {
			return nil, fmt.Errorf("parse Docker stats array: %w", err)
		}
	} else {
		decoder := json.NewDecoder(bytes.NewReader(trimmed))
		for {
			var record dockerStats
			if err := decoder.Decode(&record); err == io.EOF {
				break
			} else if err != nil {
				return nil, fmt.Errorf("parse Docker stats line: %w", err)
			}
			records = append(records, record)
			if len(records) > 256 {
				return nil, errors.New("Docker stats contains too many containers")
			}
		}
	}
	if len(records) > 256 {
		return nil, errors.New("Docker stats contains too many containers")
	}
	result := make([]ContainerStats, 0, len(records))
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		id := strings.TrimSpace(record.ContainerID)
		if id == "" {
			id = strings.TrimSpace(record.Container)
		}
		if id == "" {
			id = strings.TrimSpace(record.ID)
		}
		name := strings.TrimSpace(record.Name)
		if id == "" || name == "" || len(id) > 128 || len(name) > 256 || strings.ContainsAny(id+name, "\r\n\x00") || seen[id] {
			return nil, errors.New("Docker stats contains an invalid or duplicate container identity")
		}
		seen[id] = true
		values := []string{record.CPUPerc, record.MemUsage, record.MemPerc, record.NetIO, record.BlockIO, record.PIDs}
		for _, value := range values {
			if len(value) > 128 || strings.ContainsAny(value, "\r\n\x00") {
				return nil, errors.New("Docker stats contains an invalid field")
			}
		}
		result = append(result, ContainerStats{ContainerID: id, Name: name, CPUPercent: record.CPUPerc, MemoryUsage: record.MemUsage, MemoryPercent: record.MemPerc, NetworkIO: record.NetIO, BlockIO: record.BlockIO, PIDs: record.PIDs})
	}
	return result, nil
}
