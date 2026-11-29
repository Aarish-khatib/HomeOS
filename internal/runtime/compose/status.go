package compose

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"homeos/internal/manifest"
)

type ServiceStatus struct {
	Service string `json:"Service"`
	State   string `json:"State"`
	Health  string `json:"Health"`
}

func ParseStatuses(output []byte) ([]ServiceStatus, error) { return parseStatuses(output) }

func AllServicesRunning(output []byte, expectedServices []string) error {
	if len(expectedServices) == 0 {
		return errors.New("no expected services were provided")
	}
	statuses, err := parseStatuses(output)
	if err != nil {
		return err
	}
	byName := make(map[string]ServiceStatus, len(statuses))
	for _, status := range statuses {
		if status.Service == "" {
			return errors.New("Compose status contains a service without a name")
		}
		byName[status.Service] = status
	}
	for _, expected := range expectedServices {
		status, exists := byName[expected]
		if !exists {
			return fmt.Errorf("Compose service %q is missing", expected)
		}
		if !strings.EqualFold(status.State, "running") {
			return fmt.Errorf("Compose service %q is %s, not running", expected, status.State)
		}
		if status.Health != "" && !strings.EqualFold(status.Health, "healthy") {
			return fmt.Errorf("Compose service %q is %s", expected, status.Health)
		}
	}
	return nil
}

// ConfirmTargetState checks that Compose reports the complete expected service
// set in the stable state requested by an interrupted lifecycle operation.
func ConfirmTargetState(output []byte, app manifest.Manifest, target string) error {
	observed, err := ObserveStableState(output, app)
	if err != nil {
		return err
	}
	if !(target == "removed" && observed == "empty") && observed != target {
		return fmt.Errorf("Compose reported stable state %q, not %q", observed, target)
	}
	return nil
}

// ConfirmStoppedOrEmpty accepts either every declared service exited or no
// containers for the project, provided callers separately verify that its
// persistent volumes remain present and unattached before touching data.
func ConfirmStoppedOrEmpty(output []byte, app manifest.Manifest) error {
	observed, err := ObserveStableState(output, app)
	if err != nil {
		return err
	}
	if observed != "stopped" && observed != "empty" {
		return fmt.Errorf("Compose reported state %q; expected all services stopped or no containers", observed)
	}
	return nil
}

// ObserveStableState returns only a complete, unambiguous service-set outcome.
// Partial, mixed, unhealthy, and unknown service states fail closed.
func ObserveStableState(output []byte, app manifest.Manifest) (string, error) {
	expected := manifest.SortedServiceNames(app)
	if len(expected) == 0 {
		return "", errors.New("app manifest declares no services")
	}
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 {
		return "empty", nil
	}
	statuses, err := parseStatuses(output)
	if err != nil {
		return "", err
	}
	if len(statuses) == 0 {
		return "empty", nil
	}
	expectedSet := make(map[string]bool, len(expected))
	for _, name := range expected {
		expectedSet[name] = true
	}
	byName := make(map[string]ServiceStatus, len(statuses))
	for _, status := range statuses {
		if status.Service == "" || !expectedSet[status.Service] {
			return "", errors.New("Compose status contains an unknown or unnamed service")
		}
		if _, exists := byName[status.Service]; exists {
			return "", fmt.Errorf("Compose status contains duplicate service %q", status.Service)
		}
		byName[status.Service] = status
	}
	if len(byName) != len(expectedSet) {
		return "", errors.New("Compose status does not include every declared service")
	}
	allStopped := true
	for _, name := range expected {
		status := byName[name]
		if !strings.EqualFold(status.State, "exited") {
			allStopped = false
			break
		}
	}
	if allStopped {
		return "stopped", nil
	}
	allRunning := true
	for _, name := range expected {
		if !strings.EqualFold(byName[name].State, "running") {
			allRunning = false
			break
		}
	}
	if allRunning {
		healthRequired := make(map[string]bool, len(app.Services))
		for _, service := range app.Services {
			healthRequired[service.Name] = service.HealthCheck != nil
		}
		ready, err := AllServicesReady(output, expected, healthRequired)
		if err != nil {
			return "", err
		}
		if !ready {
			return "", errors.New("one or more app health checks are still starting")
		}
		return "running", nil
	}
	for _, name := range expected {
		status := byName[name]
		if !strings.EqualFold(status.State, "running") && !strings.EqualFold(status.State, "exited") {
			return "", fmt.Errorf("Compose service %q has an unstable state %q", name, status.State)
		}
	}
	return "", errors.New("Compose services are in a mixed or otherwise unconfirmed state")
}

// AllServicesReady reports whether every declared service is running and each
// service with a configured health check has passed it. A false result means a
// service or health check is still starting; unhealthy and terminal states fail
// closed.
func AllServicesReady(output []byte, expectedServices []string, healthRequired map[string]bool) (bool, error) {
	if len(expectedServices) == 0 {
		return false, errors.New("no expected services were provided")
	}
	statuses, err := parseStatuses(output)
	if err != nil {
		return false, err
	}
	byName := make(map[string]ServiceStatus, len(statuses))
	for _, status := range statuses {
		if status.Service == "" {
			return false, errors.New("Compose status contains a service without a name")
		}
		byName[status.Service] = status
	}
	ready := true
	for _, expected := range expectedServices {
		status, exists := byName[expected]
		if !exists {
			return false, fmt.Errorf("Compose service %q is missing", expected)
		}
		if !strings.EqualFold(status.State, "running") {
			switch strings.ToLower(status.State) {
			case "created", "restarting":
				ready = false
				continue
			default:
				return false, fmt.Errorf("Compose service %q is %s, not running", expected, status.State)
			}
		}
		if healthRequired[expected] {
			switch strings.ToLower(status.Health) {
			case "healthy":
			case "starting", "":
				ready = false
			default:
				return false, fmt.Errorf("Compose service %q health is %s", expected, status.Health)
			}
		} else if status.Health != "" && !strings.EqualFold(status.Health, "healthy") {
			return false, fmt.Errorf("Compose service %q is %s", expected, status.Health)
		}
	}
	return ready, nil
}

func parseStatuses(output []byte) ([]ServiceStatus, error) {
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 {
		return nil, errors.New("Compose status output is empty")
	}
	var array []ServiceStatus
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &array); err != nil {
			return nil, fmt.Errorf("parse Compose status array: %w", err)
		}
		return array, nil
	}
	if trimmed[0] == '{' && !bytes.Contains(trimmed, []byte("\n{")) {
		var single ServiceStatus
		if err := json.Unmarshal(trimmed, &single); err == nil {
			return []ServiceStatus{single}, nil
		}
	}
	var statuses []ServiceStatus
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 4096), MaxCommandOutputBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var status ServiceStatus
		if err := json.Unmarshal(line, &status); err != nil {
			return nil, fmt.Errorf("parse Compose status line: %w", err)
		}
		statuses = append(statuses, status)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read Compose status lines: %w", err)
	}
	return statuses, nil
}
