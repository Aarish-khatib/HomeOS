package hearthside

import (
	"context"
	"strings"
	"testing"
)

func TestDecodeStatusAcceptsTypedRunningAndUnknownStates(t *testing.T) {
	running := `{"schemaVersion":2,"moduleId":"minecraft","provider":"hearthside","observedAt":"2026-11-14T00:00:00Z","state":"running","service":{"unit":"minecraft-server-kit.service","loadState":"loaded","activeState":"active","subState":"running","result":"success","cgroupVerified":true,"javaProcessInUnit":true,"exitCode":0,"memoryCurrentBytes":1234}}`
	status, err := DecodeStatus([]byte(running))
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "running" || status.Service == nil || status.Service.Unit != "minecraft-server-kit.service" || *status.Service.MemoryCurrentBytes != 1234 {
		t.Fatalf("unexpected parsed status: %#v", status)
	}
	unknown := `{"schemaVersion":2,"moduleId":"minecraft","provider":"hearthside","observedAt":"2026-11-14T00:00:00Z","state":"unknown","errorCode":"systemctl_query_failed"}`
	status, err = DecodeStatus([]byte(unknown))
	if err != nil || status.State != "unknown" || status.ErrorCode != "systemctl_query_failed" {
		t.Fatalf("unknown status = %#v, %v", status, err)
	}
}

func TestDecodeStatusRejectsMalformedOrUnexpectedData(t *testing.T) {
	valid := `{"schemaVersion":2,"moduleId":"minecraft","provider":"hearthside","observedAt":"2026-11-14T00:00:00Z","state":"unknown","errorCode":"systemctl_query_failed"}`
	for name, response := range map[string]string{
		"duplicate key": strings.Replace(valid, `"state":"unknown"`, `"state":"unknown","state":"running"`, 1),
		"unknown field": strings.Replace(valid, `"state":"unknown"`, `"extra":"host detail","state":"unknown"`, 1),
		"bad provider":  strings.Replace(valid, `"provider":"hearthside"`, `"provider":"other"`, 1),
		"bad timestamp": strings.Replace(valid, `2026-11-14T00:00:00Z`, `not-a-time`, 1),
		"oversized":     valid + strings.Repeat(" ", maxOutputBytes),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeStatus([]byte(response)); err == nil {
				t.Fatal("DecodeStatus() accepted invalid response")
			}
		})
	}
}

func TestDecodeStatusRequiresCompleteConsistentProcessEvidence(t *testing.T) {
	stopped := `{"schemaVersion":2,"moduleId":"minecraft","provider":"hearthside","observedAt":"2026-11-14T00:00:00Z","state":"stopped","service":{"unit":"minecraft-server-kit.service","loadState":"loaded","activeState":"inactive","subState":"dead","result":"success","cgroupVerified":true,"javaProcessInUnit":false}}`
	if status, err := DecodeStatus([]byte(stopped)); err != nil || status.State != "stopped" {
		t.Fatalf("valid stopped proof = %#v, %v", status, err)
	}
	for name, response := range map[string]string{
		"legacy schema":               strings.Replace(stopped, `"schemaVersion":2`, `"schemaVersion":1`, 1),
		"missing cgroup verification": strings.Replace(stopped, `,"cgroupVerified":true`, "", 1),
		"missing process result":      strings.Replace(stopped, `,"javaProcessInUnit":false`, "", 1),
		"unverified cgroup":           strings.Replace(stopped, `"cgroupVerified":true`, `"cgroupVerified":false`, 1),
		"java remains":                strings.Replace(stopped, `"javaProcessInUnit":false`, `"javaProcessInUnit":true`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeStatus([]byte(response)); err == nil {
				t.Fatal("DecodeStatus() accepted a missing or contradictory process proof")
			}
		})
	}
}

func TestReaderAcceptsTypedUnknownFromReadOnlyAdapter(t *testing.T) {
	reader := &Reader{adapterPath: DefaultAdapterPath, run: func(ctx context.Context, path string) ([]byte, error) {
		if path != DefaultAdapterPath {
			t.Fatalf("adapter path = %q", path)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("adapter query has no deadline")
		}
		return []byte(`{"schemaVersion":2,"moduleId":"minecraft","provider":"hearthside","observedAt":"2026-11-14T00:00:00Z","state":"unknown","errorCode":"systemctl_query_failed"}`), errUnknownStatus
	}}
	status, err := reader.Read(context.Background())
	if err != nil || status.State != "unknown" {
		t.Fatalf("Read() = %#v, %v", status, err)
	}
}

func TestReaderRejectsKnownStateWhenAdapterExitsWithError(t *testing.T) {
	reader := &Reader{adapterPath: DefaultAdapterPath, run: func(context.Context, string) ([]byte, error) {
		return []byte(`{"schemaVersion":2,"moduleId":"minecraft","provider":"hearthside","observedAt":"2026-11-14T00:00:00Z","state":"stopped","service":{"unit":"minecraft-server-kit.service","loadState":"loaded","activeState":"inactive","subState":"dead","result":"success","cgroupVerified":true,"javaProcessInUnit":false}}`), context.DeadlineExceeded
	}}
	if _, err := reader.Read(context.Background()); err == nil {
		t.Fatal("Read() accepted known state from a failed process")
	}
}
