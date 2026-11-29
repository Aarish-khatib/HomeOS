//go:build linux

package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseCommandOptionsAcceptsExactlyOneOperation(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want commandOptions
	}{
		{
			name: "prepare",
			args: []string{"--prepare", "--source", "homeos-default", "--app", "demo", "--version", "1.3.0", "--backup-dir", "/mnt/backups", "--recipient-file", "/etc/homeos/recipients.txt", "--identity-file", "/root/backup-identity.txt"},
			want: commandOptions{prepare: true, sourceID: "homeos-default", appID: "demo", version: "1.3.0", backupDir: "/mnt/backups", recipientFile: "/etc/homeos/recipients.txt", identityFile: "/root/backup-identity.txt", journal: defaultUpdateJournalRoot},
		},
		{name: "apply", args: []string{"--apply", "tx-123", "--identity-file", "/root/backup-identity.txt"}, want: commandOptions{applyID: "tx-123", identityFile: "/root/backup-identity.txt", journal: defaultUpdateJournalRoot}},
		{name: "rollback", args: []string{"--rollback", "tx-123", "--identity-file", "/root/backup-identity.txt"}, want: commandOptions{rollback: "tx-123", identityFile: "/root/backup-identity.txt", journal: defaultUpdateJournalRoot}},
		{name: "legacy apply", args: []string{"--apply", "tx-123", "--identity-file", "/root/backup-identity.txt", "--allow-unsigned-legacy"}, want: commandOptions{applyID: "tx-123", identityFile: "/root/backup-identity.txt", allowUnsignedLegacy: true, journal: defaultUpdateJournalRoot}},
		{name: "legacy rollback", args: []string{"--rollback", "tx-123", "--identity-file", "/root/backup-identity.txt", "--allow-unsigned-legacy"}, want: commandOptions{rollback: "tx-123", identityFile: "/root/backup-identity.txt", allowUnsignedLegacy: true, journal: defaultUpdateJournalRoot}},
		{name: "list held", args: []string{"--reconciliations"}, want: commandOptions{listHeld: true, journal: defaultUpdateJournalRoot}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseCommandOptions(test.args)
			if err != nil {
				t.Fatalf("parseCommandOptions() error = %v", err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("parseCommandOptions() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestParseCommandOptionsRejectsAmbiguousOrUnsafeArguments(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "no operation"},
		{name: "multiple operations", args: []string{"--apply", "tx-123", "--reconciliations"}},
		{name: "missing apply ID", args: []string{"--apply"}},
		{name: "missing rollback ID", args: []string{"--rollback"}},
		{name: "incomplete prepare", args: []string{"--prepare", "--source", "homeos-default"}},
		{name: "prepare without encrypted backup keys", args: []string{"--prepare", "--source", "homeos-default", "--app", "demo", "--version", "1.3.0", "--backup-dir", "/mnt/backups"}},
		{name: "apply without identity", args: []string{"--apply", "tx-123"}},
		{name: "recipient on apply", args: []string{"--apply", "tx-123", "--identity-file", "/root/id", "--recipient-file", "/etc/homeos/recipients"}},
		{name: "identity on reconciliation list", args: []string{"--reconciliations", "--identity-file", "/root/id"}},
		{name: "legacy override on reconciliation list", args: []string{"--reconciliations", "--allow-unsigned-legacy"}},
		{name: "legacy override on prepare", args: []string{"--prepare", "--source", "homeos-default", "--app", "demo", "--version", "1.3.0", "--backup-dir", "/mnt/backups", "--recipient-file", "/etc/homeos/recipients.txt", "--identity-file", "/root/backup-identity.txt", "--allow-unsigned-legacy"}},
		{name: "relative identity", args: []string{"--apply", "tx-123", "--identity-file", "identity.txt"}},
		{name: "candidate flags with apply", args: []string{"--apply", "tx-123", "--app", "demo"}},
		{name: "positional argument", args: []string{"--reconciliations", "extra"}},
		{name: "unknown flag", args: []string{"--reconciliations", "--force"}},
		{name: "relative journal path", args: []string{"--reconciliations", "--journal-dir", "updates"}},
		{name: "noncanonical journal path", args: []string{"--reconciliations", "--journal-dir", "/var/lib/../tmp/updates"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseCommandOptions(test.args); err == nil {
				t.Fatal("parseCommandOptions() unexpectedly accepted unsafe or ambiguous arguments")
			}
		})
	}
}

func TestRootAndInactiveServiceGates(t *testing.T) {
	if err := requireRoot(0); err != nil {
		t.Fatalf("root was rejected: %v", err)
	}
	if err := requireRoot(1000); err == nil {
		t.Fatal("non-root caller was accepted")
	}

	var checked []string
	err := requireInactiveUsing(context.Background(), func(_ context.Context, unit string) (string, error) {
		checked = append(checked, unit)
		return "inactive\n", nil
	})
	if err != nil {
		t.Fatalf("inactive services were rejected: %v", err)
	}
	if !reflect.DeepEqual(checked, []string{"homeos.service", "homeos-host.service"}) {
		t.Fatalf("checked units = %#v", checked)
	}

	err = requireInactiveUsing(context.Background(), func(_ context.Context, unit string) (string, error) {
		if unit == "homeos.service" {
			return "inactive", nil
		}
		return "active", nil
	})
	if err == nil || !strings.Contains(err.Error(), "homeos-host.service must be inactive") {
		t.Fatalf("active helper service result = %v", err)
	}
	if err := requireInactiveUsing(context.Background(), func(context.Context, string) (string, error) {
		return "", errors.New("systemctl unavailable")
	}); err == nil || !strings.Contains(err.Error(), "check that homeos.service is inactive") {
		t.Fatalf("service inspection failure = %v", err)
	}
}
