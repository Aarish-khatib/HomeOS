//go:build linux

package supportbundle

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestRunPreviewsExactBytesThenPublishesEncryptedNoOverwriteFile(t *testing.T) {
	requireRoot(t)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPath := filepath.Join(directory, "recipients.txt")
	if err := os.WriteFile(recipientPath, []byte(identity.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(directory, "support.json.age")
	var terminal bytes.Buffer
	options := RunOptions{
		EffectiveUID: 0, Terminal: true, Collector: fixedCollector{report: validReport()},
		RecipientFile: recipientPath, OutputPath: outputPath,
		Input: bytes.NewBufferString("EXPORT HOMEOS SUPPORT 010203040506\n"), Output: &terminal,
		Random: bytes.NewReader([]byte{1, 2, 3, 4, 5, 6}),
	}
	if err := Run(context.Background(), options); err != nil {
		t.Fatal(err)
	}
	preview := terminal.String()
	start := strings.Index(preview, "{\"format\":")
	if start < 0 {
		t.Fatalf("terminal preview does not contain a complete JSON payload: %s", preview)
	}
	end := strings.Index(preview[start:], "\n\nType this exact phrase")
	if end < 0 {
		t.Fatalf("terminal preview does not contain a confirmation prompt: %s", preview)
	}
	previewJSON := []byte(preview[start : start+end])
	ciphertext, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := io.ReadAll(io.LimitReader(reader, maxReportBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(previewJSON, decrypted) {
		t.Fatalf("encrypted content differs from the reviewed preview")
	}
	info, err := os.Stat(outputPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("published bundle mode = %v, err=%v; want 0600", info, err)
	}
	if strings.Contains(string(ciphertext), "private.example") || !strings.Contains(preview, filepath.Base(outputPath)) {
		t.Fatal("bundle output leaked plaintext or omitted the safe receipt")
	}
	if err := Run(context.Background(), options); err == nil {
		t.Fatal("Run() overwrote an existing support bundle")
	}
}

func TestRunRefusesNonRootNonTerminalAndIncorrectConfirmation(t *testing.T) {
	requireRoot(t)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPath := filepath.Join(directory, "recipients.txt")
	if err := os.WriteFile(recipientPath, []byte(identity.Recipient().String()), 0o600); err != nil {
		t.Fatal(err)
	}
	base := RunOptions{EffectiveUID: 0, Terminal: true, Collector: fixedCollector{report: validReport()}, RecipientFile: recipientPath,
		OutputPath: filepath.Join(directory, "never.json.age"), Input: strings.NewReader("wrong phrase\n"), Output: io.Discard,
		Random: bytes.NewReader([]byte{1, 2, 3, 4, 5, 6})}
	for name, mutate := range map[string]func(*RunOptions){
		"unprivileged":       func(options *RunOptions) { options.EffectiveUID = 1000 },
		"not-terminal":       func(options *RunOptions) { options.Terminal = false },
		"wrong-confirmation": func(*RunOptions) {},
	} {
		t.Run(name, func(t *testing.T) {
			options := base
			mutate(&options)
			if err := Run(context.Background(), options); err == nil {
				t.Fatal("Run() accepted a forbidden invocation")
			}
			if _, err := os.Lstat(options.OutputPath); !os.IsNotExist(err) {
				t.Fatalf("failed export created an output: %v", err)
			}
		})
	}
}

func TestReadRecipientsRejectsSymlinksAndLoosePermissions(t *testing.T) {
	requireRoot(t)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, "recipient")
	if err := os.WriteFile(file, []byte(identity.Recipient().String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecipients(file); err == nil {
		t.Fatal("readRecipients accepted mode 0644")
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecipients(link); err == nil {
		t.Fatal("readRecipients followed a symlink")
	}
}

type fixedCollector struct{ report Report }

func (c fixedCollector) Collect(context.Context) (Report, error) { return c.report, nil }

func validReport() Report {
	services := make([]Service, 0, len(allowedUnits))
	for _, unit := range allowedUnits {
		services = append(services, Service{Name: unit, Active: "inactive", FileState: "disabled", Available: true})
	}
	return Report{
		Format: "homeos-support-bundle", SchemaVersion: 1, GeneratedAt: time.Date(2026, 11, 19, 1, 2, 3, 0, time.UTC),
		System:   System{OSID: "ubuntu", OSVersion: "24.04", Kernel: "6.8.0", Architecture: "amd64", HomeOSVersion: "0.1.150", HomeOSVersionSet: true},
		Services: services, Runtime: Runtime{DockerVersion: "29.1.3", Compose: "v2.40.3", Available: true},
		Containers:    []Container{{AppID: "demo", Service: "web", State: "running", Health: "healthy"}},
		JournalStatus: "available", Journal: []JournalEntry{{At: time.Date(2026, 11, 19, 1, 2, 0, 0, time.UTC), Unit: "homeos.service", Priority: "info", Message: "redacted private.example"}},
		Limits: map[string]int64{"journalBytes": maxJournalBytes, "journalRecords": maxJournalRows, "containers": maxContainers, "reportBytes": maxReportBytes},
	}
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("filesystem ownership checks require root")
	}
}
