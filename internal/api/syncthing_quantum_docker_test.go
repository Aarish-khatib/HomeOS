//go:build linux

package api

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/catalog"
	"homeos/internal/hostrpc"
	"homeos/internal/jobs"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
)

// TestSyncthingJellyfinRealCatalogGatewayDisposableDocker imports a throwaway
// signed catalog, installs Syncthing+Quantum, Jellyfin, Navidrome, Homebox, Actual
// Budget, Memos, Uptime Kuma, Mealie, and FreshRSS through HomeOS's
// authenticated install-plan API, then verifies live mounts, secret delivery,
// health gates, gateway routes, and constrained app processes. It is opt-in because it creates disposable Docker
// containers, networks, and volumes.
func TestSyncthingJellyfinRealCatalogGatewayDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_FILES_GATEWAY") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_FILES_GATEWAY=1 to qualify the real Syncthing+Quantum+Jellyfin install and gateway")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable files gateway qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	if output, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("local Docker engine is unavailable: %v: %s", err, output)
	}
	for _, service := range []string{"homeos.service", "homeos-host.service"} {
		output, err := exec.Command("/usr/bin/systemctl", "show", "--property=ActiveState", "--value", service).CombinedOutput()
		if err != nil || strings.TrimSpace(string(output)) != "inactive" {
			t.Skipf("HomeOS services must be inactive: %s state=%q error=%v", service, strings.TrimSpace(string(output)), err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	identifier, err := newAppBackupJobID()
	if err != nil {
		t.Fatal(err)
	}
	appID := "filesgw" + identifier[:8]
	jellyfinID := "jellyfinqa" + identifier[8:]
	homeboxID := "homeboxqa" + identifier[16:24]
	actualID := "actualqa" + identifier[24:]
	memosID := "memosqa" + identifier[:8]
	uptimeKumaID := "uptimeqa" + identifier[8:16]
	mealieID := "mealieqa" + identifier[16:24]
	freshRSSID := "rssqa" + identifier[24:]
	navidromeID := "musicqa" + identifier[:8]
	manifestBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "syncthing-files.json"))
	if err != nil {
		t.Fatal(err)
	}
	appManifest, err := manifest.Parse(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	appManifest.AppID = appID
	// Keep this integration isolated from LAN devices and fixed candidate ports.
	appManifest.Services[0].Networks = []string{"app"}
	appManifest.Services[0].Ports = nil
	if err := appManifest.Validate(); err != nil {
		t.Fatalf("validate disposable candidate manifest: %v", err)
	}
	jellyfinBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "jellyfin.json"))
	if err != nil {
		t.Fatal(err)
	}
	jellyfinManifest, err := manifest.Parse(jellyfinBytes)
	if err != nil {
		t.Fatalf("parse Jellyfin candidate manifest: %v", err)
	}
	jellyfinManifest.AppID = jellyfinID
	for index := range jellyfinManifest.Dependencies {
		if jellyfinManifest.Dependencies[index] == "syncthing-files" {
			jellyfinManifest.Dependencies[index] = appID
		}
	}
	for serviceIndex := range jellyfinManifest.Services {
		for shareIndex := range jellyfinManifest.Services[serviceIndex].SharedStorage {
			if jellyfinManifest.Services[serviceIndex].SharedStorage[shareIndex].SourceApp == "syncthing-files" {
				jellyfinManifest.Services[serviceIndex].SharedStorage[shareIndex].SourceApp = appID
			}
		}
	}
	if err := jellyfinManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Jellyfin manifest: %v", err)
	}
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{appManifest, jellyfinManifest}); err != nil {
		t.Fatalf("validate disposable source+Jellyfin closure: %v", err)
	}
	navidromeBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "navidrome.json"))
	if err != nil {
		t.Fatal(err)
	}
	navidromeManifest, err := manifest.Parse(navidromeBytes)
	if err != nil {
		t.Fatalf("parse Navidrome candidate manifest: %v", err)
	}
	navidromeManifest.AppID = navidromeID
	for index := range navidromeManifest.Dependencies {
		if navidromeManifest.Dependencies[index] == "syncthing-files" {
			navidromeManifest.Dependencies[index] = appID
		}
	}
	for serviceIndex := range navidromeManifest.Services {
		for shareIndex := range navidromeManifest.Services[serviceIndex].SharedStorage {
			if navidromeManifest.Services[serviceIndex].SharedStorage[shareIndex].SourceApp == "syncthing-files" {
				navidromeManifest.Services[serviceIndex].SharedStorage[shareIndex].SourceApp = appID
			}
		}
	}
	if err := navidromeManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Navidrome manifest: %v", err)
	}
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{appManifest, navidromeManifest}); err != nil {
		t.Fatalf("validate disposable source+Navidrome closure: %v", err)
	}
	homeboxBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "homebox.json"))
	if err != nil {
		t.Fatal(err)
	}
	homeboxManifest, err := manifest.Parse(homeboxBytes)
	if err != nil {
		t.Fatalf("parse Homebox candidate manifest: %v", err)
	}
	homeboxManifest.AppID = homeboxID
	if err := homeboxManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Homebox manifest: %v", err)
	}
	actualBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "actual-budget.json"))
	if err != nil {
		t.Fatal(err)
	}
	actualManifest, err := manifest.Parse(actualBytes)
	if err != nil {
		t.Fatalf("parse Actual Budget candidate manifest: %v", err)
	}
	actualManifest.AppID = actualID
	if err := actualManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Actual Budget manifest: %v", err)
	}
	memosBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "memos.json"))
	if err != nil {
		t.Fatal(err)
	}
	memosManifest, err := manifest.Parse(memosBytes)
	if err != nil {
		t.Fatalf("parse Memos candidate manifest: %v", err)
	}
	memosManifest.AppID = memosID
	if err := memosManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Memos manifest: %v", err)
	}
	uptimeKumaBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "uptime-kuma.json"))
	if err != nil {
		t.Fatal(err)
	}
	uptimeKumaManifest, err := manifest.Parse(uptimeKumaBytes)
	if err != nil {
		t.Fatalf("parse Uptime Kuma candidate manifest: %v", err)
	}
	uptimeKumaManifest.AppID = uptimeKumaID
	if err := uptimeKumaManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Uptime Kuma manifest: %v", err)
	}
	mealieBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "mealie.json"))
	if err != nil {
		t.Fatal(err)
	}
	mealieManifest, err := manifest.Parse(mealieBytes)
	if err != nil {
		t.Fatalf("parse Mealie candidate manifest: %v", err)
	}
	mealieManifest.AppID = mealieID
	if err := mealieManifest.Validate(); err != nil {
		t.Fatalf("validate disposable Mealie manifest: %v", err)
	}
	freshRSSBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "freshrss.json"))
	if err != nil {
		t.Fatal(err)
	}
	freshRSSManifest, err := manifest.Parse(freshRSSBytes)
	if err != nil {
		t.Fatalf("parse FreshRSS candidate manifest: %v", err)
	}
	freshRSSManifest.AppID = freshRSSID
	if err := freshRSSManifest.Validate(); err != nil {
		t.Fatalf("validate disposable FreshRSS manifest: %v", err)
	}

	workRoot, err := os.MkdirTemp("/root", "homeos-files-gateway-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0700); err != nil {
		t.Fatal(err)
	}
	secretRoot := filepath.Join(workRoot, "app-secrets")
	if err := os.Mkdir(secretRoot, 0700); err != nil {
		t.Fatal(err)
	}
	homeboxSecretDir := filepath.Join(secretRoot, homeboxID)
	if err := os.Mkdir(homeboxSecretDir, 0700); err != nil {
		t.Fatal(err)
	}
	const testPepper = "homeos-disposable-homebox-pepper-32-bytes"
	if err := os.WriteFile(filepath.Join(homeboxSecretDir, "api-key-pepper"), []byte(testPepper), 0444); err != nil {
		t.Fatal(err)
	}
	projectRoot := filepath.Join(workRoot, "projects")
	composePolicy := compose.Policy{HostArchitecture: "amd64", SecretRoot: secretRoot}
	projectDir, err := compose.WriteProject(projectRoot, appManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	jellyfinProjectDir, err := compose.WriteProject(projectRoot, jellyfinManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	homeboxProjectDir, err := compose.WriteProject(projectRoot, homeboxManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	actualProjectDir, err := compose.WriteProject(projectRoot, actualManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	memosProjectDir, err := compose.WriteProject(projectRoot, memosManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	uptimeKumaProjectDir, err := compose.WriteProject(projectRoot, uptimeKumaManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	mealieProjectDir, err := compose.WriteProject(projectRoot, mealieManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	freshRSSProjectDir, err := compose.WriteProject(projectRoot, freshRSSManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	navidromeProjectDir, err := compose.WriteProject(projectRoot, navidromeManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupContext, cleanupCancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cleanupCancel()
		for _, candidate := range []struct{ id, dir string }{{navidromeID, navidromeProjectDir}, {freshRSSID, freshRSSProjectDir}, {mealieID, mealieProjectDir}, {uptimeKumaID, uptimeKumaProjectDir}, {memosID, memosProjectDir}, {actualID, actualProjectDir}, {homeboxID, homeboxProjectDir}, {jellyfinID, jellyfinProjectDir}, {appID, projectDir}} {
			args, composeErr := compose.ComposeArgs(candidate.id, candidate.dir, "down")
			if composeErr == nil {
				args = append(args, "--volumes", "--remove-orphans")
				_ = exec.CommandContext(cleanupContext, "/usr/bin/docker", args...).Run()
			}
		}
		if filepath.Clean(workRoot) != "/root" && strings.HasPrefix(filepath.Clean(workRoot), "/root/homeos-files-gateway-") {
			_ = os.RemoveAll(workRoot)
		}
	})
	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	defer server.Close()
	server.config.AppDomain = "apps.homeos.test"
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageManifests := []manifest.Manifest{appManifest, jellyfinManifest, navidromeManifest, homeboxManifest, actualManifest, memosManifest, uptimeKumaManifest, mealieManifest, freshRSSManifest}
	packageBytesByApp := make(map[string][]byte, len(packageManifests))
	entries := make([]catalog.IndexEntry, 0, len(packageManifests))
	for _, candidate := range packageManifests {
		manifestJSON, marshalErr := json.Marshal(candidate)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		packageBytes, signErr := catalog.SignPackage(manifestJSON, "homeos-disposable", signingKey, now, now.Add(24*time.Hour))
		if signErr != nil {
			t.Fatal(signErr)
		}
		packageHash := sha256.Sum256(packageBytes)
		packageBytesByApp[candidate.AppID] = packageBytes
		entry := catalog.IndexEntry{AppID: candidate.AppID, Version: candidate.Version, PackageDigest: "sha256:" + hex.EncodeToString(packageHash[:])}
		if candidate.AppID == jellyfinID {
			entry.Dependencies = []catalog.IndexDependency{{AppID: appID, Version: appManifest.Version}}
		}
		if candidate.AppID == navidromeID {
			entry.Dependencies = []catalog.IndexDependency{{AppID: appID, Version: appManifest.Version}}
		}
		entries = append(entries, entry)
	}
	indexBytes, err := catalog.SignIndex(entries,
		"homeos-disposable", 1, signingKey, now, now.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(workRoot, "bundle")
	packageDir := filepath.Join(bundleDir, "packages")
	if err := os.MkdirAll(packageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		packageHash := strings.TrimPrefix(entry.PackageDigest, "sha256:")
		if err := os.WriteFile(filepath.Join(packageDir, packageHash+".hospkg"), packageBytesByApp[entry.AppID], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	trustedKeys := []catalog.TrustedKey{{SourceID: "homeos-disposable", Public: publicKey}}
	verifier, err := catalog.NewVerifier(trustedKeys)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(workRoot, "catalog-cache")
	imported, err := catalog.ImportBundle(ctx, bundleDir, cacheDir, verifier, repository, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("import disposable signed app catalog: %v", err)
	}
	server.catalog = verifier
	server.catalogIndexes = map[string]catalog.VerifiedIndex{"homeos-disposable": imported.Index}
	server.config.CatalogCacheDir = cacheDir
	server.config.ResourceBudget = manifest.Resources{MaxMemoryMiB: 8192, MaxDiskMiB: 131072, CPUCores: 16}
	runtime := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Policy: composePolicy, Executor: compose.ExecRunner{}}
	planWorker := jobs.InstallPlanExecutor{Store: repository, Host: disposableComposePlanHost{runner: runtime, logf: t.Logf}, CacheDirectory: cacheDir,
		TrustedCatalogKeys: trustedKeys, HealthPollInterval: time.Second}
	planEngine, err := jobs.NewInstallPlanEngine(repository, planWorker, 4)
	if err != nil {
		t.Fatal(err)
	}
	planContext, cancelPlanWorkers := context.WithCancel(ctx)
	defer cancelPlanWorkers()
	if err := planEngine.Start(planContext, 1); err != nil {
		t.Fatal(err)
	}
	server.installPlans = planEngine
	handler := server.Handler()
	planBody := []byte(`{"sourceId":"homeos-disposable","indexDigest":"` + imported.IndexDigest + `","roots":[{"appId":"` + jellyfinID + `","version":"` + jellyfinManifest.Version + `"},{"appId":"` + navidromeID + `","version":"` + navidromeManifest.Version + `"},{"appId":"` + homeboxID + `","version":"` + homeboxManifest.Version + `"},{"appId":"` + actualID + `","version":"` + actualManifest.Version + `"},{"appId":"` + memosID + `","version":"` + memosManifest.Version + `"},{"appId":"` + uptimeKumaID + `","version":"` + uptimeKumaManifest.Version + `"},{"appId":"` + mealieID + `","version":"` + mealieManifest.Version + `"},{"appId":"` + freshRSSID + `","version":"` + freshRSSManifest.Version + `"}]}`)
	planRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/catalog/install-plans", planBody, true,
		"nonce-files-real-install-0001", strings.Repeat("i", 24))
	planResult := httptest.NewRecorder()
	handler.ServeHTTP(planResult, planRequest)
	if planResult.Code != http.StatusAccepted {
		t.Fatalf("authenticated disposable app install request = %d %s", planResult.Code, planResult.Body.String())
	}
	var planEnvelope struct {
		Plan struct {
			ID string `json:"planId"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(planResult.Body.Bytes(), &planEnvelope); err != nil || planEnvelope.Plan.ID == "" {
		t.Fatalf("install-plan response = %s (decode error %v)", planResult.Body.String(), err)
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		plan, err := repository.GetInstallPlan(ctx, planEnvelope.Plan.ID)
		if err != nil {
			t.Fatal(err)
		}
		if plan.State == "succeeded" {
			break
		}
		if plan.State == "failed" || plan.State == "rolled-back" || plan.State == "needs-reconciliation" {
			steps, stepsErr := repository.ListInstallPlanSteps(ctx, plan.ID)
			t.Fatalf("signed catalog install plan ended in %q: %s; steps=%#v; step read error=%v", plan.State, plan.Error, steps, stepsErr)
		}
		if time.Now().After(deadline) {
			t.Fatalf("signed catalog install plan did not finish; last state=%q", plan.State)
		}
		time.Sleep(250 * time.Millisecond)
	}
	installed, err := repository.GetApp(ctx, appID)
	if err != nil || installed.State != "running" {
		t.Fatalf("installed app state = %#v, err=%v", installed, err)
	}
	installedJellyfin, err := repository.GetApp(ctx, jellyfinID)
	if err != nil || installedJellyfin.State != "running" {
		t.Fatalf("installed Jellyfin app state = %#v, err=%v", installedJellyfin, err)
	}
	installedHomebox, err := repository.GetApp(ctx, homeboxID)
	if err != nil || installedHomebox.State != "running" {
		t.Fatalf("installed Homebox app state = %#v, err=%v", installedHomebox, err)
	}
	installedActual, err := repository.GetApp(ctx, actualID)
	if err != nil || installedActual.State != "running" {
		t.Fatalf("installed Actual Budget app state = %#v, err=%v", installedActual, err)
	}
	installedMemos, err := repository.GetApp(ctx, memosID)
	if err != nil || installedMemos.State != "running" {
		t.Fatalf("installed Memos app state = %#v, err=%v", installedMemos, err)
	}
	installedUptimeKuma, err := repository.GetApp(ctx, uptimeKumaID)
	if err != nil || installedUptimeKuma.State != "running" {
		t.Fatalf("installed Uptime Kuma app state = %#v, err=%v", installedUptimeKuma, err)
	}
	installedMealie, err := repository.GetApp(ctx, mealieID)
	if err != nil || installedMealie.State != "running" {
		t.Fatalf("installed Mealie app state = %#v, err=%v", installedMealie, err)
	}
	installedFreshRSS, err := repository.GetApp(ctx, freshRSSID)
	if err != nil || installedFreshRSS.State != "running" {
		t.Fatalf("installed FreshRSS app state = %#v, err=%v", installedFreshRSS, err)
	}
	installedNavidrome, err := repository.GetApp(ctx, navidromeID)
	if err != nil || installedNavidrome.State != "running" {
		t.Fatalf("installed Navidrome app state = %#v, err=%v", installedNavidrome, err)
	}
	navidromeContainer := navidromeID + "-navidrome-1"
	navidromeHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}|{{json .HostConfig.PortBindings}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{.Config.User}}", navidromeContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(navidromeHealth)) != `healthy|{}|true|null|1000:1000` {
		t.Fatalf("Navidrome health, process identity, root filesystem or host-port isolation = %q, err=%v", strings.TrimSpace(string(navidromeHealth)), err)
	}
	navidromeSetupContainer := navidromeID + "-data-setup-1"
	navidromeSetupStatus, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.PortBindings}}", navidromeSetupContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(navidromeSetupStatus)) != `healthy|true|["CAP_CHOWN"]|{}` {
		t.Fatalf("Navidrome volume-owner helper restrictions = %q, err=%v", strings.TrimSpace(string(navidromeSetupStatus)), err)
	}
	setupMount, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{range .Mounts}}{{if eq .Destination \"/data\"}}{{.Name}}|{{.RW}}{{end}}{{end}}", navidromeSetupContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(setupMount)) != "homeos_"+navidromeID+"_data|true" {
		t.Fatalf("Navidrome owner helper mounts outside its own writable data volume: %q, err=%v", setupMount, err)
	}
	navidromeProcesses, err := exec.CommandContext(ctx, "/usr/bin/docker", "top", navidromeContainer, "-eo", "uid,gid,pid,args").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Navidrome process list: %v: %s", err, navidromeProcesses)
	}
	var navidromePID string
	for _, line := range strings.Split(string(navidromeProcesses), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && strings.Contains(strings.ToLower(fields[3]), "navidrome") {
			if fields[0] != "1000" || fields[1] != "1000" {
				t.Fatalf("Navidrome server process is not UID/GID 1000: %s", line)
			}
			navidromePID = fields[2]
		}
	}
	if navidromePID == "" {
		t.Fatalf("Navidrome process was not found: %s", navidromeProcesses)
	}
	navidromeProcessStatus, err := os.ReadFile(filepath.Join("/proc", navidromePID, "status"))
	if err != nil {
		t.Fatalf("read Navidrome process capability status: %v", err)
	}
	capabilityFields := make(map[string]bool, 3)
	for _, line := range strings.Split(string(navidromeProcessStatus), "\n") {
		if strings.HasPrefix(line, "CapEff:") || strings.HasPrefix(line, "CapPrm:") || strings.HasPrefix(line, "CapAmb:") {
			parts := strings.Fields(line)
			if len(parts) != 2 || parts[1] != "0000000000000000" {
				t.Fatalf("Navidrome retained a process capability: %s", line)
			}
			capabilityFields[parts[0]] = true
		}
	}
	if !capabilityFields["CapEff:"] || !capabilityFields["CapPrm:"] || !capabilityFields["CapAmb:"] {
		t.Fatalf("Navidrome process capability state is incomplete: %s", navidromeProcessStatus)
	}
	navidromeDataOwner, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", navidromeContainer, "stat", "-c", "%u:%g", "/data").CombinedOutput()
	if err != nil || strings.TrimSpace(string(navidromeDataOwner)) != "1000:1000" {
		t.Fatalf("Navidrome managed data volume owner = %q, err=%v", navidromeDataOwner, err)
	}
	navidromeDataWrite, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", navidromeContainer, "sh", "-ec", "printf probe > /data/.homeos-write-probe && rm /data/.homeos-write-probe").CombinedOutput()
	if err != nil {
		t.Fatalf("Navidrome UID/GID 1000 cannot write its managed data volume: %s, err=%v", navidromeDataWrite, err)
	}
	if err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", navidromeContainer, "sh", "-ec", "test -r /music").Run(); err != nil {
		t.Fatalf("Navidrome cannot read its declared media library: %v", err)
	}
	navidromeMusicProbe, probeErr := exec.CommandContext(ctx, "/usr/bin/docker", "exec", navidromeContainer, "sh", "-ec", "test -r /music && touch /music/.homeos-write-probe").CombinedOutput()
	if probeErr == nil {
		_ = exec.CommandContext(ctx, "/usr/bin/docker", "exec", navidromeContainer, "rm", "-f", "/music/.homeos-write-probe").Run()
		t.Fatalf("Navidrome music mount accepted a write probe: %s", navidromeMusicProbe)
	}
	navidromeMount, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{range .Mounts}}{{if eq .Destination \"/music\"}}{{.RW}}{{end}}{{end}}", navidromeContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(navidromeMount)) != "false" {
		t.Fatalf("Navidrome music source mount is writable or missing: %q, err=%v", navidromeMount, err)
	}
	homeboxContainer := homeboxID + "-homebox-1"
	homeboxStatus, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", homeboxContainer, "wget", "-qO-", "http://127.0.0.1:7745/api/v1/status").CombinedOutput()
	if err != nil || !json.Valid(homeboxStatus) || !strings.Contains(string(homeboxStatus), `"health":true`) || !strings.Contains(string(homeboxStatus), `"telemetry":{"enabled":false}`) {
		t.Fatalf("real Homebox status/analytics state = %s, err=%v", homeboxStatus, err)
	}
	homeboxMountsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .Mounts}}", homeboxContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect real Homebox secret/data mounts: %v: %s", err, homeboxMountsOutput)
	}
	var homeboxMounts []struct {
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	}
	if err := json.Unmarshal(homeboxMountsOutput, &homeboxMounts); err != nil {
		t.Fatalf("decode Homebox mounts %q: %v", homeboxMountsOutput, err)
	}
	secretMountFound, dataMountFound := false, false
	for _, mount := range homeboxMounts {
		if mount.Destination == "/run/secrets/api-key-pepper" {
			secretMountFound = true
			if mount.RW {
				t.Fatalf("Homebox API-key pepper mount is writable: %#v", mount)
			}
		}
		if mount.Destination == "/data" {
			dataMountFound = true
			if !mount.RW {
				t.Fatalf("Homebox managed data volume is not writable: %#v", mount)
			}
		}
	}
	if !secretMountFound || !dataMountFound {
		t.Fatalf("Homebox secret/data mounts missing: %s", homeboxMountsOutput)
	}
	homeboxConfigOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .Config.Env}}", homeboxContainer).CombinedOutput()
	if err != nil || strings.Contains(string(homeboxConfigOutput), testPepper) {
		t.Fatalf("Homebox pepper leaked into container environment: %s, err=%v", homeboxConfigOutput, err)
	}
	homeboxBindingsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", homeboxContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Homebox host port bindings: %v: %s", err, homeboxBindingsOutput)
	}
	var homeboxBindings map[string][]struct {
		HostIP string `json:"HostIp"`
	}
	if err := json.Unmarshal(homeboxBindingsOutput, &homeboxBindings); err != nil {
		t.Fatalf("decode Homebox host port bindings %q: %v", homeboxBindingsOutput, err)
	}
	for port, published := range homeboxBindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Homebox port %s was published on host: %s", port, homeboxBindingsOutput)
		}
	}
	actualContainer := actualID + "-actual-1"
	actualStatus, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", actualContainer, "node", "-e", "fetch('http://127.0.0.1:5006/health').then(async r=>{console.log(r.status,await r.text());process.exit(r.ok?0:1)}).catch(e=>{console.error(e);process.exit(1)})").CombinedOutput()
	if err != nil || !strings.Contains(string(actualStatus), `200 {"status":"UP"}`) {
		t.Fatalf("Actual Budget health endpoint = %s, err=%v", actualStatus, err)
	}
	actualHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}", actualContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(actualHealth)) != "healthy" {
		t.Fatalf("Actual Budget container health = %q, err=%v", strings.TrimSpace(string(actualHealth)), err)
	}
	actualBindingsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", actualContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Actual Budget host port bindings: %v: %s", err, actualBindingsOutput)
	}
	var actualBindings map[string][]struct {
		HostIP string `json:"HostIp"`
	}
	if err := json.Unmarshal(actualBindingsOutput, &actualBindings); err != nil {
		t.Fatalf("decode Actual Budget host port bindings %q: %v", actualBindingsOutput, err)
	}
	for port, published := range actualBindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Actual Budget port %s was published on host: %s", port, actualBindingsOutput)
		}
	}
	memosContainer := memosID + "-memos-1"
	memosHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", memosContainer, "wget", "-qO-", "http://127.0.0.1:5230/healthz").CombinedOutput()
	if err != nil || strings.TrimSpace(string(memosHealth)) != "Service ready." {
		t.Fatalf("Memos upstream health endpoint = %q, err=%v", strings.TrimSpace(string(memosHealth)), err)
	}
	memosContainerHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}", memosContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(memosContainerHealth)) != "healthy" {
		t.Fatalf("Memos container health = %q, err=%v", strings.TrimSpace(string(memosContainerHealth)), err)
	}
	memosBindingsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", memosContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Memos host port bindings: %v: %s", err, memosBindingsOutput)
	}
	var memosBindings map[string][]struct {
		HostIP string `json:"HostIp"`
	}
	if err := json.Unmarshal(memosBindingsOutput, &memosBindings); err != nil {
		t.Fatalf("decode Memos host port bindings %q: %v", memosBindingsOutput, err)
	}
	for port, published := range memosBindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Memos port %s was published on host: %s", port, memosBindingsOutput)
		}
	}
	uptimeKumaContainer := uptimeKumaID + "-uptime-kuma-1"
	uptimeKumaRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.PortBindings}}", uptimeKumaContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Uptime Kuma runtime restrictions: %v: %s", err, uptimeKumaRuntime)
	}
	var uptimeKumaRuntimeValues struct {
		User         string
		ReadOnlyRoot bool
		PortBindings map[string][]struct {
			HostIP string `json:"HostIp"`
		}
	}
	parts := strings.SplitN(strings.TrimSpace(string(uptimeKumaRuntime)), "|", 3)
	if len(parts) != 3 {
		t.Fatalf("decode Uptime Kuma runtime inspection %q", uptimeKumaRuntime)
	}
	uptimeKumaRuntimeValues.User = parts[0]
	uptimeKumaRuntimeValues.ReadOnlyRoot = parts[1] == "true"
	if err := json.Unmarshal([]byte(parts[2]), &uptimeKumaRuntimeValues.PortBindings); err != nil {
		t.Fatalf("decode Uptime Kuma port bindings %q: %v", parts[2], err)
	}
	if uptimeKumaRuntimeValues.User != "1000:1000" || !uptimeKumaRuntimeValues.ReadOnlyRoot {
		t.Fatalf("Uptime Kuma is not rootless with a read-only root: %q", uptimeKumaRuntime)
	}
	for port, published := range uptimeKumaRuntimeValues.PortBindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Uptime Kuma port %s was published on host: %s", port, uptimeKumaRuntime)
		}
	}
	mealieContainer := mealieID + "-mealie-1"
	mealieRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.PortBindings}}", mealieContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Mealie runtime restrictions: %v: %s", err, mealieRuntime)
	}
	mealieRuntimeParts := strings.SplitN(strings.TrimSpace(string(mealieRuntime)), "|", 4)
	if len(mealieRuntimeParts) != 4 || mealieRuntimeParts[0] != "0:0" || mealieRuntimeParts[1] != "true" || mealieRuntimeParts[2] != `["CAP_CHOWN","CAP_SETGID","CAP_SETUID"]` {
		t.Fatalf("Mealie restricted startup identity, read-only rootfs, or exact startup capabilities are invalid: %q", mealieRuntime)
	}
	var mealiePortBindings map[string][]struct {
		HostIP string `json:"HostIp"`
	}
	if err := json.Unmarshal([]byte(mealieRuntimeParts[3]), &mealiePortBindings); err != nil {
		t.Fatalf("decode Mealie host port bindings %q: %v", mealieRuntimeParts[3], err)
	}
	for port, published := range mealiePortBindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Mealie port %s was published on host: %s", port, mealieRuntime)
		}
	}
	mealieProcesses, err := exec.CommandContext(ctx, "/usr/bin/docker", "top", mealieContainer, "-eo", "uid,gid,pid,args").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Mealie process list: %v: %s", err, mealieProcesses)
	}
	var mealiePID string
	for _, line := range strings.Split(string(mealieProcesses), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "911" && fields[1] == "911" && strings.Contains(strings.Join(fields[3:], " "), "/opt/mealie/bin/mealie") {
			mealiePID = fields[2]
			break
		}
	}
	if mealiePID == "" {
		t.Fatalf("Mealie application process is not running as UID/GID 911: %s", mealieProcesses)
	}
	mealieProcessStatus, err := os.ReadFile(filepath.Join("/proc", mealiePID, "status"))
	if err != nil {
		t.Fatalf("read Mealie application process status: %v", err)
	}
	mealieStatus := make(map[string][]string)
	for _, line := range strings.Split(string(mealieProcessStatus), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			mealieStatus[strings.TrimSuffix(fields[0], ":")] = fields[1:]
		}
	}
	if len(mealieStatus["Uid"]) < 4 || mealieStatus["Uid"][0] != "911" || len(mealieStatus["Gid"]) < 4 || mealieStatus["Gid"][0] != "911" ||
		len(mealieStatus["CapEff"]) == 0 || mealieStatus["CapEff"][0] != "0000000000000000" || len(mealieStatus["CapPrm"]) == 0 || mealieStatus["CapPrm"][0] != "0000000000000000" {
		t.Fatalf("Mealie application identity or capabilities are invalid: %s", mealieProcessStatus)
	}
	mealieDataOwner, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", mealieContainer, "stat", "-c", "%u:%g", "/app/data").CombinedOutput()
	if err != nil || strings.TrimSpace(string(mealieDataOwner)) != "911:911" {
		t.Fatalf("Mealie data-volume owner = %q, err=%v", mealieDataOwner, err)
	}
	mealieHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}", mealieContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(mealieHealth)) != "healthy" {
		t.Fatalf("Mealie container health = %q, err=%v", strings.TrimSpace(string(mealieHealth)), err)
	}
	freshRSSWebContainer := freshRSSID + "-freshrss-1"
	freshRSSRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.PortBindings}}", freshRSSWebContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect FreshRSS web runtime restrictions: %v: %s", err, freshRSSRuntime)
	}
	freshRSSRuntimeParts := strings.SplitN(strings.TrimSpace(string(freshRSSRuntime)), "|", 4)
	if len(freshRSSRuntimeParts) != 4 || freshRSSRuntimeParts[0] != "0:0" || freshRSSRuntimeParts[1] != "true" || freshRSSRuntimeParts[2] != `["CAP_CHOWN","CAP_NET_BIND_SERVICE","CAP_SETGID","CAP_SETUID"]` || freshRSSRuntimeParts[3] != "{}" {
		t.Fatalf("FreshRSS startup identity, read-only rootfs, capabilities, or host-port isolation is invalid: %q", freshRSSRuntime)
	}
	freshRSSProcesses, err := exec.CommandContext(ctx, "/usr/bin/docker", "top", freshRSSWebContainer, "-eo", "uid,gid,pid,args").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect FreshRSS process list: %v: %s", err, freshRSSProcesses)
	}
	var freshRSSApachePID string
	for _, line := range strings.Split(string(freshRSSProcesses), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "33" && fields[1] == "33" && strings.Contains(strings.Join(fields[3:], " "), "apache2 -D FOREGROUND") {
			freshRSSApachePID = fields[2]
			break
		}
	}
	if freshRSSApachePID == "" {
		t.Fatalf("FreshRSS Apache process is not running as UID/GID 33: %s", freshRSSProcesses)
	}
	freshRSSProcessStatus, err := os.ReadFile(filepath.Join("/proc", freshRSSApachePID, "status"))
	if err != nil {
		t.Fatalf("read FreshRSS Apache process status: %v", err)
	}
	freshRSSStatus := make(map[string][]string)
	for _, line := range strings.Split(string(freshRSSProcessStatus), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			freshRSSStatus[strings.TrimSuffix(fields[0], ":")] = fields[1:]
		}
	}
	if len(freshRSSStatus["Uid"]) < 4 || freshRSSStatus["Uid"][0] != "33" || len(freshRSSStatus["Gid"]) < 4 || freshRSSStatus["Gid"][0] != "33" ||
		len(freshRSSStatus["CapEff"]) == 0 || freshRSSStatus["CapEff"][0] != "0000000000000400" || len(freshRSSStatus["CapPrm"]) == 0 || freshRSSStatus["CapPrm"][0] != "0000000000000400" {
		t.Fatalf("FreshRSS Apache identity or exact low-port capability is invalid: %s", freshRSSProcessStatus)
	}
	freshRSSDataOwner, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", freshRSSWebContainer, "stat", "-c", "%u:%g", "/data").CombinedOutput()
	if err != nil || strings.TrimSpace(string(freshRSSDataOwner)) != "33:33" {
		t.Fatalf("FreshRSS data-volume owner = %q, err=%v", freshRSSDataOwner, err)
	}
	freshRSSWebHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}", freshRSSWebContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(freshRSSWebHealth)) != "healthy" {
		t.Fatalf("FreshRSS web health = %q, err=%v", strings.TrimSpace(string(freshRSSWebHealth)), err)
	}
	freshRSSRefreshContainer := freshRSSID + "-refresh-1"
	freshRSSRefreshRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.PortBindings}}|{{.State.Health.Status}}", freshRSSRefreshContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(freshRSSRefreshRuntime)) != "33:33|true|null|{}|healthy" {
		t.Fatalf("FreshRSS refresh worker runtime = %q, err=%v", strings.TrimSpace(string(freshRSSRefreshRuntime)), err)
	}
	freshRSSGatewayVolume, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{range .Mounts}}{{if eq .Destination \"/data\"}}{{.Name}}|{{.RW}}{{end}}{{end}}", freshRSSWebContainer).CombinedOutput()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(freshRSSGatewayVolume)), "homeos_"+freshRSSID+"_data|true") {
		t.Fatalf("FreshRSS data volume is not the writable declared HomeOS volume: %q, err=%v", freshRSSGatewayVolume, err)
	}
	freshRSSRefreshVolume, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{range .Mounts}}{{if eq .Destination \"/data\"}}{{.Name}}|{{.RW}}{{end}}{{end}}", freshRSSRefreshContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(freshRSSRefreshVolume)) != strings.TrimSpace(string(freshRSSGatewayVolume)) {
		t.Fatalf("FreshRSS refresh worker does not share the web service's writable data volume: web=%q refresh=%q err=%v", freshRSSGatewayVolume, freshRSSRefreshVolume, err)
	}
	uptimeKumaHealth, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}", uptimeKumaContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(uptimeKumaHealth)) != "healthy" {
		t.Fatalf("Uptime Kuma container health = %q, err=%v", strings.TrimSpace(string(uptimeKumaHealth)), err)
	}
	containerName := appID + "-syncthing-1"
	markerCommand := "printf '%s' 'visible-to-file-service' > /var/syncthing/Sync/gateway-marker; printf '%s' 'must-stay-private' > /var/syncthing/config/config-marker"
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "1000:1000", containerName, "sh", "-ec", markerCommand).CombinedOutput(); err != nil {
		t.Fatalf("seed disposable visible and private markers: %v: %s", err, output)
	}
	jellyfinContainer := jellyfinID + "-jellyfin-1"
	mediaMountsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .Mounts}}", jellyfinContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect live Jellyfin mounts: %v: %s", err, mediaMountsOutput)
	}
	var mediaMounts []struct {
		Name        string `json:"Name"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	}
	if err := json.Unmarshal(mediaMountsOutput, &mediaMounts); err != nil {
		t.Fatalf("decode live Jellyfin mounts %q: %v", mediaMountsOutput, err)
	}
	mediaMountFound := false
	for _, mount := range mediaMounts {
		if mount.Destination == "/data/media" {
			mediaMountFound = true
			if mount.Name != "homeos_"+appID+"_data" || mount.RW {
				t.Fatalf("Jellyfin media mount source or mode = %#v; want exact read-only source volume", mount)
			}
		}
	}
	if !mediaMountFound {
		t.Fatalf("Jellyfin mount list has no /data/media source: %s", mediaMountsOutput)
	}
	jellyfinBindingsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", jellyfinContainer).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Jellyfin host port bindings: %v: %s", err, jellyfinBindingsOutput)
	}
	var jellyfinBindings map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string `json:"HostPort"`
	}
	if err := json.Unmarshal(jellyfinBindingsOutput, &jellyfinBindings); err != nil {
		t.Fatalf("decode Jellyfin host port bindings %q: %v", jellyfinBindingsOutput, err)
	}
	for port, published := range jellyfinBindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Jellyfin port %s was published on the host: %s", port, jellyfinBindingsOutput)
		}
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", jellyfinContainer, "cat", "/data/media/gateway-marker").CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != "visible-to-file-service" {
		t.Fatalf("Jellyfin could not read the shared media marker: %v: %s", err, output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", jellyfinContainer, "sh", "-ec", "printf '%s' forbidden > /data/media/jellyfin-write-probe").CombinedOutput(); err == nil {
		t.Fatalf("Jellyfin unexpectedly wrote to the source media export: %s", output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", containerName, "sh", "-ec", "test ! -e /var/syncthing/Sync/jellyfin-write-probe").CombinedOutput(); err != nil {
		t.Fatalf("Jellyfin write probe changed the source export: %v: %s", err, output)
	}
	bindingsOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", appID+"-filebrowser-1").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Quantum host port bindings: %v: %s", err, bindingsOutput)
	}
	var bindings map[string][]struct {
		HostIP   string `json:"HostIp"`
		HostPort string `json:"HostPort"`
	}
	if err := json.Unmarshal(bindingsOutput, &bindings); err != nil {
		t.Fatalf("decode Quantum host port bindings %q: %v", bindingsOutput, err)
	}
	for containerPort, published := range bindings {
		if len(published) > 0 {
			t.Fatalf("gateway-only Quantum port %s was published on the host: %s", containerPort, bindingsOutput)
		}
	}
	addressOutput, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", `{{(index .NetworkSettings.Networks "homeos_`+appID+`_app").IPAddress}}`, appID+"-filebrowser-1").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Quantum private app-network address: %v: %s", err, addressOutput)
	}
	address := strings.TrimSpace(string(addressOutput))
	if net.ParseIP(address) == nil || net.ParseIP(address).To4() == nil {
		t.Fatalf("Quantum app-network address is invalid: %q", address)
	}
	manager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker", ProjectRoot: projectRoot}
	resolvedAddress, err := manager.ResolveWebEndpoint(ctx, appManifest)
	if err != nil || resolvedAddress != address {
		t.Fatalf("root helper endpoint resolution = (%q, %v), Docker app-network address = %q", resolvedAddress, err, address)
	}
	server.host = realDockerEndpointHost{manager: manager, output: []byte(`[
          {"Service":"syncthing","State":"running","Health":"healthy"},
          {"Service":"folder-setup","State":"running","Health":"healthy"},
          {"Service":"filebrowser","State":"running","Health":"healthy"},
          {"Service":"jellyfin","State":"running","Health":"healthy"},
          {"Service":"homebox","State":"running","Health":"healthy"},
          {"Service":"actual","State":"running","Health":"healthy"},
          {"Service":"memos","State":"running","Health":"healthy"},
          {"Service":"uptime-kuma","State":"running","Health":"healthy"},
          {"Service":"mealie","State":"running","Health":"healthy"},
          {"Service":"freshrss","State":"running","Health":"healthy"},
          {"Service":"data-setup","State":"running","Health":"healthy"},
          {"Service":"navidrome","State":"running","Health":"healthy"},
          {"Service":"refresh","State":"running","Health":"healthy"}
		]`)}

	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+appID+"/access-tickets", nil, true, "nonce-files-real-gateway-ticket-001"))
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue real candidate access ticket = %d %s", issued.Code, issued.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(issued.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+ticket.Ticket+`"}`))
	exchange.Host = appID + ".apps.homeos.test"
	exchange.Header.Set("Origin", "https://homeos.test")
	exchange.Header.Set("Content-Type", "application/json")
	exchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(exchanged, exchange)
	if exchanged.Code != http.StatusNoContent || len(exchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real candidate access ticket = %d %s", exchanged.Code, exchanged.Body.String())
	}
	appCookie := exchanged.Result().Cookies()[0]

	request := httptest.NewRequest(http.MethodGet, "https://"+appID+".apps.homeos.test/api/resources?path=%2F&source=Home%20Files", nil)
	request.Host = appID + ".apps.homeos.test"
	request.AddCookie(appCookie)
	request.Header.Set("X-HomeOS-User", "attacker-controlled")
	proxied := httptest.NewRecorder()
	server.Handler().ServeHTTP(proxied, request)
	if proxied.Code != http.StatusOK || !strings.Contains(proxied.Body.String(), "gateway-marker") || strings.Contains(proxied.Body.String(), "config-marker") || strings.Contains(proxied.Body.String(), "must-stay-private") {
		t.Fatalf("real Quantum response did not show only the mounted Sync source: status=%d body=%s", proxied.Code, proxied.Body.String())
	}
	jellyfinTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(jellyfinTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+jellyfinID+"/access-tickets", nil, true, "nonce-jellyfin-real-gateway-01"))
	if jellyfinTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Jellyfin gateway ticket = %d %s", jellyfinTicketResponse.Code, jellyfinTicketResponse.Body.String())
	}
	var jellyfinTicket appAccessTicketResponse
	if err := json.Unmarshal(jellyfinTicketResponse.Body.Bytes(), &jellyfinTicket); err != nil {
		t.Fatal(err)
	}
	jellyfinExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+jellyfinTicket.Ticket+`"}`))
	jellyfinExchange.Host = jellyfinID + ".apps.homeos.test"
	jellyfinExchange.Header.Set("Origin", "https://homeos.test")
	jellyfinExchange.Header.Set("Content-Type", "application/json")
	jellyfinExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(jellyfinExchanged, jellyfinExchange)
	if jellyfinExchanged.Code != http.StatusNoContent || len(jellyfinExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Jellyfin gateway ticket = %d %s", jellyfinExchanged.Code, jellyfinExchanged.Body.String())
	}
	jellyfinRequest := httptest.NewRequest(http.MethodGet, "https://"+jellyfinID+".apps.homeos.test/System/Info/Public", nil)
	jellyfinRequest.Host = jellyfinID + ".apps.homeos.test"
	jellyfinRequest.AddCookie(jellyfinExchanged.Result().Cookies()[0])
	jellyfinResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(jellyfinResponse, jellyfinRequest)
	if jellyfinResponse.Code != http.StatusOK || !json.Valid(jellyfinResponse.Body.Bytes()) || !strings.Contains(jellyfinResponse.Body.String(), `"Id"`) {
		t.Fatalf("Jellyfin public server-info route through HomeOS gateway = %d %s", jellyfinResponse.Code, jellyfinResponse.Body.String())
	}
	homeboxTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(homeboxTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+homeboxID+"/access-tickets", nil, true, "nonce-homebox-real-gateway-01"))
	if homeboxTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Homebox gateway ticket = %d %s", homeboxTicketResponse.Code, homeboxTicketResponse.Body.String())
	}
	var homeboxTicket appAccessTicketResponse
	if err := json.Unmarshal(homeboxTicketResponse.Body.Bytes(), &homeboxTicket); err != nil {
		t.Fatal(err)
	}
	homeboxExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+homeboxTicket.Ticket+`"}`))
	homeboxExchange.Host = homeboxID + ".apps.homeos.test"
	homeboxExchange.Header.Set("Origin", "https://homeos.test")
	homeboxExchange.Header.Set("Content-Type", "application/json")
	homeboxExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(homeboxExchanged, homeboxExchange)
	if homeboxExchanged.Code != http.StatusNoContent || len(homeboxExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Homebox gateway ticket = %d %s", homeboxExchanged.Code, homeboxExchanged.Body.String())
	}
	homeboxRequest := httptest.NewRequest(http.MethodGet, "https://"+homeboxID+".apps.homeos.test/api/v1/status", nil)
	homeboxRequest.Host = homeboxID + ".apps.homeos.test"
	homeboxRequest.AddCookie(homeboxExchanged.Result().Cookies()[0])
	homeboxResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(homeboxResponse, homeboxRequest)
	if homeboxResponse.Code != http.StatusOK || !json.Valid(homeboxResponse.Body.Bytes()) || !strings.Contains(homeboxResponse.Body.String(), `"health":true`) {
		t.Fatalf("Homebox status route through HomeOS gateway = %d %s", homeboxResponse.Code, homeboxResponse.Body.String())
	}
	actualTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(actualTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+actualID+"/access-tickets", nil, true, "nonce-actual-budget-gateway-001"))
	if actualTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Actual Budget gateway ticket = %d %s", actualTicketResponse.Code, actualTicketResponse.Body.String())
	}
	var actualTicket appAccessTicketResponse
	if err := json.Unmarshal(actualTicketResponse.Body.Bytes(), &actualTicket); err != nil {
		t.Fatal(err)
	}
	actualExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+actualTicket.Ticket+`"}`))
	actualExchange.Host = actualID + ".apps.homeos.test"
	actualExchange.Header.Set("Origin", "https://homeos.test")
	actualExchange.Header.Set("Content-Type", "application/json")
	actualExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(actualExchanged, actualExchange)
	if actualExchanged.Code != http.StatusNoContent || len(actualExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Actual Budget gateway ticket = %d %s", actualExchanged.Code, actualExchanged.Body.String())
	}
	actualRequest := httptest.NewRequest(http.MethodGet, "https://"+actualID+".apps.homeos.test/health", nil)
	actualRequest.Host = actualID + ".apps.homeos.test"
	actualRequest.AddCookie(actualExchanged.Result().Cookies()[0])
	actualResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(actualResponse, actualRequest)
	if actualResponse.Code != http.StatusOK || !strings.Contains(actualResponse.Body.String(), `"status":"UP"`) {
		t.Fatalf("Actual Budget health route through HomeOS gateway = %d %s", actualResponse.Code, actualResponse.Body.String())
	}
	memosTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(memosTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+memosID+"/access-tickets", nil, true, "nonce-memos-real-gateway-001"))
	if memosTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Memos gateway ticket = %d %s", memosTicketResponse.Code, memosTicketResponse.Body.String())
	}
	var memosTicket appAccessTicketResponse
	if err := json.Unmarshal(memosTicketResponse.Body.Bytes(), &memosTicket); err != nil {
		t.Fatal(err)
	}
	memosExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+memosTicket.Ticket+`"}`))
	memosExchange.Host = memosID + ".apps.homeos.test"
	memosExchange.Header.Set("Origin", "https://homeos.test")
	memosExchange.Header.Set("Content-Type", "application/json")
	memosExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(memosExchanged, memosExchange)
	if memosExchanged.Code != http.StatusNoContent || len(memosExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Memos gateway ticket = %d %s", memosExchanged.Code, memosExchanged.Body.String())
	}
	memosRequest := httptest.NewRequest(http.MethodGet, "https://"+memosID+".apps.homeos.test/healthz", nil)
	memosRequest.Host = memosID + ".apps.homeos.test"
	memosRequest.AddCookie(memosExchanged.Result().Cookies()[0])
	memosResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(memosResponse, memosRequest)
	if memosResponse.Code != http.StatusOK || strings.TrimSpace(memosResponse.Body.String()) != "Service ready." {
		t.Fatalf("Memos health route through HomeOS gateway = %d %q", memosResponse.Code, memosResponse.Body.String())
	}
	uptimeKumaTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(uptimeKumaTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+uptimeKumaID+"/access-tickets", nil, true, "nonce-uptime-kuma-real-gateway-01"))
	if uptimeKumaTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Uptime Kuma gateway ticket = %d %s", uptimeKumaTicketResponse.Code, uptimeKumaTicketResponse.Body.String())
	}
	var uptimeKumaTicket appAccessTicketResponse
	if err := json.Unmarshal(uptimeKumaTicketResponse.Body.Bytes(), &uptimeKumaTicket); err != nil {
		t.Fatal(err)
	}
	uptimeKumaExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+uptimeKumaTicket.Ticket+`"}`))
	uptimeKumaExchange.Host = uptimeKumaID + ".apps.homeos.test"
	uptimeKumaExchange.Header.Set("Origin", "https://homeos.test")
	uptimeKumaExchange.Header.Set("Content-Type", "application/json")
	uptimeKumaExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(uptimeKumaExchanged, uptimeKumaExchange)
	if uptimeKumaExchanged.Code != http.StatusNoContent || len(uptimeKumaExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Uptime Kuma gateway ticket = %d %s", uptimeKumaExchanged.Code, uptimeKumaExchanged.Body.String())
	}
	uptimeKumaCookie := uptimeKumaExchanged.Result().Cookies()[0]
	uptimeKumaSetupRequest := httptest.NewRequest(http.MethodGet, "https://"+uptimeKumaID+".apps.homeos.test/setup-database-info", nil)
	uptimeKumaSetupRequest.Host = uptimeKumaID + ".apps.homeos.test"
	uptimeKumaSetupRequest.AddCookie(uptimeKumaCookie)
	uptimeKumaSetupResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(uptimeKumaSetupResponse, uptimeKumaSetupRequest)
	if uptimeKumaSetupResponse.Code != http.StatusOK || !strings.Contains(uptimeKumaSetupResponse.Body.String(), `"needSetup":true`) {
		t.Fatalf("Uptime Kuma initial database setup through HomeOS gateway = %d %s", uptimeKumaSetupResponse.Code, uptimeKumaSetupResponse.Body.String())
	}
	uptimeKumaConfigureRequest := httptest.NewRequest(http.MethodPost, "https://"+uptimeKumaID+".apps.homeos.test/setup-database", strings.NewReader(`{"dbConfig":{"type":"sqlite"}}`))
	uptimeKumaConfigureRequest.Host = uptimeKumaID + ".apps.homeos.test"
	uptimeKumaConfigureRequest.AddCookie(uptimeKumaCookie)
	uptimeKumaConfigureRequest.Header.Set("Content-Type", "application/json")
	uptimeKumaConfigureRequest.Header.Set("Origin", "https://"+uptimeKumaID+".apps.homeos.test")
	uptimeKumaConfigureResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(uptimeKumaConfigureResponse, uptimeKumaConfigureRequest)
	if uptimeKumaConfigureResponse.Code != http.StatusOK || !strings.Contains(uptimeKumaConfigureResponse.Body.String(), `"ok":true`) {
		t.Fatalf("configure disposable Uptime Kuma SQLite database through gateway = %d %s", uptimeKumaConfigureResponse.Code, uptimeKumaConfigureResponse.Body.String())
	}
	uptimeKumaReadyDeadline := time.Now().Add(30 * time.Second)
	for {
		readyRequest := httptest.NewRequest(http.MethodGet, "https://"+uptimeKumaID+".apps.homeos.test/setup-database-info", nil)
		readyRequest.Host = uptimeKumaID + ".apps.homeos.test"
		readyRequest.AddCookie(uptimeKumaCookie)
		readyResponse := httptest.NewRecorder()
		server.Handler().ServeHTTP(readyResponse, readyRequest)
		if readyResponse.Code == http.StatusOK && strings.Contains(readyResponse.Body.String(), `"needSetup":false`) {
			break
		}
		if time.Now().After(uptimeKumaReadyDeadline) {
			t.Fatalf("Uptime Kuma did not finish database initialization: %d %s", readyResponse.Code, readyResponse.Body.String())
		}
		time.Sleep(250 * time.Millisecond)
	}
	uptimeGateway := httptest.NewServer(server.Handler())
	defer uptimeGateway.Close()
	uptimeConnection, err := net.DialTimeout("tcp", strings.TrimPrefix(uptimeGateway.URL, "http://"), 5*time.Second)
	if err != nil {
		t.Fatalf("connect to HomeOS gateway for Uptime Kuma WebSocket qualification: %v", err)
	}
	defer uptimeConnection.Close()
	if err := uptimeConnection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(uptimeConnection, "GET /socket.io/?EIO=4&transport=websocket HTTP/1.1\r\nHost: %s.apps.homeos.test\r\nOrigin: https://%s.apps.homeos.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: %s=%s\r\n\r\n",
		uptimeKumaID, uptimeKumaID, uptimeKumaCookie.Name, uptimeKumaCookie.Value)
	websocketStatus, err := bufio.NewReader(uptimeConnection).ReadString('\n')
	if err != nil || !strings.Contains(websocketStatus, "101 Switching Protocols") {
		t.Fatalf("real Uptime Kuma WebSocket through authenticated HomeOS gateway = %q, err=%v", websocketStatus, err)
	}
	mealieTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(mealieTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+mealieID+"/access-tickets", nil, true, "nonce-mealie-real-gateway-0001"))
	if mealieTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Mealie gateway ticket = %d %s", mealieTicketResponse.Code, mealieTicketResponse.Body.String())
	}
	var mealieTicket appAccessTicketResponse
	if err := json.Unmarshal(mealieTicketResponse.Body.Bytes(), &mealieTicket); err != nil {
		t.Fatal(err)
	}
	mealieExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+mealieTicket.Ticket+`"}`))
	mealieExchange.Host = mealieID + ".apps.homeos.test"
	mealieExchange.Header.Set("Origin", "https://homeos.test")
	mealieExchange.Header.Set("Content-Type", "application/json")
	mealieExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(mealieExchanged, mealieExchange)
	if mealieExchanged.Code != http.StatusNoContent || len(mealieExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Mealie gateway ticket = %d %s", mealieExchanged.Code, mealieExchanged.Body.String())
	}
	mealieAboutRequest := httptest.NewRequest(http.MethodGet, "https://"+mealieID+".apps.homeos.test/api/app/about", nil)
	mealieAboutRequest.Host = mealieID + ".apps.homeos.test"
	mealieAboutRequest.AddCookie(mealieExchanged.Result().Cookies()[0])
	mealieAboutResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(mealieAboutResponse, mealieAboutRequest)
	if mealieAboutResponse.Code != http.StatusOK || !json.Valid(mealieAboutResponse.Body.Bytes()) || !strings.Contains(mealieAboutResponse.Body.String(), `"version":"v3.31.0"`) {
		t.Fatalf("real Mealie version endpoint through HomeOS gateway = %d %s", mealieAboutResponse.Code, mealieAboutResponse.Body.String())
	}
	freshRSSTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(freshRSSTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+freshRSSID+"/access-tickets", nil, true, "nonce-freshrss-real-gateway-001"))
	if freshRSSTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real FreshRSS gateway ticket = %d %s", freshRSSTicketResponse.Code, freshRSSTicketResponse.Body.String())
	}
	var freshRSSTicket appAccessTicketResponse
	if err := json.Unmarshal(freshRSSTicketResponse.Body.Bytes(), &freshRSSTicket); err != nil {
		t.Fatal(err)
	}
	freshRSSExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+freshRSSTicket.Ticket+`"}`))
	freshRSSExchange.Host = freshRSSID + ".apps.homeos.test"
	freshRSSExchange.Header.Set("Origin", "https://homeos.test")
	freshRSSExchange.Header.Set("Content-Type", "application/json")
	freshRSSExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(freshRSSExchanged, freshRSSExchange)
	if freshRSSExchanged.Code != http.StatusNoContent || len(freshRSSExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real FreshRSS gateway ticket = %d %s", freshRSSExchanged.Code, freshRSSExchanged.Body.String())
	}
	freshRSSSetupRequest := httptest.NewRequest(http.MethodGet, "https://"+freshRSSID+".apps.homeos.test/i/", nil)
	freshRSSSetupRequest.Host = freshRSSID + ".apps.homeos.test"
	freshRSSSetupRequest.AddCookie(freshRSSExchanged.Result().Cookies()[0])
	freshRSSSetupResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(freshRSSSetupResponse, freshRSSSetupRequest)
	if freshRSSSetupResponse.Code != http.StatusOK || !strings.Contains(strings.ToLower(freshRSSSetupResponse.Header().Get("Content-Type")), "text/html") {
		t.Fatalf("FreshRSS first-run setup page through HomeOS gateway = %d headers=%v body=%q", freshRSSSetupResponse.Code, freshRSSSetupResponse.Header(), freshRSSSetupResponse.Body.String()[:min(256, freshRSSSetupResponse.Body.Len())])
	}
	// Provision only disposable test data with FreshRSS's upstream CLI; no
	// HomeOS credential or first-run UI flow is added by this integration.
	const freshRSSTestUser = "homeosqa"
	freshRSSTestPassword := "disposable-" + identifier[:32]
	freshRSSTestAPIPassword := "api-disposable-" + identifier[32:]
	freshRSSContainer := freshRSSID + "-freshrss-1"
	refreshWorkerContainer := freshRSSID + "-refresh-1"
	installErr := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "33:33", freshRSSContainer,
		"php", "./cli/do-install.php", "--default-user", freshRSSTestUser, "--auth-type", "form", "--environment", "production",
		"--base-url", "https://"+freshRSSID+".apps.homeos.test", "--language", "en", "--title", "HomeOS Disposable Feed Test",
		"--api-enabled", "--db-type", "sqlite").Run()
	if installErr != nil {
		t.Fatalf("FreshRSS disposable CLI install failed: %v", installErr)
	}
	createUserErr := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "33:33", freshRSSContainer,
		"php", "./cli/create-user.php", "--user", freshRSSTestUser, "--password", freshRSSTestPassword,
		"--api-password", freshRSSTestAPIPassword, "--no-default-feeds", "--purge-after-months", "0",
		"--since-hours-posts-per-rss", "500000").Run()
	if createUserErr != nil {
		t.Fatalf("FreshRSS disposable CLI user creation failed: %v", createUserErr)
	}
	const testFeedURL = "https://www.rssboard.org/files/rss-2.0-sample.xml"
	const importOPMLPath = "/tmp/homeos-feed-import.opml"
	importOPML := `<?xml version="1.0" encoding="UTF-8"?>
<opml version="2.0"><head><title>HomeOS disposable feed import</title></head><body><outline text="HomeOS QA" title="HomeOS QA"><outline text="RSS Advisory Board sample" title="RSS Advisory Board sample" type="rss" xmlUrl="` + testFeedURL + `" htmlUrl="https://www.rssboard.org/"/></outline></body></opml>`
	writeOPML := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "-i", "--user", "33:33", freshRSSContainer,
		"sh", "-ec", "cat > "+importOPMLPath)
	writeOPML.Stdin = strings.NewReader(importOPML)
	if output, err := writeOPML.CombinedOutput(); err != nil {
		t.Fatalf("write disposable FreshRSS OPML import: %v: %s", err, output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "33:33", freshRSSContainer,
		"php", "./cli/import-for-user.php", "--user", freshRSSTestUser, "--filename", importOPMLPath).CombinedOutput(); err != nil {
		t.Fatalf("FreshRSS disposable OPML import failed: %v: %s", err, output[:min(len(output), 512)])
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "33:33", freshRSSContainer,
		"rm", "-f", importOPMLPath).CombinedOutput(); err != nil {
		t.Fatalf("remove disposable FreshRSS OPML import: %v: %s", err, output)
	}
	freshRSSGatewayRequest := func(method, path string, form url.Values, authorization string) *httptest.ResponseRecorder {
		requestURL := "https://" + freshRSSID + ".apps.homeos.test" + path
		body := strings.NewReader("")
		if form == nil {
		} else {
			body = strings.NewReader(form.Encode())
		}
		request := httptest.NewRequest(method, requestURL, body)
		request.Host = freshRSSID + ".apps.homeos.test"
		request.AddCookie(freshRSSExchanged.Result().Cookies()[0])
		if form != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			request.Header.Set("Origin", "https://"+freshRSSID+".apps.homeos.test")
		}
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		return response
	}
	loginForm := url.Values{"Email": {freshRSSTestUser}, "Passwd": {freshRSSTestAPIPassword}}
	loginResponse := freshRSSGatewayRequest(http.MethodPost, "/api/greader.php/accounts/ClientLogin", loginForm, "")
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("FreshRSS reader API login through HomeOS gateway = %d", loginResponse.Code)
	}
	var freshRSSAuth string
	for _, line := range strings.Split(loginResponse.Body.String(), "\n") {
		if strings.HasPrefix(line, "Auth=") {
			freshRSSAuth = strings.TrimPrefix(line, "Auth=")
			break
		}
	}
	if freshRSSAuth == "" {
		t.Fatalf("FreshRSS reader API login omitted its authorization token")
	}
	subscriptionsResponse := freshRSSGatewayRequest(http.MethodGet, "/api/greader.php/reader/api/0/subscription/list?output=json", nil, "GoogleLogin auth="+freshRSSAuth)
	var subscriptions struct {
		Subscriptions []struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		} `json:"subscriptions"`
	}
	if subscriptionsResponse.Code != http.StatusOK || json.Unmarshal(subscriptionsResponse.Body.Bytes(), &subscriptions) != nil {
		t.Fatalf("FreshRSS subscription listing through HomeOS gateway = %d", subscriptionsResponse.Code)
	}
	var sampleFeedID string
	for _, subscription := range subscriptions.Subscriptions {
		if subscription.URL == testFeedURL && strings.HasPrefix(subscription.ID, "feed/") {
			sampleFeedID = strings.TrimPrefix(subscription.ID, "feed/")
			break
		}
	}
	if sampleFeedID == "" {
		t.Fatalf("FreshRSS reader API did not retain the imported RSS Advisory Board sample feed")
	}
	refreshOutput, refreshErr := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "33:33", refreshWorkerContainer,
		"php", "-f", "./app/actualize_script.php").CombinedOutput()
	if refreshErr != nil {
		t.Fatalf("FreshRSS scheduled refresh script failed in its rootless worker: %v: %s", refreshErr, string(refreshOutput[:min(len(refreshOutput), 512)]))
	}
	articlesResponse := freshRSSGatewayRequest(http.MethodGet,
		"/api/greader.php/reader/api/0/stream/contents/feed/"+sampleFeedID+"?output=json&n=20", nil, "GoogleLogin auth="+freshRSSAuth)
	if articlesResponse.Code != http.StatusOK || !strings.Contains(articlesResponse.Body.String(), "Seventh Heaven! Ryan Hurls Another No Hitter") {
		t.Fatalf("FreshRSS did not retain the imported RSS Advisory Board sample article after an authenticated refresh: status=%d", articlesResponse.Code)
	}
	const freshRSSRestoreMarker = "homeos-freshrss-configured-backup-restore"
	if output, markerErr := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "33:33", freshRSSContainer,
		"sh", "-ec", "printf '%s' '"+freshRSSRestoreMarker+"' > /data/.homeos-restore-probe").CombinedOutput(); markerErr != nil {
		t.Fatalf("create disposable FreshRSS restore marker: %v: %s", markerErr, output)
	}
	freshRSSMountsOutput, mountErr := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .Mounts}}", freshRSSContainer).CombinedOutput()
	if mountErr != nil {
		t.Fatalf("inspect FreshRSS data mount: %v: %s", mountErr, freshRSSMountsOutput)
	}
	var freshRSSMounts []struct {
		Name        string `json:"Name"`
		Destination string `json:"Destination"`
	}
	if err := json.Unmarshal(freshRSSMountsOutput, &freshRSSMounts); err != nil {
		t.Fatalf("decode FreshRSS data mount %q: %v", freshRSSMountsOutput, err)
	}
	var freshRSSVolume string
	for _, mount := range freshRSSMounts {
		if mount.Destination == "/data" {
			freshRSSVolume = mount.Name
			break
		}
	}
	if freshRSSVolume == "" {
		t.Fatalf("FreshRSS has no managed /data volume: %s", freshRSSMountsOutput)
	}
	volumeOwner, ownerErr := exec.CommandContext(ctx, "/usr/bin/docker", "volume", "inspect", "--format", "{{index .Labels \"io.homeos.app-id\"}}", freshRSSVolume).CombinedOutput()
	if ownerErr != nil || strings.TrimSpace(string(volumeOwner)) != freshRSSID {
		t.Fatalf("FreshRSS /data volume owner = %q, error=%v", strings.TrimSpace(string(volumeOwner)), ownerErr)
	}
	stopFreshRSSArgs, argsErr := compose.ComposeArgs(freshRSSID, freshRSSProjectDir, "stop")
	if argsErr != nil {
		t.Fatal(argsErr)
	}
	if output, stopErr := exec.CommandContext(ctx, "/usr/bin/docker", stopFreshRSSArgs...).CombinedOutput(); stopErr != nil {
		t.Fatalf("stop FreshRSS before configured-data backup: %v: %s", stopErr, output)
	}
	if err := repository.SetAppState(ctx, freshRSSID, "stopped", ""); err != nil {
		t.Fatalf("mark FreshRSS stopped before backup: %v", err)
	}
	freshRSSBackupRoot, err := os.MkdirTemp("/dev/shm", "homeos-freshrss-backups-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(freshRSSBackupRoot); err != nil {
			t.Errorf("remove disposable FreshRSS backup output: %v", err)
		}
	})
	freshRSSBackupManager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: projectRoot, ComposePolicy: composePolicy, Plaintext: true, SigningKey: signingKey,
		TrustedKeys: map[string]ed25519.PublicKey{appbackup.SigningKeyID(publicKey): publicKey}, RequireSignedBackups: true,
		EffectiveUID: func() int { return 0 }}
	freshRSSBackupPath, backupErr := freshRSSBackupManager.Create(ctx, freshRSSID, freshRSSBackupRoot)
	if backupErr != nil {
		t.Fatalf("create signed configured FreshRSS backup: %v", backupErr)
	}
	freshRSSBackupVerification, verifyErr := appbackup.VerifyWithTrustedKeys(freshRSSBackupPath, freshRSSBackupManager.TrustedKeys)
	if verifyErr != nil || freshRSSBackupVerification.AppID != freshRSSID || freshRSSBackupVerification.Volumes != 1 || !freshRSSBackupVerification.CreatorAuthenticated {
		t.Fatalf("verify configured FreshRSS backup = %#v, error=%v", freshRSSBackupVerification, verifyErr)
	}
	dockerRoot, dockerRootErr := exec.CommandContext(ctx, "/usr/bin/docker", "info", "--format", "{{.DockerRootDir}}").CombinedOutput()
	if dockerRootErr != nil {
		t.Fatalf("inspect Docker data root for FreshRSS volume: %v: %s", dockerRootErr, dockerRoot)
	}
	freshRSSMountPoint, mountPointErr := exec.CommandContext(ctx, "/usr/bin/docker", "volume", "inspect", "--format", "{{.Mountpoint}}", freshRSSVolume).CombinedOutput()
	if mountPointErr != nil {
		t.Fatalf("inspect FreshRSS data volume mount point: %v: %s", mountPointErr, freshRSSMountPoint)
	}
	freshRSSVolumeRoot := filepath.Join(strings.TrimSpace(string(dockerRoot)), "volumes", freshRSSVolume, "_data")
	if filepath.Clean(strings.TrimSpace(string(freshRSSMountPoint))) != filepath.Clean(freshRSSVolumeRoot) {
		t.Fatalf("FreshRSS volume path is not canonical: got=%q want=%q", strings.TrimSpace(string(freshRSSMountPoint)), freshRSSVolumeRoot)
	}
	freshRSSMarkerPath := filepath.Join(freshRSSVolumeRoot, ".homeos-restore-probe")
	if err := os.Remove(freshRSSMarkerPath); err != nil {
		t.Fatalf("remove FreshRSS restore marker before restore: %v", err)
	}
	if err := freshRSSBackupManager.Restore(ctx, freshRSSBackupPath, freshRSSID); err != nil {
		t.Fatalf("restore signed configured FreshRSS backup: %v", err)
	}
	markerBytes, markerReadErr := os.ReadFile(freshRSSMarkerPath)
	if markerReadErr != nil || string(markerBytes) != freshRSSRestoreMarker {
		t.Fatalf("FreshRSS configured-data restore marker = %q, error=%v", markerBytes, markerReadErr)
	}
	if _, err := runtime.Start(ctx, freshRSSManifest); err != nil {
		t.Fatalf("restart FreshRSS after configured-data restore: %v", err)
	}
	readinessDeadline := time.Now().Add(2 * time.Minute)
	healthRequired := map[string]bool{"freshrss": true, "refresh": true}
	for {
		status, statusErr := runtime.Status(ctx, freshRSSManifest)
		if statusErr != nil {
			t.Fatalf("read restored FreshRSS service status: %v", statusErr)
		}
		ready, readyErr := compose.AllServicesReady(status, manifest.SortedServiceNames(freshRSSManifest), healthRequired)
		if readyErr != nil {
			t.Fatalf("restored FreshRSS services failed health checks: %v", readyErr)
		}
		if ready {
			break
		}
		if time.Now().After(readinessDeadline) {
			t.Fatalf("restored FreshRSS services did not become healthy: %s", status)
		}
		time.Sleep(time.Second)
	}
	if err := repository.SetAppState(ctx, freshRSSID, "running", ""); err != nil {
		t.Fatalf("mark restored FreshRSS app running: %v", err)
	}
	restoredArticles := freshRSSGatewayRequest(http.MethodGet,
		"/api/greader.php/reader/api/0/stream/contents/feed/"+sampleFeedID+"?output=json&n=20", nil, "GoogleLogin auth="+freshRSSAuth)
	if restoredArticles.Code != http.StatusOK || !strings.Contains(restoredArticles.Body.String(), "Seventh Heaven! Ryan Hurls Another No Hitter") {
		t.Fatalf("FreshRSS account and feed articles did not survive signed backup/restore: status=%d", restoredArticles.Code)
	}
	navidromeTicketResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(navidromeTicketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/apps/"+navidromeID+"/access-tickets", nil, true, "nonce-navidrome-real-gateway-001"))
	if navidromeTicketResponse.Code != http.StatusCreated {
		t.Fatalf("issue real Navidrome gateway ticket = %d %s", navidromeTicketResponse.Code, navidromeTicketResponse.Body.String())
	}
	var navidromeTicket appAccessTicketResponse
	if err := json.Unmarshal(navidromeTicketResponse.Body.Bytes(), &navidromeTicket); err != nil {
		t.Fatal(err)
	}
	navidromeExchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+navidromeTicket.Ticket+`"}`))
	navidromeExchange.Host = navidromeID + ".apps.homeos.test"
	navidromeExchange.Header.Set("Origin", "https://homeos.test")
	navidromeExchange.Header.Set("Content-Type", "application/json")
	navidromeExchanged := httptest.NewRecorder()
	server.Handler().ServeHTTP(navidromeExchanged, navidromeExchange)
	if navidromeExchanged.Code != http.StatusNoContent || len(navidromeExchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange real Navidrome gateway ticket = %d %s", navidromeExchanged.Code, navidromeExchanged.Body.String())
	}
	navidromePing := httptest.NewRequest(http.MethodGet, "https://"+navidromeID+".apps.homeos.test/ping", nil)
	navidromePing.Host = navidromeID + ".apps.homeos.test"
	navidromePing.AddCookie(navidromeExchanged.Result().Cookies()[0])
	navidromePingResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(navidromePingResponse, navidromePing)
	if navidromePingResponse.Code != http.StatusOK {
		t.Fatalf("Navidrome ping through HomeOS gateway = %d %s", navidromePingResponse.Code, navidromePingResponse.Body.String())
	}
	if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
		t.Fatal(err)
	}
	requestAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+appID+".apps.homeos.test/api/resources?path=%2F&source=Home%20Files", nil)
	requestAfterRevocation.Host = appID + ".apps.homeos.test"
	requestAfterRevocation.AddCookie(appCookie)
	denied := httptest.NewRecorder()
	server.Handler().ServeHTTP(denied, requestAfterRevocation)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "app_access_revoked") {
		t.Fatalf("real candidate request after revocation = %d %s", denied.Code, denied.Body.String())
	}
	jellyfinAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+jellyfinID+".apps.homeos.test/System/Info/Public", nil)
	jellyfinAfterRevocation.Host = jellyfinID + ".apps.homeos.test"
	jellyfinAfterRevocation.AddCookie(jellyfinExchanged.Result().Cookies()[0])
	jellyfinDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(jellyfinDenied, jellyfinAfterRevocation)
	if jellyfinDenied.Code != http.StatusForbidden || !strings.Contains(jellyfinDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("real Jellyfin request after device revocation = %d %s", jellyfinDenied.Code, jellyfinDenied.Body.String())
	}
	homeboxAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+homeboxID+".apps.homeos.test/api/v1/status", nil)
	homeboxAfterRevocation.Host = homeboxID + ".apps.homeos.test"
	homeboxAfterRevocation.AddCookie(homeboxExchanged.Result().Cookies()[0])
	homeboxDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(homeboxDenied, homeboxAfterRevocation)
	if homeboxDenied.Code != http.StatusForbidden || !strings.Contains(homeboxDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("real Homebox request after device revocation = %d %s", homeboxDenied.Code, homeboxDenied.Body.String())
	}
	actualAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+actualID+".apps.homeos.test/health", nil)
	actualAfterRevocation.Host = actualID + ".apps.homeos.test"
	actualAfterRevocation.AddCookie(actualExchanged.Result().Cookies()[0])
	actualDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(actualDenied, actualAfterRevocation)
	if actualDenied.Code != http.StatusForbidden || !strings.Contains(actualDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("Actual Budget request after device revocation = %d %s", actualDenied.Code, actualDenied.Body.String())
	}
	memosAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+memosID+".apps.homeos.test/healthz", nil)
	memosAfterRevocation.Host = memosID + ".apps.homeos.test"
	memosAfterRevocation.AddCookie(memosExchanged.Result().Cookies()[0])
	memosDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(memosDenied, memosAfterRevocation)
	if memosDenied.Code != http.StatusForbidden || !strings.Contains(memosDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("Memos request after device revocation = %d %s", memosDenied.Code, memosDenied.Body.String())
	}
	uptimeKumaAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+uptimeKumaID+".apps.homeos.test/setup-database-info", nil)
	uptimeKumaAfterRevocation.Host = uptimeKumaID + ".apps.homeos.test"
	uptimeKumaAfterRevocation.AddCookie(uptimeKumaCookie)
	uptimeKumaDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(uptimeKumaDenied, uptimeKumaAfterRevocation)
	if uptimeKumaDenied.Code != http.StatusForbidden || !strings.Contains(uptimeKumaDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("Uptime Kuma request after device revocation = %d %s", uptimeKumaDenied.Code, uptimeKumaDenied.Body.String())
	}
	mealieAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+mealieID+".apps.homeos.test/api/app/about", nil)
	mealieAfterRevocation.Host = mealieID + ".apps.homeos.test"
	mealieAfterRevocation.AddCookie(mealieExchanged.Result().Cookies()[0])
	mealieDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(mealieDenied, mealieAfterRevocation)
	if mealieDenied.Code != http.StatusForbidden || !strings.Contains(mealieDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("Mealie request after device revocation = %d %s", mealieDenied.Code, mealieDenied.Body.String())
	}
	freshRSSAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+freshRSSID+".apps.homeos.test/i/", nil)
	freshRSSAfterRevocation.Host = freshRSSID + ".apps.homeos.test"
	freshRSSAfterRevocation.AddCookie(freshRSSExchanged.Result().Cookies()[0])
	freshRSSDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(freshRSSDenied, freshRSSAfterRevocation)
	if freshRSSDenied.Code != http.StatusForbidden || !strings.Contains(freshRSSDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("FreshRSS request after device revocation = %d %s", freshRSSDenied.Code, freshRSSDenied.Body.String())
	}
	navidromeAfterRevocation := httptest.NewRequest(http.MethodGet, "https://"+navidromeID+".apps.homeos.test/ping", nil)
	navidromeAfterRevocation.Host = navidromeID + ".apps.homeos.test"
	navidromeAfterRevocation.AddCookie(navidromeExchanged.Result().Cookies()[0])
	navidromeDenied := httptest.NewRecorder()
	server.Handler().ServeHTTP(navidromeDenied, navidromeAfterRevocation)
	if navidromeDenied.Code != http.StatusForbidden || !strings.Contains(navidromeDenied.Body.String(), "app_access_revoked") {
		t.Fatalf("Navidrome request after device revocation = %d %s", navidromeDenied.Code, navidromeDenied.Body.String())
	}
}

type disposableComposePlanHost struct {
	runner compose.Runner
	logf   func(string, ...any)
}

func (h disposableComposePlanHost) Call(ctx context.Context, operation hostrpc.Operation, app *manifest.Manifest, requestID string) (hostrpc.Response, error) {
	if app == nil {
		return hostrpc.Response{}, errors.New("disposable app runtime operation requires a manifest")
	}
	var output []byte
	var err error
	switch operation {
	case hostrpc.InstallApp:
		output, err = h.runner.Install(ctx, *app)
	case hostrpc.ReadAppStatus:
		output, err = h.runner.Status(ctx, *app)
	case hostrpc.CleanupApp:
		output, err = h.runner.Remove(ctx, *app)
	default:
		return hostrpc.Response{}, errors.New("unsupported disposable app runtime operation")
	}
	if h.logf != nil {
		if err != nil {
			h.logf("disposable runtime %s %s: %v", operation, app.AppID, err)
		} else if operation == hostrpc.ReadAppStatus {
			healthRequired := make(map[string]bool, len(app.Services))
			for _, service := range app.Services {
				healthRequired[service.Name] = service.HealthCheck != nil
			}
			ready, parseErr := compose.AllServicesReady(output, manifest.SortedServiceNames(*app), healthRequired)
			h.logf("disposable runtime status %s: ready=%v parse_error=%v", app.AppID, ready, parseErr)
		} else {
			h.logf("disposable runtime %s %s completed", operation, app.AppID)
		}
	}
	if err != nil {
		return hostrpc.Response{}, err
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: output}, nil
}

type realDockerEndpointHost struct {
	manager appbackup.Manager
	output  []byte
}

func (h realDockerEndpointHost) Call(ctx context.Context, operation hostrpc.Operation, app *manifest.Manifest, requestID string) (hostrpc.Response, error) {
	output := h.output
	if operation == hostrpc.ResolveAppWebEndpoint && app != nil {
		address, err := h.manager.ResolveWebEndpoint(ctx, *app)
		if err != nil {
			return hostrpc.Response{}, err
		}
		digest, err := app.Digest()
		if err != nil {
			return hostrpc.Response{}, err
		}
		port, ok := app.WebPort()
		if !ok {
			return hostrpc.Response{}, errors.New("app has no web port")
		}
		output, err = json.Marshal(hostrpc.AppWebEndpoint{AppID: app.AppID, ManifestDigest: digest, Address: address, Port: port})
		if err != nil {
			return hostrpc.Response{}, err
		}
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, RequestID: requestID, OK: true, Output: output}, nil
}
