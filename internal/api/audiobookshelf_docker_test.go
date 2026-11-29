//go:build linux

package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/catalog"
	"homeos/internal/jobs"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
)

// TestAudiobookshelfSignedCatalogInstallAndGatewayDisposableDocker exercises
// the pinned candidate through the real HomeOS signed-catalog install-plan and
// authenticated gateway paths. It uses only disposable Docker resources.
func TestAudiobookshelfSignedCatalogInstallAndGatewayDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_AUDIOBOOKSHELF") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_AUDIOBOOKSHELF=1 to qualify Audiobookshelf through HomeOS and disposable Docker")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Audiobookshelf qualification requires root")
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

	// App IDs intentionally match the fixed source and candidate contracts.
	// Do not touch these names if anything already exists in Docker.
	projectIDs := []string{"syncthing-files", "audiobookshelf"}
	if err := ensureAudiobookshelfDockerNamespaceEmpty(ctx, projectIDs); err != nil {
		t.Skipf("refusing to reuse pre-existing Audiobookshelf test namespace: %v", err)
	}

	workRoot, err := os.MkdirTemp("/root", "homeos-audiobookshelf-qual-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0700); err != nil {
		t.Fatal(err)
	}
	projectRoot := filepath.Join(workRoot, "projects")
	composePolicy := compose.Policy{HostArchitecture: "amd64"}

	sourceBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "syncthing-files.json"))
	if err != nil {
		t.Fatal(err)
	}
	sourceManifest, err := manifest.Parse(sourceBytes)
	if err != nil {
		t.Fatalf("parse Syncthing source manifest: %v", err)
	}
	// Keep the dependency closure isolated from LAN and public networks for this
	// qualification. The candidate's source ID, exact export, and volume remain
	// unchanged, so the signed closure still exercises the real shared-volume rule.
	sourceManifest.Services[0].Networks = []string{"app"}
	sourceManifest.Services[0].Ports = nil
	if err := sourceManifest.Validate(); err != nil {
		t.Fatalf("validate isolated Syncthing source: %v", err)
	}
	audiobookshelfBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "audiobookshelf.json"))
	if err != nil {
		t.Fatal(err)
	}
	audiobookshelfManifest, err := manifest.Parse(audiobookshelfBytes)
	if err != nil {
		t.Fatalf("parse Audiobookshelf candidate manifest: %v", err)
	}
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{sourceManifest, audiobookshelfManifest}); err != nil {
		t.Fatalf("validate signed source and Audiobookshelf dependency closure: %v", err)
	}
	sourceProjectDir, err := compose.WriteProject(projectRoot, sourceManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	audiobookshelfProjectDir, err := compose.WriteProject(projectRoot, audiobookshelfManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanupCancel()
		for _, candidate := range []struct{ id, dir string }{{"audiobookshelf", audiobookshelfProjectDir}, {"syncthing-files", sourceProjectDir}} {
			args, composeErr := compose.ComposeArgs(candidate.id, candidate.dir, "down")
			if composeErr == nil {
				args = append(args, "--volumes", "--remove-orphans")
				_ = exec.CommandContext(cleanupCtx, "/usr/bin/docker", args...).Run()
			}
		}
		if filepath.Clean(workRoot) != "/root" && strings.HasPrefix(filepath.Clean(workRoot), "/root/homeos-audiobookshelf-qual-") {
			_ = os.RemoveAll(workRoot)
		}
	}
	t.Cleanup(cleanup)

	server, repository, privateKey, codec := newTestServer(t, "owner")
	defer repository.Close()
	defer server.Close()
	server.config.AppDomain = "apps.homeos.test"
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageManifests := []manifest.Manifest{sourceManifest, audiobookshelfManifest}
	entries := make([]catalog.IndexEntry, 0, len(packageManifests))
	packageBytesByApp := make(map[string][]byte, len(packageManifests))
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
		if candidate.AppID == "audiobookshelf" {
			entry.Dependencies = []catalog.IndexDependency{{AppID: "syncthing-files", Version: sourceManifest.Version}}
		}
		entries = append(entries, entry)
	}
	indexBytes, err := catalog.SignIndex(entries, "homeos-disposable", 1, signingKey, now, now.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(workRoot, "bundle")
	packageDir := filepath.Join(bundleDir, "packages")
	if err := os.MkdirAll(packageDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "index.json"), indexBytes, 0600); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		packageHash := strings.TrimPrefix(entry.PackageDigest, "sha256:")
		if err := os.WriteFile(filepath.Join(packageDir, packageHash+".hospkg"), packageBytesByApp[entry.AppID], 0600); err != nil {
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
		t.Fatalf("import throwaway-signed Audiobookshelf closure: %v", err)
	}
	server.catalog = verifier
	server.catalogIndexes = map[string]catalog.VerifiedIndex{"homeos-disposable": imported.Index}
	server.config.CatalogCacheDir = cacheDir
	server.config.ResourceBudget = manifest.Resources{MaxMemoryMiB: 4096, MaxDiskMiB: 65536, CPUCores: 8}
	runtime := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Policy: composePolicy, Executor: compose.ExecRunner{}}
	planWorker := jobs.InstallPlanExecutor{Store: repository, Host: disposableComposePlanHost{runner: runtime, logf: t.Logf}, CacheDirectory: cacheDir, TrustedCatalogKeys: trustedKeys, HealthPollInterval: time.Second}
	planEngine, err := jobs.NewInstallPlanEngine(repository, planWorker, 2)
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
	planBody := []byte(`{"sourceId":"homeos-disposable","indexDigest":"` + imported.IndexDigest + `","roots":[{"appId":"audiobookshelf","version":"` + audiobookshelfManifest.Version + `"}]}`)
	planRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/catalog/install-plans", planBody, true, "nonce-audiobookshelf-install-001", strings.Repeat("a", 24))
	planResult := httptest.NewRecorder()
	handler.ServeHTTP(planResult, planRequest)
	if planResult.Code != http.StatusAccepted {
		t.Fatalf("create signed Audiobookshelf install plan: %d %s", planResult.Code, planResult.Body.String())
	}
	var planEnvelope struct {
		Plan struct {
			ID string `json:"planId"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(planResult.Body.Bytes(), &planEnvelope); err != nil || planEnvelope.Plan.ID == "" {
		t.Fatalf("decode install plan %s (error %v)", planResult.Body.String(), err)
	}
	planDeadline := time.Now().Add(5 * time.Minute)
	for {
		plan, getErr := repository.GetInstallPlan(ctx, planEnvelope.Plan.ID)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if plan.State == "succeeded" {
			break
		}
		if plan.State == "failed" || plan.State == "rolled-back" || plan.State == "needs-reconciliation" {
			steps, stepsErr := repository.ListInstallPlanSteps(ctx, plan.ID)
			t.Fatalf("Audiobookshelf install plan ended %q: %s (steps=%#v, error=%v)", plan.State, plan.Error, steps, stepsErr)
		}
		if time.Now().After(planDeadline) {
			t.Fatalf("Audiobookshelf install plan timed out in state %q", plan.State)
		}
		time.Sleep(250 * time.Millisecond)
	}
	for _, appID := range projectIDs {
		installed, getErr := repository.GetApp(ctx, appID)
		if getErr != nil || installed.State != "running" {
			t.Fatalf("dependency app %s state = %#v, error=%v", appID, installed, getErr)
		}
	}
	installed, err := repository.GetApp(ctx, "audiobookshelf")
	if err != nil || installed.State != "running" {
		t.Fatalf("Audiobookshelf installed state = %#v, error=%v", installed, err)
	}

	const marker = "homeos-audiobookshelf-read-only-probe"
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", "homeos_syncthing-files_data:/data", "--entrypoint", "/bin/sh", sourceManifest.Services[0].Image, "-ec", "mkdir -p /data/Sync && printf '%s' '"+marker+"' > /data/Sync/homeos-audiobookshelf-probe.txt && chown 1000:1000 /data/Sync/homeos-audiobookshelf-probe.txt").CombinedOutput(); err != nil {
		t.Fatalf("seed disposable source volume with audiobook marker: %v: %s", err, output)
	}
	audiobookshelfContainer := "audiobookshelf-audiobookshelf-1"
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", audiobookshelfContainer, "cat", "/data/library/homeos-audiobookshelf-probe.txt").CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != marker {
		t.Fatalf("Audiobookshelf did not read the shared Sync marker: %v: %s", err, output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", audiobookshelfContainer, "sh", "-ec", "printf forbidden > /data/library/homeos-audiobookshelf-write-probe.txt").CombinedOutput(); err == nil {
		t.Fatalf("Audiobookshelf unexpectedly wrote to the read-only library: %s", output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "syncthing-files-syncthing-1", "test", "!", "-e", "/var/syncthing/Sync/homeos-audiobookshelf-write-probe.txt").CombinedOutput(); err != nil {
		t.Fatalf("Audiobookshelf write probe changed source media: %v: %s", err, output)
	}
	serverRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.PortBindings}}", audiobookshelfContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(serverRuntime)) != "healthy|1000:1000|true|null|{}" {
		t.Fatalf("Audiobookshelf runtime restrictions/health = %q, error=%v", strings.TrimSpace(string(serverRuntime)), err)
	}
	initRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.PortBindings}}", "audiobookshelf-storage-init-1").CombinedOutput()
	if err != nil || strings.TrimSpace(string(initRuntime)) != "healthy|0:0|true|[\"CAP_CHOWN\"]|{}" {
		t.Fatalf("Audiobookshelf setup helper restrictions/health = %q, error=%v", strings.TrimSpace(string(initRuntime)), err)
	}
	stats, err := exec.CommandContext(ctx, "/usr/bin/docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}", audiobookshelfContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(stats)) == "" {
		t.Fatalf("sample Audiobookshelf container resources: %v: %s", err, stats)
	}
	t.Logf("Audiobookshelf disposable resource sample: %s", strings.TrimSpace(string(stats)))
	for _, appID := range []string{"syncthing-files", "audiobookshelf"} {
		bindings, inspectErr := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", appID+"-syncthing-1").CombinedOutput()
		if appID == "audiobookshelf" {
			bindings, inspectErr = exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", audiobookshelfContainer).CombinedOutput()
		}
		if inspectErr != nil || strings.TrimSpace(string(bindings)) != "{}" {
			t.Fatalf("app %s unexpectedly published a host port: %q, error=%v", appID, strings.TrimSpace(string(bindings)), inspectErr)
		}
	}

	manager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker", ProjectRoot: projectRoot}
	server.host = realDockerEndpointHost{manager: manager, output: []byte(`[
          {"Service":"storage-init","State":"running","Health":"healthy"},
          {"Service":"audiobookshelf","State":"running","Health":"healthy"}
		]`)}
	ticketResponse := httptest.NewRecorder()
	handler.ServeHTTP(ticketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/audiobookshelf/access-tickets", nil, true, "nonce-audiobookshelf-gateway-01"))
	if ticketResponse.Code != http.StatusCreated {
		t.Fatalf("issue Audiobookshelf gateway ticket: %d %s", ticketResponse.Code, ticketResponse.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(ticketResponse.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+ticket.Ticket+`"}`))
	exchange.Host = "audiobookshelf.apps.homeos.test"
	exchange.Header.Set("Origin", "https://homeos.test")
	exchange.Header.Set("Content-Type", "application/json")
	exchanged := httptest.NewRecorder()
	handler.ServeHTTP(exchanged, exchange)
	if exchanged.Code != http.StatusNoContent || len(exchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange Audiobookshelf gateway ticket: %d %s", exchanged.Code, exchanged.Body.String())
	}
	ping := httptest.NewRequest(http.MethodGet, "https://audiobookshelf.apps.homeos.test/ping", nil)
	ping.Host = "audiobookshelf.apps.homeos.test"
	ping.AddCookie(exchanged.Result().Cookies()[0])
	pingResponse := httptest.NewRecorder()
	handler.ServeHTTP(pingResponse, ping)
	if pingResponse.Code != http.StatusOK {
		t.Fatalf("Audiobookshelf /ping through HomeOS gateway: %d %s", pingResponse.Code, pingResponse.Body.String())
	}
	if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	revokedRequest := httptest.NewRequest(http.MethodGet, "https://audiobookshelf.apps.homeos.test/ping", nil)
	revokedRequest.Host = "audiobookshelf.apps.homeos.test"
	revokedRequest.AddCookie(exchanged.Result().Cookies()[0])
	handler.ServeHTTP(denied, revokedRequest)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "app_access_revoked") {
		t.Fatalf("Audiobookshelf gateway request after device revocation: %d %s", denied.Code, denied.Body.String())
	}
	if _, err := runtime.Remove(ctx, audiobookshelfManifest); err != nil {
		t.Fatalf("remove Audiobookshelf with its keep-data policy: %v", err)
	}
	for _, volume := range []string{"homeos_audiobookshelf_config", "homeos_audiobookshelf_metadata"} {
		if output, inspectErr := exec.CommandContext(ctx, "/usr/bin/docker", "volume", "inspect", volume).CombinedOutput(); inspectErr != nil {
			t.Fatalf("Audiobookshelf removal did not preserve managed volume %s: %v: %s", volume, inspectErr, output)
		}
	}
}

func ensureAudiobookshelfDockerNamespaceEmpty(ctx context.Context, appIDs []string) error {
	for _, resource := range []struct {
		kind string
		args []string
	}{
		{kind: "containers", args: []string{"ps", "-a", "--format", "{{.Names}}"}},
		{kind: "volumes", args: []string{"volume", "ls", "--format", "{{.Name}}"}},
		{kind: "networks", args: []string{"network", "ls", "--format", "{{.Name}}"}},
	} {
		output, err := exec.CommandContext(ctx, "/usr/bin/docker", resource.args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("inspect Docker %s: %w: %s", resource.kind, err, output)
		}
		for _, line := range strings.Split(string(output), "\n") {
			name := strings.TrimSpace(line)
			for _, appID := range appIDs {
				prefix := appID + "-"
				if resource.kind != "containers" {
					prefix = "homeos_" + appID + "_"
				}
				if strings.HasPrefix(name, prefix) {
					return fmt.Errorf("%s resource %s already exists", resource.kind, name)
				}
			}
		}
	}
	return nil
}
