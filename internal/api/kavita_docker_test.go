//go:build linux

package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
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
	"homeos/internal/jobs"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
)

// TestKavitaSignedCatalogInstallAndGatewayDisposableDocker exercises
// the pinned candidate through the real HomeOS signed-catalog install-plan and
// authenticated gateway paths. It uses only disposable Docker resources.
func TestKavitaSignedCatalogInstallAndGatewayDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_KAVITA") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_KAVITA=1 to qualify Kavita through HomeOS and disposable Docker")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Kavita qualification requires root")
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
	projectIDs := []string{"syncthing-files", "kavita"}
	if err := ensureKavitaDockerNamespaceEmpty(ctx, projectIDs); err != nil {
		t.Skipf("refusing to reuse pre-existing Kavita test namespace: %v", err)
	}

	workRoot, err := os.MkdirTemp("/root", "homeos-kavita-qual-")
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
	kavitaBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "kavita.json"))
	if err != nil {
		t.Fatal(err)
	}
	kavitaManifest, err := manifest.Parse(kavitaBytes)
	if err != nil {
		t.Fatalf("parse Kavita candidate manifest: %v", err)
	}
	if err := manifest.ValidateVolumeShareClosure([]manifest.Manifest{sourceManifest, kavitaManifest}); err != nil {
		t.Fatalf("validate signed source and Kavita dependency closure: %v", err)
	}
	sourceProjectDir, err := compose.WriteProject(projectRoot, sourceManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	kavitaProjectDir, err := compose.WriteProject(projectRoot, kavitaManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanupCancel()
		for _, candidate := range []struct{ id, dir string }{{"kavita", kavitaProjectDir}, {"syncthing-files", sourceProjectDir}} {
			args, composeErr := compose.ComposeArgs(candidate.id, candidate.dir, "down")
			if composeErr == nil {
				args = append(args, "--volumes", "--remove-orphans")
				_ = exec.CommandContext(cleanupCtx, "/usr/bin/docker", args...).Run()
			}
		}
		if filepath.Clean(workRoot) != "/root" && strings.HasPrefix(filepath.Clean(workRoot), "/root/homeos-kavita-qual-") {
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
	packageManifests := []manifest.Manifest{sourceManifest, kavitaManifest}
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
		if candidate.AppID == "kavita" {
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
		t.Fatalf("import throwaway-signed Kavita closure: %v", err)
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
	planBody := []byte(`{"sourceId":"homeos-disposable","indexDigest":"` + imported.IndexDigest + `","roots":[{"appId":"kavita","version":"` + kavitaManifest.Version + `"}]}`)
	planRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/catalog/install-plans", planBody, true, "nonce-kavita-install-001", strings.Repeat("a", 24))
	planResult := httptest.NewRecorder()
	handler.ServeHTTP(planResult, planRequest)
	if planResult.Code != http.StatusAccepted {
		t.Fatalf("create signed Kavita install plan: %d %s", planResult.Code, planResult.Body.String())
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
			t.Fatalf("Kavita install plan ended %q: %s (steps=%#v, error=%v)", plan.State, plan.Error, steps, stepsErr)
		}
		if time.Now().After(planDeadline) {
			t.Fatalf("Kavita install plan timed out in state %q", plan.State)
		}
		time.Sleep(250 * time.Millisecond)
	}
	for _, appID := range projectIDs {
		installed, getErr := repository.GetApp(ctx, appID)
		if getErr != nil || installed.State != "running" {
			t.Fatalf("dependency app %s state = %#v, error=%v", appID, installed, getErr)
		}
	}
	installed, err := repository.GetApp(ctx, "kavita")
	if err != nil || installed.State != "running" {
		t.Fatalf("Kavita installed state = %#v, error=%v", installed, err)
	}
	manager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker", ProjectRoot: projectRoot}

	const marker = "homeos-kavita-read-only-probe"
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", "homeos_syncthing-files_data:/data", "--entrypoint", "/bin/sh", sourceManifest.Services[0].Image, "-ec", "mkdir -p /data/Sync && printf '%s' '"+marker+"' > /data/Sync/homeos-kavita-probe.txt && chown 1000:1000 /data/Sync/homeos-kavita-probe.txt").CombinedOutput(); err != nil {
		t.Fatalf("seed disposable source volume with audiobook marker: %v: %s", err, output)
	}
	kavitaContainer := "kavita-kavita-1"
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", kavitaContainer, "cat", "/library/homeos-kavita-probe.txt").CombinedOutput(); err != nil || strings.TrimSpace(string(output)) != marker {
		t.Fatalf("Kavita did not read the shared Sync marker: %v: %s", err, output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", kavitaContainer, "sh", "-ec", "printf forbidden > /library/homeos-kavita-write-probe.txt").CombinedOutput(); err == nil {
		t.Fatalf("Kavita unexpectedly wrote to the read-only library: %s", output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "syncthing-files-syncthing-1", "test", "!", "-e", "/var/syncthing/Sync/homeos-kavita-write-probe.txt").CombinedOutput(); err != nil {
		t.Fatalf("Kavita write probe changed source media: %v: %s", err, output)
	}
	// Exercise a real library scan against generated disposable media. The
	// first account and library live only in the randomized test volume and are
	// removed by cleanup; no household media or credentials are involved.
	chapterPath := filepath.Join(workRoot, "synthetic-chapter.cbz")
	if err := writeSyntheticKavitaChapter(chapterPath); err != nil {
		t.Fatalf("write synthetic Kavita chapter: %v", err)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", "homeos_syncthing-files_data:/data", "-v", workRoot+":/input:ro", "--entrypoint", "/bin/sh", sourceManifest.Services[0].Image, "-ec", "mkdir -p '/data/Sync/HomeOS Synthetic/Synthetic Series' && cp /input/synthetic-chapter.cbz '/data/Sync/HomeOS Synthetic/Synthetic Series/01 Synthetic Chapter.cbz' && chown -R 1000:1000 '/data/Sync/HomeOS Synthetic'").CombinedOutput(); err != nil {
		t.Fatalf("seed synthetic CBZ in disposable shared volume: %v: %s", err, output)
	}
	kavitaAddress, err := manager.ResolveWebEndpoint(ctx, kavitaManifest)
	if err != nil {
		t.Fatalf("resolve disposable Kavita endpoint for its API: %v", err)
	}
	kavitaAPI := "http://" + kavitaAddress + ":5000"
	configFS, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "1000:1000", kavitaContainer, "sh", "-ec", "test \"$TMPDIR\" = /tmp/kavita-tmp && test -s /tmp/config/appsettings.json && test -w /tmp/kavita-tmp && id && stat -c '%u:%g %a %n' /kavita/config /kavita/config/kavita.db && : > /tmp/kavita-tmp/.homeos-write-probe && rm /tmp/kavita-tmp/.homeos-write-probe").CombinedOutput()
	if err != nil {
		t.Fatalf("Kavita UID cannot write in its managed config volume: %v: %s", err, configFS)
	}
	t.Logf("Kavita config-volume write probe: %s", strings.TrimSpace(string(configFS)))
	qaUsername := "homeosqa" + fmt.Sprintf("%x", time.Now().UnixNano())
	qaPasswordBytes := make([]byte, 24)
	if _, err := rand.Read(qaPasswordBytes); err != nil {
		t.Fatal(err)
	}
	qaPassword := "Aa1!" + hex.EncodeToString(qaPasswordBytes)
	var account struct {
		Token string `json:"token"`
	}
	if status, body, requestErr := kavitaTestAPI(ctx, http.MethodPost, kavitaAPI+"/api/Account/register", "", map[string]any{"username": qaUsername, "password": qaPassword}); requestErr != nil || status != http.StatusOK {
		logs, _ := exec.CommandContext(ctx, "/usr/bin/docker", "logs", "--tail", "80", kavitaContainer).CombinedOutput()
		t.Fatalf("register disposable Kavita owner: status=%d error=%v response=%q container_logs=%q", status, requestErr, body, logs)
	} else if err := json.Unmarshal(body, &account); err != nil || account.Token == "" {
		t.Fatalf("decode disposable Kavita owner token: %v", err)
	}
	libraryBody := map[string]any{
		"id": 0, "name": "HomeOS Synthetic Qualification", "type": 1,
		"folders": []string{"/library/HomeOS Synthetic"}, "folderWatching": false,
		"includeInDashboard": true, "includeInSearch": true, "manageCollections": false,
		"manageReadingLists": false, "allowScrobbling": false, "allowMetadataMatching": false,
		"enableMetadata": false, "removePrefixForSortName": false,
		"inheritWebLinksFromFirstChapter": false, "metadataProvider": 4,
		"fileGroupTypes": []int{1}, "excludePatterns": []string{},
	}
	var library struct {
		ID int `json:"id"`
	}
	if status, body, requestErr := kavitaTestAPI(ctx, http.MethodPost, kavitaAPI+"/api/Library/create", account.Token, libraryBody); requestErr != nil || status != http.StatusOK {
		t.Fatalf("create disposable Kavita library: status=%d error=%v response=%q", status, requestErr, body)
	} else if err := json.Unmarshal(body, &library); err != nil || library.ID <= 0 {
		t.Fatalf("decode disposable Kavita library: %v", err)
	}
	scanURL := kavitaAPI + "/api/Library/scan?libraryId=" + url.QueryEscape(fmt.Sprint(library.ID)) + "&force=true"
	if status, body, requestErr := kavitaTestAPI(ctx, http.MethodPost, scanURL, account.Token, nil); requestErr != nil || status != http.StatusOK {
		t.Fatalf("start disposable Kavita library scan: status=%d error=%v response=%q", status, requestErr, body)
	}
	seriesURL := kavitaAPI + "/api/Series/all-v2?PageNumber=1&PageSize=25"
	scanDeadline := time.Now().Add(90 * time.Second)
	var foundSeries bool
	var lastSeriesResponse string
	for time.Now().Before(scanDeadline) {
		status, body, requestErr := kavitaTestAPI(ctx, http.MethodPost, seriesURL, account.Token, map[string]any{"statements": []any{}})
		if requestErr != nil {
			t.Fatalf("query disposable Kavita library: %v", requestErr)
		}
		if status == http.StatusOK {
			lastSeriesResponse = string(body)
			var series []struct {
				Pages       int    `json:"pages"`
				LibraryID   int    `json:"libraryId"`
				LibraryName string `json:"libraryName"`
				FolderPath  string `json:"folderPath"`
			}
			if err := json.Unmarshal(body, &series); err != nil {
				t.Fatalf("decode Kavita series response: %v", err)
			}
			for _, item := range series {
				if item.LibraryID == library.ID && item.LibraryName == "HomeOS Synthetic Qualification" && strings.Contains(item.FolderPath, "/Synthetic Series") && item.Pages > 0 {
					foundSeries = true
					break
				}
			}
			if foundSeries {
				break
			}
		} else if lastSeriesResponse == "" {
			lastSeriesResponse = fmt.Sprintf("status=%d response=%q", status, body)
		}
		time.Sleep(time.Second)
	}
	if !foundSeries {
		logs, _ := exec.CommandContext(ctx, "/usr/bin/docker", "logs", "--tail", "100", kavitaContainer).CombinedOutput()
		t.Fatalf("Kavita did not index the synthetic CBZ chapter within 90 seconds (last series response %q); scanner logs: %q", lastSeriesResponse, logs)
	}
	serverRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}|{{json .HostConfig.PortBindings}}", kavitaContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(serverRuntime)) != "healthy|1000:1000|true|null|[\"ALL\"]|[\"no-new-privileges:true\"]|{}" {
		t.Fatalf("Kavita runtime restrictions/health = %q, error=%v", strings.TrimSpace(string(serverRuntime)), err)
	}
	appNetwork, err := exec.CommandContext(ctx, "/usr/bin/docker", "network", "inspect", "--format", "{{.Name}}|{{.Internal}}", "homeos_kavita_app").CombinedOutput()
	if err != nil || strings.TrimSpace(string(appNetwork)) != "homeos_kavita_app|true" {
		t.Fatalf("Kavita app network is not internal: %q, error=%v", strings.TrimSpace(string(appNetwork)), err)
	}
	attachedNetworks, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{range $name, $network := .NetworkSettings.Networks}}{{$name}} {{end}}", kavitaContainer).CombinedOutput()
	attachedNetworkNames := strings.Fields(string(attachedNetworks))
	if err != nil || len(attachedNetworkNames) != 1 || attachedNetworkNames[0] != "homeos_kavita_app" {
		t.Fatalf("Kavita is attached to unexpected network(s): %q, error=%v", strings.TrimSpace(string(attachedNetworks)), err)
	}
	initRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}|{{json .HostConfig.PortBindings}}", "kavita-storage-init-1").CombinedOutput()
	if err != nil || strings.TrimSpace(string(initRuntime)) != "healthy|0:0|true|[\"CAP_CHOWN\"]|[\"ALL\"]|[\"no-new-privileges:true\"]|{}" {
		t.Fatalf("Kavita setup helper restrictions/health = %q, error=%v", strings.TrimSpace(string(initRuntime)), err)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", kavitaContainer, "sh", "-ec", "test -r /tmp/config/appsettings.json && ! touch /tmp/homeos-write-probe").CombinedOutput(); err != nil {
		t.Fatalf("Kavita image-baked /tmp config or read-only /tmp contract failed: %v: %s", err, output)
	}
	procStatus, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", kavitaContainer, "sh", "-ec", "grep -E '^(CapEff|CapPrm|CapAmb|NoNewPrivs):' /proc/1/status").CombinedOutput()
	if err != nil || !strings.Contains(string(procStatus), "CapEff:\t0000000000000000") || !strings.Contains(string(procStatus), "CapPrm:\t0000000000000000") || !strings.Contains(string(procStatus), "CapAmb:\t0000000000000000") || !strings.Contains(string(procStatus), "NoNewPrivs:\t1") {
		t.Fatalf("Kavita process capabilities/NoNewPrivs = %q, error=%v", procStatus, err)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "exec", kavitaContainer, "test", "-s", "/kavita/config/kavita.db").CombinedOutput(); err != nil {
		t.Fatalf("Kavita did not persist its database in the managed config volume: %v: %s", err, output)
	}
	stats, err := exec.CommandContext(ctx, "/usr/bin/docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}", kavitaContainer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(stats)) == "" {
		t.Fatalf("sample Kavita container resources: %v: %s", err, stats)
	}
	t.Logf("Kavita disposable resource sample: %s", strings.TrimSpace(string(stats)))
	for _, appID := range []string{"syncthing-files", "kavita"} {
		bindings, inspectErr := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", appID+"-syncthing-1").CombinedOutput()
		if appID == "kavita" {
			bindings, inspectErr = exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", kavitaContainer).CombinedOutput()
		}
		if inspectErr != nil || strings.TrimSpace(string(bindings)) != "{}" {
			t.Fatalf("app %s unexpectedly published a host port: %q, error=%v", appID, strings.TrimSpace(string(bindings)), inspectErr)
		}
	}

	server.host = realDockerEndpointHost{manager: manager, output: []byte(`[
          {"Service":"storage-init","State":"running","Health":"healthy"},
          {"Service":"kavita","State":"running","Health":"healthy"}
		]`)}
	ticketResponse := httptest.NewRecorder()
	handler.ServeHTTP(ticketResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/kavita/access-tickets", nil, true, "nonce-kavita-gateway-01"))
	if ticketResponse.Code != http.StatusCreated {
		t.Fatalf("issue Kavita gateway ticket: %d %s", ticketResponse.Code, ticketResponse.Body.String())
	}
	var ticket appAccessTicketResponse
	if err := json.Unmarshal(ticketResponse.Body.Bytes(), &ticket); err != nil {
		t.Fatal(err)
	}
	exchange := httptest.NewRequest(http.MethodPost, appExchangePath, strings.NewReader(`{"ticket":"`+ticket.Ticket+`"}`))
	exchange.Host = "kavita.apps.homeos.test"
	exchange.Header.Set("Origin", "https://homeos.test")
	exchange.Header.Set("Content-Type", "application/json")
	exchanged := httptest.NewRecorder()
	handler.ServeHTTP(exchanged, exchange)
	if exchanged.Code != http.StatusNoContent || len(exchanged.Result().Cookies()) != 1 {
		t.Fatalf("exchange Kavita gateway ticket: %d %s", exchanged.Code, exchanged.Body.String())
	}
	ping := httptest.NewRequest(http.MethodGet, "https://kavita.apps.homeos.test/api/health", nil)
	ping.Host = "kavita.apps.homeos.test"
	ping.AddCookie(exchanged.Result().Cookies()[0])
	pingResponse := httptest.NewRecorder()
	handler.ServeHTTP(pingResponse, ping)
	if pingResponse.Code != http.StatusOK {
		t.Fatalf("Kavita /api/health through HomeOS gateway: %d %s", pingResponse.Code, pingResponse.Body.String())
	}
	if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	revokedRequest := httptest.NewRequest(http.MethodGet, "https://kavita.apps.homeos.test/api/health", nil)
	revokedRequest.Host = "kavita.apps.homeos.test"
	revokedRequest.AddCookie(exchanged.Result().Cookies()[0])
	handler.ServeHTTP(denied, revokedRequest)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "app_access_revoked") {
		t.Fatalf("Kavita gateway request after device revocation: %d %s", denied.Code, denied.Body.String())
	}
	if _, err := runtime.Remove(ctx, kavitaManifest); err != nil {
		t.Fatalf("remove Kavita with its keep-data policy: %v", err)
	}
	for _, volume := range []string{"homeos_kavita_config"} {
		if output, inspectErr := exec.CommandContext(ctx, "/usr/bin/docker", "volume", "inspect", volume).CombinedOutput(); inspectErr != nil {
			t.Fatalf("Kavita removal did not preserve managed volume %s: %v: %s", volume, inspectErr, output)
		}
	}
}

func ensureKavitaDockerNamespaceEmpty(ctx context.Context, appIDs []string) error {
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

func kavitaTestAPI(ctx context.Context, method, endpoint, bearer string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return response.StatusCode, nil, err
	}
	return response.StatusCode, responseBody, nil
}

func writeSyntheticKavitaChapter(path string) error {
	var imageBytes bytes.Buffer
	page := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			page.SetRGBA(x, y, color.RGBA{R: uint8(16 * x), G: uint8(16 * y), B: 0x7f, A: 0xff})
		}
	}
	if err := png.Encode(&imageBytes, page); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	archive := zip.NewWriter(file)
	entry, err := archive.Create("Synthetic Chapter/1.png")
	if err == nil {
		_, err = entry.Write(imageBytes.Bytes())
	}
	closeArchiveErr := archive.Close()
	closeFileErr := file.Close()
	if err != nil {
		return err
	}
	if closeArchiveErr != nil {
		return closeArchiveErr
	}
	return closeFileErr
}
