//go:build linux

package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"homeos/internal/appbackup"
	"homeos/internal/catalog"
	"homeos/internal/jobs"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
)

type paperlessResourcePeaks struct {
	mu           sync.Mutex
	memoryBytes  map[string]uint64
	cpuPercent   map[string]float64
	sampleCounts map[string]int
}

type paperlessResourceSampler struct {
	cancel        context.CancelFunc
	done          chan struct{}
	peaks         *paperlessResourcePeaks
	lastErr       error
	stopOnce      sync.Once
	stopErr       error
	stoppedMemory map[string]uint64
	stoppedCPU    map[string]float64
	stoppedCounts map[string]int
}

func startPaperlessResourceSampler(parent context.Context, appID string) (*paperlessResourceSampler, error) {
	ctx, cancel := context.WithCancel(parent)
	containers := []string{appID + "-webserver-1", appID + "-db-1", appID + "-broker-1"}
	peaks := &paperlessResourcePeaks{memoryBytes: map[string]uint64{}, cpuPercent: map[string]float64{}, sampleCounts: map[string]int{}}
	sampler := &paperlessResourceSampler{cancel: cancel, done: make(chan struct{}), peaks: peaks}
	go func() {
		defer close(sampler.done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			args := []string{"stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}"}
			args = append(args, containers...)
			output, err := exec.CommandContext(ctx, "/usr/bin/docker", args...).CombinedOutput()
			if err != nil {
				sampler.lastErr = fmt.Errorf("sample disposable Paperless resources: %w: %s", err, strings.TrimSpace(string(output)))
			} else {
				for _, line := range strings.Split(string(output), "\n") {
					fields := strings.SplitN(strings.TrimSpace(line), "|", 3)
					if len(fields) != 3 {
						continue
					}
					name := strings.TrimSpace(fields[0])
					cpu := strings.TrimSuffix(strings.TrimSpace(fields[1]), "%")
					cpuValue, cpuErr := strconv.ParseFloat(cpu, 64)
					memoryValue, memoryErr := parseDockerMemoryValue(fields[2])
					if cpuErr != nil || memoryErr != nil {
						continue
					}
					peaks.mu.Lock()
					peaks.sampleCounts[name]++
					if cpuValue > peaks.cpuPercent[name] {
						peaks.cpuPercent[name] = cpuValue
					}
					if memoryValue > peaks.memoryBytes[name] {
						peaks.memoryBytes[name] = memoryValue
					}
					peaks.mu.Unlock()
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return sampler, nil
}

func (s *paperlessResourceSampler) stop() (map[string]uint64, map[string]float64, map[string]int, error) {
	s.stopOnce.Do(func() {
		s.cancel()
		<-s.done
		s.peaks.mu.Lock()
		defer s.peaks.mu.Unlock()
		if len(s.peaks.sampleCounts) == 0 && s.lastErr != nil {
			s.stopErr = s.lastErr
		}
		s.stoppedMemory = make(map[string]uint64, len(s.peaks.memoryBytes))
		s.stoppedCPU = make(map[string]float64, len(s.peaks.cpuPercent))
		s.stoppedCounts = make(map[string]int, len(s.peaks.sampleCounts))
		for key, value := range s.peaks.memoryBytes {
			s.stoppedMemory[key] = value
		}
		for key, value := range s.peaks.cpuPercent {
			s.stoppedCPU[key] = value
		}
		for key, value := range s.peaks.sampleCounts {
			s.stoppedCounts[key] = value
		}
	})
	return s.stoppedMemory, s.stoppedCPU, s.stoppedCounts, s.stopErr
}

func parseDockerMemoryValue(value string) (uint64, error) {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 0 {
		return 0, errors.New("empty Docker memory usage")
	}
	amount := fields[0]
	unitStart := 0
	for unitStart < len(amount) && ((amount[unitStart] >= '0' && amount[unitStart] <= '9') || amount[unitStart] == '.') {
		unitStart++
	}
	numeric, err := strconv.ParseFloat(amount[:unitStart], 64)
	if err != nil || unitStart == len(amount) {
		return 0, errors.New("invalid Docker memory usage")
	}
	multipliers := map[string]float64{
		"B": 1, "kB": 1_000, "MB": 1_000_000, "GB": 1_000_000_000, "TB": 1_000_000_000_000,
		"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40,
	}
	multiplier, ok := multipliers[amount[unitStart:]]
	if !ok {
		return 0, fmt.Errorf("unsupported Docker memory unit %q", amount[unitStart:])
	}
	return uint64(numeric * multiplier), nil
}

func createPaperlessOCRWorkload(ctx context.Context, appID string, pages int) error {
	if pages < 1 || pages > 8 {
		return errors.New("Paperless OCR measurement page count is outside the fixed test bound")
	}
	generator := strings.ReplaceAll(`from PIL import Image, ImageDraw, ImageFont
from pathlib import Path
import glob
font_paths = glob.glob('/usr/share/fonts/**/*.ttf', recursive=True)
if not font_paths:
    raise SystemExit('Paperless image contains no TrueType font for the synthetic scan')
font = ImageFont.truetype(font_paths[0], 38)
consume = Path('/usr/src/paperless/consume')
for page in range(1, PAGES + 1):
    image = Image.new('L', (2550, 3300), 255)
    draw = ImageDraw.Draw(image)
    for line in range(62):
        text = f'HOMEOS OCR SAMPLE PAGE {page:03d} LINE {line:03d} FAMILY ARCHIVE INVOICE RECEIPT 2026'
        draw.text((140, 120 + line * 49), text, font=font, fill=0)
    image.save(consume / f'homeos-ocr-measure-page-{page:03d}.png', dpi=(300, 300))
`, "PAGES", strconv.Itoa(pages))
	command := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "1000:1000", "-i", appID+"-webserver-1", "python3", "-")
	command.Stdin = strings.NewReader(generator)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("create disposable synthetic Paperless scan: %w: %s", err, output)
	}
	return nil
}

func paperlessOCRResult(ctx context.Context, appID string) (int, int, int, error) {
	const query = `from documents.models import Document; docs=Document.objects.filter(original_filename__startswith='homeos-ocr-measure-page-'); print('HOMEOS_OCR_RESULT|%d|%d|%d' % (docs.count(), sum(len(d.content or '') for d in docs), sum('HOMEOS OCR SAMPLE' in (d.content or '') for d in docs)))`
	command := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "1000:1000", appID+"-webserver-1",
		"sh", "-c", `export PAPERLESS_SECRET_KEY="$(cat /run/secrets/secret-key)" PAPERLESS_DBPASS="$(cat /run/secrets/database-password)"; exec python3 /usr/src/paperless/src/manage.py shell -c "$1"`,
		"paperless-ocr-query", query)
	output, err := command.CombinedOutput()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("query disposable Paperless OCR result: %w: %s", err, output)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.HasPrefix(line, "HOMEOS_OCR_RESULT|") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 4 {
			break
		}
		count, countErr := strconv.Atoi(fields[1])
		characters, charsErr := strconv.Atoi(fields[2])
		markers, markersErr := strconv.Atoi(fields[3])
		if countErr == nil && charsErr == nil && markersErr == nil {
			return count, characters, markers, nil
		}
	}
	return 0, 0, 0, fmt.Errorf("Paperless OCR result marker missing from output: %s", output)
}

func waitForPaperlessOCR(ctx context.Context, appID string, expectedPages int) (int, error) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		count, characters, markers, err := paperlessOCRResult(ctx, appID)
		if err == nil && count == expectedPages && markers == expectedPages && characters >= expectedPages*1000 {
			return characters, nil
		}
		if err != nil && !strings.Contains(err.Error(), "does not exist") {
			return 0, err
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("wait for disposable Paperless OCR: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// TestPaperlessSignedCatalogInstallAndGatewayDisposableDocker qualifies the
// actual candidate through HomeOS's signed catalog, install-plan, health gate,
// endpoint resolver, access-ticket and gateway paths. It is opt-in because it
// creates the fixed Paperless project and six disposable named volumes.
func TestPaperlessSignedCatalogInstallAndGatewayDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_PAPERLESS") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_PAPERLESS=1 to qualify Paperless through HomeOS and disposable Docker")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable Paperless qualification requires root")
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
	const appID = "paperless-ngx"
	for _, name := range []string{appID + "-db-1", appID + "-broker-1", appID + "-webserver-1"} {
		if output, err := exec.Command("docker", "inspect", "--type", "container", name).CombinedOutput(); err == nil {
			t.Skipf("fixed disposable Paperless container already exists (%s); leaving it untouched: %s", name, output)
		}
	}
	if output, err := exec.Command("docker", "network", "inspect", "homeos_paperless-ngx_app").CombinedOutput(); err == nil {
		t.Skipf("fixed Paperless app network already exists; leaving it untouched: %s", strings.TrimSpace(string(output)))
	} else if !strings.Contains(strings.ToLower(string(output)), "no such network") && !strings.Contains(strings.ToLower(string(output)), "not found") {
		t.Skipf("cannot prove fixed Paperless app network is absent; leaving runtime untouched: %s", output)
	}
	volumeNames := []string{
		"homeos_paperless-ngx_database", "homeos_paperless-ngx_broker-data", "homeos_paperless-ngx_data",
		"homeos_paperless-ngx_media", "homeos_paperless-ngx_consume", "homeos_paperless-ngx_export",
	}
	for _, name := range volumeNames {
		if output, err := exec.Command("docker", "volume", "inspect", name).CombinedOutput(); err == nil {
			t.Skipf("fixed Paperless volume already exists; leaving it untouched: %s", name)
		} else if !strings.Contains(strings.ToLower(string(output)), "no such volume") && !strings.Contains(strings.ToLower(string(output)), "not found") {
			t.Skipf("cannot prove fixed Paperless volume is absent; leaving runtime untouched: %s", name)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	manifestBytes, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "paperless-ngx.json"))
	if err != nil {
		t.Fatal(err)
	}
	appManifest, err := manifest.Parse(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	workRoot := t.TempDir()
	secretRoot := filepath.Join(workRoot, "app-secrets")
	secretDir := filepath.Join(secretRoot, appID)
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"database-password", "secret-key"} {
		secret := make([]byte, 48)
		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(secretDir, name), []byte(hex.EncodeToString(secret)), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	projectRoot := filepath.Join(workRoot, "projects")
	composePolicy := compose.Policy{HostArchitecture: "amd64", SecretRoot: secretRoot, MaxMemoryMiB: 16384, MaxDiskMiB: 131072, MaxCPUCores: 32}
	projectDir, err := compose.WriteProject(projectRoot, appManifest, composePolicy)
	if err != nil {
		t.Fatal(err)
	}
	// The project and its volumes were proven absent above, so this cleanup only
	// targets resources created by this qualification.
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanupCancel()
		args, argsErr := compose.ComposeArgs(appID, projectDir, "down")
		if argsErr == nil {
			args = append(args, "--volumes", "--remove-orphans")
			if output, runErr := exec.CommandContext(cleanupCtx, "/usr/bin/docker", args...).CombinedOutput(); runErr != nil {
				t.Errorf("remove disposable Paperless Compose project: %v: %s", runErr, output)
			}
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
	const sourceID = "homeos-paperless-disposable"
	now := time.Now().UTC().Truncate(time.Second)
	packageBytes, err := catalog.SignPackage(manifestBytes, sourceID, signingKey, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	packageDigest := sha256.Sum256(packageBytes)
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{{AppID: appID, Version: appManifest.Version,
		PackageDigest: "sha256:" + hex.EncodeToString(packageDigest[:])}}, sourceID, 1, signingKey, now, now.Add(12*time.Hour))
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
	if err := os.WriteFile(filepath.Join(packageDir, hex.EncodeToString(packageDigest[:])+".hospkg"), packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	trustedKeys := []catalog.TrustedKey{{SourceID: sourceID, Public: publicKey}}
	verifier, err := catalog.NewVerifier(trustedKeys)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(workRoot, "catalog-cache")
	imported, err := catalog.ImportBundle(ctx, bundleDir, cacheDir, verifier, repository, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("import signed Paperless bundle: %v", err)
	}
	server.catalog = verifier
	server.catalogIndexes = map[string]catalog.VerifiedIndex{sourceID: imported.Index}
	server.config.CatalogCacheDir = cacheDir
	server.config.ResourceBudget = manifest.Resources{MaxMemoryMiB: 16384, MaxDiskMiB: 131072, CPUCores: 32}
	runtime := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot, Policy: composePolicy, Executor: compose.ExecRunner{}}
	planWorker := jobs.InstallPlanExecutor{Store: repository, Host: disposableComposePlanHost{runner: runtime, logf: t.Logf},
		CacheDirectory: cacheDir, TrustedCatalogKeys: trustedKeys, HealthPollInterval: time.Second}
	planEngine, err := jobs.NewInstallPlanEngine(repository, planWorker, 2)
	if err != nil {
		t.Fatal(err)
	}
	planCtx, cancelPlan := context.WithCancel(ctx)
	defer cancelPlan()
	if err := planEngine.Start(planCtx, 1); err != nil {
		t.Fatal(err)
	}
	server.installPlans = planEngine
	planBody := []byte(fmt.Sprintf(`{"sourceId":%q,"indexDigest":%q,"roots":[{"appId":%q,"version":%q}]}`,
		sourceID, imported.IndexDigest, appID, appManifest.Version))
	planRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/catalog/install-plans", planBody, true,
		"nonce-paperless-disposable-plan-0001", strings.Repeat("p", 24))
	planResult := httptest.NewRecorder()
	server.Handler().ServeHTTP(planResult, planRequest)
	if planResult.Code != http.StatusAccepted {
		t.Fatalf("signed Paperless install plan = %d %s", planResult.Code, planResult.Body.String())
	}
	var planEnvelope struct {
		Plan struct {
			ID string `json:"planId"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(planResult.Body.Bytes(), &planEnvelope); err != nil || planEnvelope.Plan.ID == "" {
		t.Fatalf("decode Paperless install plan response %q: %v", planResult.Body.String(), err)
	}
	deadline := time.Now().Add(6 * time.Minute)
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
			t.Fatalf("Paperless signed install plan ended in %q: %s; steps=%#v; read error=%v", plan.State, plan.Error, steps, stepsErr)
		}
		if time.Now().After(deadline) {
			t.Fatalf("Paperless signed install plan timed out in state %q", plan.State)
		}
		time.Sleep(500 * time.Millisecond)
	}
	installed, err := repository.GetApp(ctx, appID)
	if err != nil || installed.State != "running" {
		t.Fatalf("Paperless installed app = %#v, error=%v", installed, err)
	}
	manager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker", ProjectRoot: projectRoot}
	server.host = realDockerEndpointHost{manager: manager, output: []byte(`[
		{"Service":"db","State":"running","Health":"healthy"},
		{"Service":"broker","State":"running","Health":"healthy"},
		{"Service":"webserver","State":"running","Health":"healthy"}]`)}
	issueRequest := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/apps/"+appID+"/access-tickets", nil, true,
		"nonce-paperless-disposable-ticket-01")
	issued := httptest.NewRecorder()
	server.Handler().ServeHTTP(issued, issueRequest)
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue Paperless gateway ticket = %d %s", issued.Code, issued.Body.String())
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
		t.Fatalf("exchange Paperless gateway ticket = %d %s", exchanged.Code, exchanged.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "https://"+appID+".apps.homeos.test/", nil)
	request.Host = appID + ".apps.homeos.test"
	request.AddCookie(exchanged.Result().Cookies()[0])
	proxied := httptest.NewRecorder()
	server.Handler().ServeHTTP(proxied, request)
	if proxied.Code < http.StatusOK || proxied.Code >= http.StatusBadRequest {
		t.Fatalf("Paperless authenticated HomeOS gateway response = %d %s", proxied.Code, proxied.Body.String())
	}
	const measuredOCRPages = 4
	resourceSampler, err := startPaperlessResourceSampler(ctx, appID)
	if err != nil {
		t.Fatalf("start disposable Paperless resource measurement: %v", err)
	}
	t.Cleanup(func() { _, _, _, _ = resourceSampler.stop() })
	if err := createPaperlessOCRWorkload(ctx, appID, measuredOCRPages); err != nil {
		t.Fatalf("create disposable Paperless OCR workload: %v", err)
	}
	ocrCharacters, err := waitForPaperlessOCR(ctx, appID, measuredOCRPages)
	if err != nil {
		t.Fatal(err)
	}
	peakMemory, peakCPU, resourceSamples, err := resourceSampler.stop()
	if err != nil {
		t.Fatalf("finish disposable Paperless resource measurement: %v", err)
	}
	t.Logf("Paperless OCR workload completed: pages=%d OCRCharacters=%d", measuredOCRPages, ocrCharacters)
	for _, container := range []string{appID + "-webserver-1", appID + "-db-1", appID + "-broker-1"} {
		if resourceSamples[container] == 0 {
			t.Fatalf("Paperless resource sampler recorded no samples for %s", container)
		}
		t.Logf("Paperless OCR resource peak: container=%s memoryMiB=%.1f cpuPercent=%.1f samples=%d",
			container, float64(peakMemory[container])/(1<<20), peakCPU[container], resourceSamples[container])
	}
	const restoreFixture = "homeos-paperless-restore-fixture"
	createFixture := exec.CommandContext(ctx, "/usr/bin/docker", "exec", "--user", "1000:1000", appID+"-webserver-1", "sh", "-c",
		"printf '%s' 'homeos-paperless-restore-fixture' > /usr/src/paperless/consume/homeos-restore-fixture.txt")
	if output, err := createFixture.CombinedOutput(); err != nil {
		t.Fatalf("create disposable Paperless restore fixture: %v: %s", err, output)
	}
	for _, volume := range volumeNames {
		output, err := exec.CommandContext(ctx, "docker", "volume", "inspect", "--format", "{{index .Labels \"io.homeos.app-id\"}}", volume).CombinedOutput()
		if err != nil || strings.TrimSpace(string(output)) != appID {
			t.Fatalf("Paperless managed volume %s ownership label = %q, error=%v", volume, strings.TrimSpace(string(output)), err)
		}
	}
	stopArgs, err := compose.ComposeArgs(appID, projectDir, "stop")
	if err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", stopArgs...).CombinedOutput(); err != nil {
		t.Fatalf("stop Paperless before coordinated backup: %v: %s", err, output)
	}
	if err := repository.SetAppState(ctx, appID, "stopped", ""); err != nil {
		t.Fatalf("mark stopped Paperless app in HomeOS metadata: %v", err)
	}
	backupRoot, err := os.MkdirTemp("/dev/shm", "homeos-paperless-backups-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(backupRoot); err != nil {
			t.Errorf("remove disposable Paperless backup output: %v", err)
		}
	})
	backupManager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: projectRoot, ComposePolicy: composePolicy, Plaintext: true, SigningKey: signingKey,
		TrustedKeys: map[string]ed25519.PublicKey{appbackup.SigningKeyID(publicKey): publicKey}, RequireSignedBackups: true,
		EffectiveUID: func() int { return 0 }}
	backupPath, err := backupManager.Create(ctx, appID, backupRoot)
	if err != nil {
		t.Fatalf("create coordinated six-volume Paperless backup: %v", err)
	}
	backupVerification, err := appbackup.VerifyWithTrustedKeys(backupPath, backupManager.TrustedKeys)
	if err != nil || backupVerification.AppID != appID || backupVerification.Volumes != len(volumeNames) || !backupVerification.CreatorAuthenticated {
		t.Fatalf("verify coordinated Paperless backup = %#v, error=%v", backupVerification, err)
	}
	consumeVolume := "homeos_paperless-ngx_consume"
	mountpointBytes, err := exec.CommandContext(ctx, "/usr/bin/docker", "volume", "inspect", "--format", "{{.Mountpoint}}", consumeVolume).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect disposable Paperless consume volume: %v: %s", err, mountpointBytes)
	}
	dockerRootBytes, err := exec.CommandContext(ctx, "/usr/bin/docker", "info", "--format", "{{.DockerRootDir}}").CombinedOutput()
	if err != nil {
		t.Fatalf("inspect local Docker data root: %v: %s", err, dockerRootBytes)
	}
	consumeRoot := filepath.Join(strings.TrimSpace(string(dockerRootBytes)), "volumes", consumeVolume, "_data")
	if filepath.Clean(strings.TrimSpace(string(mountpointBytes))) != filepath.Clean(consumeRoot) {
		t.Fatalf("Paperless consume volume mountpoint is not canonical: got=%q want=%q", strings.TrimSpace(string(mountpointBytes)), consumeRoot)
	}
	fixturePath := filepath.Join(consumeRoot, "homeos-restore-fixture.txt")
	if err := os.Remove(fixturePath); err != nil {
		t.Fatalf("remove disposable restore fixture before restore: %v", err)
	}
	if _, err := os.Stat(fixturePath); !os.IsNotExist(err) {
		t.Fatalf("Paperless restore fixture still exists before restore: %v", err)
	}
	if err := backupManager.Restore(ctx, backupPath, appID); err != nil {
		t.Fatalf("restore coordinated six-volume Paperless backup: %v", err)
	}
	fixtureBytes, err := os.ReadFile(fixturePath)
	if err != nil || string(fixtureBytes) != restoreFixture {
		t.Fatalf("Paperless restore fixture = %q, error=%v", fixtureBytes, err)
	}
	if _, err := runtime.Remove(ctx, appManifest); err != nil {
		t.Fatalf("remove disposable Paperless Compose app: %v", err)
	}
	for _, volume := range volumeNames {
		output, err := exec.CommandContext(ctx, "/usr/bin/docker", "volume", "inspect", "--format", "{{index .Labels \"io.homeos.app-id\"}}", volume).CombinedOutput()
		if err != nil || strings.TrimSpace(string(output)) != appID {
			t.Fatalf("Paperless keep-data removal lost or changed managed volume %s: label=%q error=%v", volume, strings.TrimSpace(string(output)), err)
		}
	}
	for _, container := range []string{appID + "-db-1", appID + "-broker-1", appID + "-webserver-1"} {
		if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--type", "container", container).CombinedOutput(); err == nil {
			t.Fatalf("Paperless removal left container %s installed: %s", container, output)
		}
	}
}
