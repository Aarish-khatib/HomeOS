//go:build linux

package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"homeos/internal/store"
)

// TestCalendarRadicaleHomeOSCRUDDisposableDocker qualifies the pinned
// Radicale package through HomeOS's real credential and DAV proxy routes.
// It uses an isolated project/volume and is deliberately opt-in because it
// downloads and starts a container.
func TestCalendarRadicaleHomeOSCRUDDisposableDocker(t *testing.T) {
	if os.Getenv("HOMEOS_TEST_DOCKER_CALENDAR") != "1" {
		t.Skip("set HOMEOS_TEST_DOCKER_CALENDAR=1 to qualify calendar CRUD through HomeOS and disposable Docker")
	}
	if os.Geteuid() != 0 {
		t.Skip("disposable calendar qualification requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("Docker CLI is unavailable: %v", err)
	}
	if output, err := exec.Command("/usr/bin/docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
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
	if err := ensureCalendarDockerNamespaceEmpty(ctx); err != nil {
		t.Skipf("refusing to reuse pre-existing calendar test namespace: %v", err)
	}

	workRoot, err := os.MkdirTemp("/root", "homeos-calendar-qual-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workRoot, 0700); err != nil {
		t.Fatal(err)
	}
	projectRoot := filepath.Join(workRoot, "projects")
	rawManifest, err := os.ReadFile(filepath.Join("..", "..", "catalog", "starter", "manifests", "calendar.json"))
	if err != nil {
		t.Fatal(err)
	}
	app, err := manifest.Parse(rawManifest)
	if err != nil {
		t.Fatalf("parse pinned calendar manifest: %v", err)
	}
	composePolicy := compose.Policy{HostArchitecture: "amd64"}
	runtime := compose.Runner{Binary: "/usr/bin/docker", ProjectRoot: projectRoot,
		Policy: composePolicy, Executor: compose.ExecRunner{}}
	projectDir := filepath.Join(projectRoot, "calendar")
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanupCancel()
		args, argsErr := compose.ComposeArgs("calendar", projectDir, "down")
		if argsErr == nil {
			args = append(args, "--volumes", "--remove-orphans")
			if output, downErr := exec.CommandContext(cleanupCtx, "/usr/bin/docker", args...).CombinedOutput(); downErr != nil {
				t.Errorf("remove disposable calendar Compose project: %v: %s", downErr, output)
			}
		} else {
			t.Errorf("build disposable calendar cleanup command: %v", argsErr)
		}
		if namespaceErr := ensureCalendarDockerNamespaceEmpty(cleanupCtx); namespaceErr != nil {
			t.Errorf("calendar disposable Docker resources remain after cleanup: %v", namespaceErr)
		}
		cleanRoot := filepath.Clean(workRoot)
		if cleanRoot != "/root" && strings.HasPrefix(cleanRoot, "/root/homeos-calendar-qual-") {
			_ = os.RemoveAll(cleanRoot)
		}
	})

	server, repository, privateKey, codec := newTestServer(t, "admin")
	defer repository.Close()
	publicCatalogKey, catalogSigningKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	const sourceID = "homeos-disposable-calendar"
	packageBytes, err := catalog.SignPackage(rawManifest, sourceID, catalogSigningKey, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("sign disposable calendar package: %v", err)
	}
	packageDigest := sha256.Sum256(packageBytes)
	entry := catalog.IndexEntry{AppID: app.AppID, Version: app.Version, PackageDigest: "sha256:" + hex.EncodeToString(packageDigest[:])}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, sourceID, 1, catalogSigningKey, now, now.Add(12*time.Hour))
	if err != nil {
		t.Fatalf("sign disposable calendar index: %v", err)
	}
	bundleDir := filepath.Join(workRoot, "bundle")
	packageDir := filepath.Join(bundleDir, "packages")
	if err := os.MkdirAll(packageDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "index.json"), indexBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageDir, hex.EncodeToString(packageDigest[:])+".hospkg"), packageBytes, 0600); err != nil {
		t.Fatal(err)
	}
	trustedCatalogKeys := []catalog.TrustedKey{{SourceID: sourceID, Public: publicCatalogKey}}
	verifier, err := catalog.NewVerifier(trustedCatalogKeys)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(workRoot, "catalog-cache")
	imported, err := catalog.ImportBundle(ctx, bundleDir, cacheDir, verifier, repository, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("import throwaway-signed calendar candidate: %v", err)
	}
	server.catalog = verifier
	server.catalogIndexes = map[string]catalog.VerifiedIndex{sourceID: imported.Index}
	server.config.CatalogCacheDir = cacheDir
	server.config.ResourceBudget = manifest.Resources{MaxMemoryMiB: 4096, MaxDiskMiB: 65536, CPUCores: 8}
	planWorker := jobs.InstallPlanExecutor{Store: repository, Host: disposableComposePlanHost{runner: runtime, logf: t.Logf},
		CacheDirectory: cacheDir, TrustedCatalogKeys: trustedCatalogKeys, HealthPollInterval: time.Second}
	planEngine, err := jobs.NewInstallPlanEngine(repository, planWorker, 2)
	if err != nil {
		t.Fatal(err)
	}
	planContext, cancelPlan := context.WithCancel(ctx)
	defer cancelPlan()
	if err := planEngine.Start(planContext, 1); err != nil {
		t.Fatal(err)
	}
	server.installPlans = planEngine
	planBody := []byte(`{"sourceId":"` + sourceID + `","indexDigest":"` + imported.IndexDigest + `","roots":[{"appId":"calendar","version":"` + app.Version + `"}]}`)
	planResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(planResponse, signedAPIRequest(t, codec, privateKey, http.MethodPost,
		"/api/v1/catalog/install-plans", planBody, true, "nonce-calendar-disposable-install-01", strings.Repeat("calendar-install-key-", 2)))
	if planResponse.Code != http.StatusAccepted {
		t.Fatalf("create signed calendar install plan: %d %s", planResponse.Code, planResponse.Body.String())
	}
	var planEnvelope struct {
		Plan struct {
			ID string `json:"planId"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(planResponse.Body.Bytes(), &planEnvelope); err != nil || planEnvelope.Plan.ID == "" {
		t.Fatalf("decode calendar install plan %s (error %v)", planResponse.Body.String(), err)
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
			t.Fatalf("calendar install plan ended %q: %s (steps=%#v, error=%v)", plan.State, plan.Error, steps, stepsErr)
		}
		if time.Now().After(planDeadline) {
			t.Fatalf("calendar install plan timed out in state %q", plan.State)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err := repository.AddRoleGrant(ctx, store.RoleGrant{UserSubject: "user-1", AppID: "calendar", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	if err := waitCalendarHealthy(ctx, runtime, app); err != nil {
		t.Fatal(err)
	}
	containerRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format",
		"{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}|{{json .HostConfig.PortBindings}}",
		"calendar-radicale-1").CombinedOutput()
	if err != nil || strings.TrimSpace(string(containerRuntime)) != "healthy|1000:1000|true|null|[\"ALL\"]|[\"no-new-privileges:true\"]|{}" {
		t.Fatalf("Radicale runtime isolation = %q, error=%v", strings.TrimSpace(string(containerRuntime)), err)
	}
	networkRuntime, err := exec.CommandContext(ctx, "/usr/bin/docker", "network", "inspect", "--format", "{{.Name}}|{{.Internal}}", "homeos_calendar_app").CombinedOutput()
	if err != nil || strings.TrimSpace(string(networkRuntime)) != "homeos_calendar_app|true" {
		t.Fatalf("Radicale app network = %q, error=%v", strings.TrimSpace(string(networkRuntime)), err)
	}
	attachedNetworks, err := exec.CommandContext(ctx, "/usr/bin/docker", "inspect", "--format",
		"{{range $name, $network := .NetworkSettings.Networks}}{{$name}} {{end}}", "calendar-radicale-1").CombinedOutput()
	if err != nil || strings.TrimSpace(string(attachedNetworks)) != "homeos_calendar_app" {
		t.Fatalf("Radicale attached to unexpected networks: %q, error=%v", strings.TrimSpace(string(attachedNetworks)), err)
	}
	status, err := runtime.Status(ctx, app)
	if err != nil {
		t.Fatalf("read Radicale Compose status: %v", err)
	}
	endpointManager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: projectRoot, ComposePolicy: composePolicy}
	server.host = realDockerEndpointHost{manager: endpointManager, output: status}
	handler := server.Handler()
	davHTTP := httptest.NewServer(handler)
	defer davHTTP.Close()
	created := httptest.NewRecorder()
	createBody := []byte(`{}`)
	createPath := "/api/v1/apps/calendar/dav-credentials"
	handler.ServeHTTP(created, signedAPIRequest(t, codec, privateKey, http.MethodPost, createPath,
		createBody, true, "nonce-calendar-docker-create-credential-01", strings.Repeat("calendar-docker-key-", 2)))
	if created.Code != http.StatusCreated {
		t.Fatalf("create HomeOS DAV credential: %d %s", created.Code, created.Body.String())
	}
	var credential struct {
		ID       string `json:"id"`
		Password string `json:"password"`
		URL      string `json:"url"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &credential); err != nil || len(credential.ID) != 32 || len(credential.Password) != 43 {
		t.Fatalf("decode one-time DAV credential: %v, body=%s", err, created.Body.String())
	}
	if credential.URL != "https://homeos.test/dav/homeos-household/" {
		t.Fatalf("credential URL = %q", credential.URL)
	}
	authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte(credential.ID+":"+credential.Password))
	dav := func(method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://homeos.test"+target, strings.NewReader(body))
		request.Header.Set("Authorization", authorization)
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	principal := dav("PROPFIND", "/dav/homeos-household/", `<propfind xmlns="DAV:"><prop><current-user-principal/></prop></propfind>`, map[string]string{"Depth": "0", "Content-Type": "application/xml"})
	if principal.Code != http.StatusMultiStatus || !strings.Contains(principal.Body.String(), "homeos-household") {
		t.Fatalf("discover Radicale principal through HomeOS: %d %s", principal.Code, principal.Body.String())
	}
	collection := "/dav/homeos-household/homeos-qualification-collection/"
	createdCollection := dav("MKCALENDAR", collection, `<mkcalendar xmlns="urn:ietf:params:xml:ns:caldav"/>`, map[string]string{"Content-Type": "application/xml"})
	if createdCollection.Code != http.StatusCreated {
		t.Fatalf("create CalDAV collection through HomeOS: %d %s", createdCollection.Code, createdCollection.Body.String())
	}
	eventPath := collection + "event.ics"
	event := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//HomeOS//Disposable qualification//EN\r\nBEGIN:VEVENT\r\nUID:homeos-calendar-qualification-1\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261123T120000Z\r\nDTEND:20261123T123000Z\r\nSUMMARY:HomeOS disposable calendar probe\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	put := dav(http.MethodPut, eventPath, event, map[string]string{"Content-Type": "text/calendar; charset=utf-8"})
	if put.Code != http.StatusCreated && put.Code != http.StatusNoContent {
		t.Fatalf("write calendar event through HomeOS: %d %s", put.Code, put.Body.String())
	}
	get := dav(http.MethodGet, eventPath, "", nil)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "homeos-calendar-qualification-1") {
		t.Fatalf("read persisted calendar event through HomeOS: %d %s", get.Code, get.Body.String())
	}
	interruptedPath := collection + "interrupted-upload.ics"
	interruptedReader, interruptedWriter := io.Pipe()
	interruptedRequestContext, cancelInterrupted := context.WithTimeout(ctx, 15*time.Second)
	defer cancelInterrupted()
	interruptedRequest := httptest.NewRequest(http.MethodPut, "https://homeos.test"+interruptedPath, interruptedReader).WithContext(interruptedRequestContext)
	interruptedRequest.ContentLength = int64(len(event) + 64)
	interruptedRequest.Header.Set("Authorization", authorization)
	interruptedRequest.Header.Set("Content-Type", "text/calendar; charset=utf-8")
	interruptedResponse := httptest.NewRecorder()
	interruptedDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(interruptedResponse, interruptedRequest)
		close(interruptedDone)
	}()
	if _, err := interruptedWriter.Write([]byte(event[:len(event)/2])); err != nil {
		t.Fatalf("send interrupted calendar body prefix: %v", err)
	}
	cancelInterrupted()
	_ = interruptedWriter.CloseWithError(errors.New("client canceled interrupted calendar upload"))
	select {
	case <-interruptedDone:
	case <-time.After(5 * time.Second):
		t.Fatal("HomeOS did not finish interrupted calendar upload")
	}
	if interruptedResponse.Code != http.StatusBadGateway && interruptedResponse.Code != http.StatusBadRequest {
		t.Fatalf("interrupted calendar upload status=%d body=%s", interruptedResponse.Code, interruptedResponse.Body.String())
	}
	interruptedMissing := dav(http.MethodGet, interruptedPath, "", nil)
	if interruptedMissing.Code != http.StatusNotFound {
		t.Fatalf("truncated PUT left a partial calendar resource: %d %s", interruptedMissing.Code, interruptedMissing.Body.String())
	}
	calendarQuery := `<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20261123T000000Z" end="20261124T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>`
	calendarReport := dav("REPORT", collection, calendarQuery, map[string]string{"Depth": "1", "Content-Type": "application/xml"})
	if calendarReport.Code != http.StatusMultiStatus || !strings.Contains(calendarReport.Body.String(), "homeos-calendar-qualification-1") {
		t.Fatalf("query calendar through HomeOS REPORT: %d %s", calendarReport.Code, calendarReport.Body.String())
	}
	addressBook := "/dav/homeos-household/homeos-qualification-addressbook/"
	addressBookBody := `<mkcol xmlns="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><set><prop><resourcetype><collection/><card:addressbook/></resourcetype></prop></set></mkcol>`
	createdAddressBook := dav("MKCOL", addressBook, addressBookBody, map[string]string{"Content-Type": "application/xml"})
	if createdAddressBook.Code != http.StatusCreated {
		t.Fatalf("create CardDAV address book through HomeOS: %d %s", createdAddressBook.Code, createdAddressBook.Body.String())
	}
	addressBookQuery := `<C:addressbook-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:prop><D:getetag/><C:address-data/></D:prop><C:filter><C:prop-filter name="FN"><C:text-match collation="i;unicode-casemap" match-type="contains">HomeOS</C:text-match></C:prop-filter></C:filter></C:addressbook-query>`
	if binary := os.Getenv("HOMEOS_VDIRSYNCER"); binary != "" {
		runVdirsyncerCalendarAndContactSync(t, ctx, binary, davHTTP.URL, workRoot, credential)
		clientCalendarReport := dav("REPORT", collection, calendarQuery, map[string]string{"Depth": "1", "Content-Type": "application/xml"})
		if clientCalendarReport.Code != http.StatusMultiStatus || !strings.Contains(clientCalendarReport.Body.String(), "homeos-vdirsyncer-event-1") {
			t.Fatalf("vdirsyncer-created event was not visible through HomeOS CalDAV query: %d %s", clientCalendarReport.Code, clientCalendarReport.Body.String())
		}
		clientAddressBookReport := dav("REPORT", addressBook, addressBookQuery, map[string]string{"Depth": "1", "Content-Type": "application/xml"})
		if clientAddressBookReport.Code != http.StatusMultiStatus || !strings.Contains(clientAddressBookReport.Body.String(), "homeos-vdirsyncer-contact-1") {
			t.Fatalf("vdirsyncer-created contact was not visible through HomeOS CardDAV query: %d %s", clientAddressBookReport.Code, clientAddressBookReport.Body.String())
		}
	} else {
		t.Log("set HOMEOS_VDIRSYNCER to an installed vdirsyncer executable to run the external-client interoperability slice")
	}
	contactPath := addressBook + "contact.vcf"
	contact := "BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//HomeOS//Disposable qualification//EN\r\nUID:homeos-carddav-qualification-1\r\nFN:HomeOS Disposable Contact\r\nN:Contact;Disposable;HomeOS;;\r\nEND:VCARD\r\n"
	putContact := dav(http.MethodPut, contactPath, contact, map[string]string{"Content-Type": "text/vcard; charset=utf-8"})
	if putContact.Code != http.StatusCreated && putContact.Code != http.StatusNoContent {
		t.Fatalf("write contact through HomeOS: %d %s", putContact.Code, putContact.Body.String())
	}
	getContact := dav(http.MethodGet, contactPath, "", nil)
	if getContact.Code != http.StatusOK || !strings.Contains(getContact.Body.String(), "homeos-carddav-qualification-1") {
		t.Fatalf("read persisted contact through HomeOS: %d %s", getContact.Code, getContact.Body.String())
	}
	addressBookReport := dav("REPORT", addressBook, addressBookQuery, map[string]string{"Depth": "1", "Content-Type": "application/xml"})
	if addressBookReport.Code != http.StatusMultiStatus || !strings.Contains(addressBookReport.Body.String(), "homeos-carddav-qualification-1") {
		t.Fatalf("query address book through HomeOS REPORT: %d %s", addressBookReport.Code, addressBookReport.Body.String())
	}
	if _, err := runtime.Stop(ctx, app); err != nil {
		t.Fatalf("stop Radicale before backup: %v", err)
	}
	if err := repository.SetAppState(ctx, "calendar", "stopped", ""); err != nil {
		t.Fatalf("record stopped calendar: %v", err)
	}
	backupRoot, err := os.MkdirTemp("/dev/shm", "homeos-calendar-backups-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backupRoot, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(backupRoot) })
	publicKey, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backupManager := appbackup.Manager{Apps: repository, Executor: compose.ExecRunner{}, ComposeBin: "/usr/bin/docker",
		ProjectRoot: projectRoot, ComposePolicy: composePolicy, Plaintext: true, SigningKey: signingKey,
		TrustedKeys:          map[string]ed25519.PublicKey{appbackup.SigningKeyID(publicKey): publicKey},
		RequireSignedBackups: true, EffectiveUID: func() int { return 0 }}
	backupPath, err := backupManager.Create(ctx, "calendar", backupRoot)
	if err != nil {
		t.Fatalf("create signed disposable calendar backup: %v", err)
	}
	verification, err := appbackup.VerifyWithTrustedKeys(backupPath, backupManager.TrustedKeys)
	if err != nil || verification.AppID != "calendar" || !verification.CreatorAuthenticated || verification.Volumes != 1 {
		t.Fatalf("verify signed calendar backup = %#v, error=%v", verification, err)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/docker", "run", "--rm", "--network", "none", "--user", "0:0",
		"--volume", "homeos_calendar_calendar-data:/data", "--entrypoint", "/app/bin/python", app.Services[0].Image,
		"-c", "import os, shutil; shutil.rmtree('/data/collections', ignore_errors=True); os.makedirs('/data/collections', mode=0o700, exist_ok=True); os.chown('/data/collections', 1000, 1000)").CombinedOutput(); err != nil {
		t.Fatalf("clear disposable calendar volume before restore: %v: %s", err, output)
	}
	if err := backupManager.Restore(ctx, backupPath, "calendar"); err != nil {
		t.Fatalf("restore signed disposable calendar backup: %v", err)
	}
	if _, err := runtime.Start(ctx, app); err != nil {
		t.Fatalf("restart Radicale after backup restore: %v", err)
	}
	if err := waitCalendarHealthy(ctx, runtime, app); err != nil {
		t.Fatalf("Radicale did not become healthy after restore: %v", err)
	}
	if err := repository.SetAppState(ctx, "calendar", "running", "ready"); err != nil {
		t.Fatalf("record restored calendar as running: %v", err)
	}
	restored := dav(http.MethodGet, eventPath, "", nil)
	if restored.Code != http.StatusOK || !strings.Contains(restored.Body.String(), "homeos-calendar-qualification-1") {
		t.Fatalf("read event restored from signed backup through HomeOS: %d %s", restored.Code, restored.Body.String())
	}
	restoredContact := dav(http.MethodGet, contactPath, "", nil)
	if restoredContact.Code != http.StatusOK || !strings.Contains(restoredContact.Body.String(), "homeos-carddav-qualification-1") {
		t.Fatalf("read contact restored from signed backup through HomeOS: %d %s", restoredContact.Code, restoredContact.Body.String())
	}
	deleted := dav(http.MethodDelete, eventPath, "", nil)
	if deleted.Code != http.StatusNoContent && deleted.Code != http.StatusOK {
		t.Fatalf("delete calendar event through HomeOS: %d %s", deleted.Code, deleted.Body.String())
	}
	missing := dav(http.MethodGet, eventPath, "", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("read deleted calendar event: %d %s", missing.Code, missing.Body.String())
	}
	deletedContact := dav(http.MethodDelete, contactPath, "", nil)
	if deletedContact.Code != http.StatusNoContent && deletedContact.Code != http.StatusOK {
		t.Fatalf("delete CardDAV contact through HomeOS: %d %s", deletedContact.Code, deletedContact.Body.String())
	}
	missingContact := dav(http.MethodGet, contactPath, "", nil)
	if missingContact.Code != http.StatusNotFound {
		t.Fatalf("read deleted CardDAV contact: %d %s", missingContact.Code, missingContact.Body.String())
	}
	t.Log("pinned Radicale passed HomeOS signed install, credential issuance, CalDAV/CardDAV CRUD, signed backup/restore, runtime isolation, and disposable-resource cleanup")
}

func runVdirsyncerCalendarAndContactSync(t *testing.T, parent context.Context, binary, gatewayURL, workRoot string, credential struct {
	ID       string `json:"id"`
	Password string `json:"password"`
	URL      string `json:"url"`
}) {
	t.Helper()
	if !filepath.IsAbs(binary) {
		resolved, err := exec.LookPath(binary)
		if err != nil {
			t.Fatalf("HOMEOS_VDIRSYNCER executable is unavailable: %v", err)
		}
		binary = resolved
	}
	localRoot := filepath.Join(workRoot, "vdirsyncer")
	calendarRoot := filepath.Join(localRoot, "calendar")
	contactsRoot := filepath.Join(localRoot, "contacts")
	statusRoot := filepath.Join(localRoot, "status")
	for _, directory := range []string{calendarRoot, contactsRoot, statusRoot} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatalf("create vdirsyncer test directory: %v", err)
		}
	}
	event := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//HomeOS//vdirsyncer interoperability//EN\r\nBEGIN:VEVENT\r\nUID:homeos-vdirsyncer-event-1\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261123T130000Z\r\nDTEND:20261123T133000Z\r\nSUMMARY:HomeOS vdirsyncer interoperability\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	contact := "BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//HomeOS//vdirsyncer interoperability//EN\r\nUID:homeos-vdirsyncer-contact-1\r\nFN:HomeOS vdirsyncer Contact\r\nN:Contact;vdirsyncer;HomeOS;;\r\nEND:VCARD\r\n"
	if err := os.WriteFile(filepath.Join(calendarRoot, "homeos-vdirsyncer-event-1.ics"), []byte(event), 0600); err != nil {
		t.Fatalf("write vdirsyncer local calendar fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(contactsRoot, "homeos-vdirsyncer-contact-1.vcf"), []byte(contact), 0600); err != nil {
		t.Fatalf("write vdirsyncer local contact fixture: %v", err)
	}
	config := fmt.Sprintf(`[general]
status_path = %q

[pair homeos_calendar]
a = "local_calendar"
b = "remote_calendar"
collections = null

[storage local_calendar]
type = "filesystem"
path = %q
fileext = ".ics"

[storage remote_calendar]
type = "caldav"
url = %q
username = %q
password = %q

[pair homeos_contacts]
a = "local_contacts"
b = "remote_contacts"
collections = null

[storage local_contacts]
type = "filesystem"
path = %q
fileext = ".vcf"

[storage remote_contacts]
type = "carddav"
url = %q
username = %q
password = %q
`, statusRoot, calendarRoot, gatewayURL+"/dav/homeos-household/homeos-qualification-collection/", credential.ID, credential.Password,
		contactsRoot, gatewayURL+"/dav/homeos-household/homeos-qualification-addressbook/", credential.ID, credential.Password)
	configPath := filepath.Join(localRoot, "config")
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatalf("write private vdirsyncer config: %v", err)
	}
	for _, pair := range []string{"homeos_calendar", "homeos_contacts"} {
		for _, operation := range []string{"discover", "sync"} {
			commandCtx, cancel := context.WithTimeout(parent, 90*time.Second)
			command := exec.CommandContext(commandCtx, binary, "--config", configPath, operation, pair)
			command.Env = vdirsyncerLocalOnlyEnvironment(os.Environ())
			output, err := command.CombinedOutput()
			cancel()
			if err != nil {
				safeOutput := strings.ReplaceAll(string(output), credential.Password, "[redacted]")
				t.Fatalf("vdirsyncer %s %s failed: %v: %s", operation, pair, err, safeOutput)
			}
		}
		t.Logf("vdirsyncer completed %s sync against HomeOS /dav/", pair)
	}
}

func vdirsyncerLocalOnlyEnvironment(source []string) []string {
	environment := make([]string, 0, 8)
	for _, entry := range source {
		name, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(name) {
		case "PATH", "HOME", "USER", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP":
			environment = append(environment, entry)
		}
	}
	return append(environment, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
}

func ensureCalendarDockerNamespaceEmpty(ctx context.Context) error {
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
			prefix := "calendar-"
			if resource.kind != "containers" {
				prefix = "homeos_calendar_"
			}
			if strings.HasPrefix(name, prefix) {
				return fmt.Errorf("%s resource %s already exists", resource.kind, name)
			}
		}
	}
	return nil
}

func waitCalendarHealthy(ctx context.Context, runtime compose.Runner, app manifest.Manifest) error {
	deadline := time.NewTicker(500 * time.Millisecond)
	defer deadline.Stop()
	for {
		output, err := runtime.Status(ctx, app)
		if err == nil {
			ready, readyErr := compose.AllServicesReady(output, manifest.SortedServiceNames(app), map[string]bool{"radicale": true})
			if ready {
				return nil
			}
			if readyErr != nil {
				return fmt.Errorf("Radicale did not become ready: %w (%s)", readyErr, output)
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("Radicale health check timed out: %w", ctx.Err())
		case <-deadline.C:
		}
	}
}
