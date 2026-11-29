package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homeos/internal/catalog"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

func TestInstallPlanExecutorRunsVerifiedDependencyPlan(t *testing.T) {
	ctx := context.Background()
	repository, app, cache, keys, indexDigest, packageDigest := preparedInstallPlan(t, ctx, false)
	defer repository.Close()
	plan, created, err := repository.CreateInstallPlan(ctx, store.CreateInstallPlanInput{ID: "plan-success", RequestKey: "plan-success-key", RequestedBy: "owner-1",
		SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
		Steps:  []store.InstallPlanStepInput{{PackageDigest: packageDigest, Manifest: app}},
		Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 4}})
	if err != nil || !created {
		t.Fatalf("CreateInstallPlan() = %#v, %v, %v", plan, created, err)
	}
	host := &planTestHost{status: []byte(`[{"Service":"web","State":"running"}]`)}
	executor := InstallPlanExecutor{Store: repository, Host: host, CacheDirectory: cache, TrustedCatalogKeys: keys, HealthPollInterval: time.Millisecond}
	if err := executor.Execute(ctx, plan.ID); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	completed, err := repository.GetInstallPlan(ctx, plan.ID)
	if err != nil || completed.State != "succeeded" {
		t.Fatalf("plan = %#v, err=%v", completed, err)
	}
	installed, err := repository.GetApp(ctx, app.AppID)
	if err != nil || installed.State != "running" {
		t.Fatalf("app = %#v, err=%v", installed, err)
	}
	if len(host.operations) != 2 || host.operations[0] != hostrpc.InstallApp || host.operations[1] != hostrpc.ReadAppStatus {
		t.Fatalf("runtime operations = %#v", host.operations)
	}
	if _, exists, err := repository.GetInstallPlanClaim(ctx, app.AppID); err != nil || exists {
		t.Fatalf("successful plan retained app claim: exists=%v err=%v", exists, err)
	}
	audit, err := repository.ListAudit(ctx, 10)
	if err != nil || len(audit) != 2 || audit[0].Action != "catalog.install-plan" || audit[0].Result != "success" {
		t.Fatalf("audit = %#v, err=%v", audit, err)
	}
}

func TestInstallPlanExecutorCompensatesFailureAndRetainsClaimIfCleanupFails(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		name := "rollback-completes"
		if cleanupFails {
			name = "rollback-needs-reconciliation"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			repository, app, cache, keys, indexDigest, packageDigest := preparedInstallPlan(t, ctx, true)
			defer repository.Close()
			plan, _, err := repository.CreateInstallPlan(ctx, store.CreateInstallPlanInput{ID: strings.Repeat("f", 32), RequestKey: "plan-fail-key", RequestedBy: "owner-1",
				SourceID: "homeos-default", IndexDigest: indexDigest, IndexGeneration: 1,
				Steps:  []store.InstallPlanStepInput{{PackageDigest: packageDigest, Manifest: app}},
				Budget: manifest.Resources{MaxMemoryMiB: 2048, MaxDiskMiB: 4096, CPUCores: 4}})
			if err != nil {
				t.Fatal(err)
			}
			host := &planTestHost{failInstall: true, failRemove: cleanupFails}
			executor := InstallPlanExecutor{Store: repository, Host: host, CacheDirectory: cache, TrustedCatalogKeys: keys, HealthPollInterval: time.Millisecond}
			if err := executor.Execute(ctx, plan.ID); err == nil {
				t.Fatal("Execute() succeeded despite host install failure")
			} else if !cleanupFails && !strings.Contains(err.Error(), "simulated partial compose startup") {
				t.Fatalf("Execute() unexpected failure: %v", err)
			}
			completed, err := repository.GetInstallPlan(ctx, plan.ID)
			if err != nil {
				t.Fatal(err)
			}
			claim, claimed, err := repository.GetInstallPlanClaim(ctx, app.AppID)
			if err != nil {
				t.Fatal(err)
			}
			if cleanupFails {
				if completed.State != "needs-reconciliation" || !claimed || claim != plan.ID {
					t.Fatalf("uncertain rollback released claim: plan=%#v claim=(%q,%v)", completed, claim, claimed)
				}
				host.failRemove = false
				if err := repository.BeginInstallPlanReconciliation(ctx, plan.ID, "owner-1"); err != nil {
					t.Fatalf("BeginInstallPlanReconciliation() error = %v", err)
				}
				if err := executor.ReconcileRollback(ctx, plan.ID); err != nil {
					t.Fatalf("ReconcileRollback() error = %v", err)
				}
				completed, err = repository.GetInstallPlan(ctx, plan.ID)
				if err != nil || completed.State != "rolled-back" {
					t.Fatalf("reconciled plan = %#v, err=%v", completed, err)
				}
				if _, claimed, err := repository.GetInstallPlanClaim(ctx, app.AppID); err != nil || claimed {
					t.Fatalf("confirmed reconciliation retained app claim: claimed=%v err=%v", claimed, err)
				}
			} else {
				if completed.State != "rolled-back" || claimed {
					t.Fatalf("completed rollback state=%q claim exists=%v", completed.State, claimed)
				}
				appRecord, err := repository.GetApp(ctx, app.AppID)
				if err != nil || appRecord.State != "staged" {
					t.Fatalf("app after rollback = %#v, err=%v", appRecord, err)
				}
			}
		})
	}
}

type planTestHost struct {
	operations  []hostrpc.Operation
	status      []byte
	failInstall bool
	failRemove  bool
}

func (h *planTestHost) Call(_ context.Context, operation hostrpc.Operation, _ *manifest.Manifest, _ string) (hostrpc.Response, error) {
	h.operations = append(h.operations, operation)
	if operation == hostrpc.InstallApp && h.failInstall {
		return hostrpc.Response{}, errors.New("simulated partial compose startup")
	}
	if operation == hostrpc.CleanupApp && h.failRemove {
		return hostrpc.Response{}, errors.New("simulated compose cleanup failure")
	}
	if operation == hostrpc.ReadAppStatus {
		return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true, Output: h.status}, nil
	}
	return hostrpc.Response{Version: hostrpc.ProtocolVersion, OK: true}, nil
}

func preparedInstallPlan(t *testing.T, ctx context.Context, fail bool) (*store.Store, manifest.Manifest, string, []catalog.TrustedKey, string, string) {
	t.Helper()
	private := make([]byte, ed25519.PrivateKeySize)
	public, generated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(private, generated)
	keys := []catalog.TrustedKey{{SourceID: "homeos-default", Public: public}}
	verifier, err := catalog.NewVerifier(keys)
	if err != nil {
		t.Fatal(err)
	}
	app := lifecycleManifest(t)
	if fail {
		app.AppID = "demo-fail"
	}
	now := time.Now().UTC().Truncate(time.Second)
	packageBytes, err := catalog.SignPackage(mustJSON(t, app), "homeos-default", ed25519.PrivateKey(private), now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	packageSum := sha256.Sum256(packageBytes)
	packageDigest := "sha256:" + hex.EncodeToString(packageSum[:])
	entry := catalog.IndexEntry{AppID: app.AppID, Version: app.Version, PackageDigest: packageDigest}
	indexBytes, err := catalog.SignIndex([]catalog.IndexEntry{entry}, "homeos-default", 1, ed25519.PrivateKey(private), now, now.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(bundle, "packages"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "index.json"), indexBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "packages", strings.TrimPrefix(packageDigest, "sha256:")+".hospkg"), packageBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.PutUser(ctx, store.User{Subject: "owner-1", DisplayName: "Owner"}); err != nil {
		repository.Close()
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "catalog-cache")
	imported, err := catalog.ImportBundle(ctx, bundle, cache, verifier, repository, now.Add(time.Minute))
	if err != nil {
		repository.Close()
		t.Fatal(err)
	}
	return repository, app, cache, keys, imported.IndexDigest, packageDigest
}

func mustJSON(t *testing.T, app manifest.Manifest) []byte {
	t.Helper()
	encoded, err := json.Marshal(app)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
