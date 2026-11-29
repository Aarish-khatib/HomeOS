package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

const (
	testOwner           = "homeowner-001"
	testProfile         = "minecraft-server-profile"
	testTarget          = "oracle-node-01"
	testTargetProfileID = "target-0123456789abcdef01234567"
	testBackup          = "abcdef0123456789abcdef0123456789"
	testDigest          = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestPlacementFullOffloadAndReturn(t *testing.T) {
	placement, err := NewLocalPlacement(testOwner, testProfile, true)
	if err != nil {
		t.Fatal(err)
	}
	placement = advanceOK(t, placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
	})
	if placement.TargetID != testTarget || placement.ActiveLocation != LocationLocal || placement.RuntimeState != RuntimeUnknown {
		t.Fatalf("begin offload did not bind target and block local operations: %#v", placement)
	}
	placement = advanceOK(t, placement, ActionSourceStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true,
	})
	placement = advanceOK(t, placement, ActionBackupVerified, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, BackupVerified: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	placement = advanceOK(t, placement, ActionTargetStaged, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: placement.JobID, Epoch: placement.Epoch,
		CandidateStaged: true, TargetReady: true, TargetProfileID: testTargetProfileID, RemoteStopped: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	targetPermit, targetPermitNow := verifiedTestPermit(t, placement, LocationRemote, placement.Epoch+1)
	targetAuthorization := PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true, LocalStopped: true,
		TargetReady: true, TargetProfileID: testTargetProfileID, RemoteStopped: true, Permit: targetPermit, Now: targetPermitNow,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	}
	withoutLocalStop := targetAuthorization
	withoutLocalStop.LocalStopped = false
	if _, err := AdvancePlacement(placement, ActionAuthorizeTargetStart, withoutLocalStop); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote start permit was issued without fresh local-stop evidence: %v", err)
	}
	withoutReadyProfile := targetAuthorization
	withoutReadyProfile.TargetReady = false
	if _, err := AdvancePlacement(placement, ActionAuthorizeTargetStart, withoutReadyProfile); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote start permit was issued without a runnable target profile: %v", err)
	}
	withoutStoppedTarget := targetAuthorization
	withoutStoppedTarget.RemoteStopped = false
	if _, err := AdvancePlacement(placement, ActionAuthorizeTargetStart, withoutStoppedTarget); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote start permit was issued without stopped-target proof: %v", err)
	}
	wrongTargetProfile := targetAuthorization
	wrongTargetProfile.TargetProfileID = "target-999999999999999999999999"
	if _, err := AdvancePlacement(placement, ActionAuthorizeTargetStart, wrongTargetProfile); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote start permit accepted a stale target profile ID: %v", err)
	}
	placement = advanceOK(t, placement, ActionAuthorizeTargetStart, targetAuthorization)
	if placement.Epoch != 2 || placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeStopped || placement.Phase != PhaseTargetStartAuthorized {
		t.Fatalf("target start authorization is not fail-closed: %#v", placement)
	}
	targetDispatch := PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, Epoch: placement.Epoch, LocalStopped: true, Permit: targetPermit, Now: targetPermitNow,
	}
	withoutLocalStop = targetDispatch
	withoutLocalStop.LocalStopped = false
	if _, err := AdvancePlacement(placement, ActionTargetStartDispatched, withoutLocalStop); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote start was dispatched without fresh local-stop evidence: %v", err)
	}
	placement = advanceOK(t, placement, ActionTargetStartDispatched, targetDispatch)
	placement = advanceOK(t, placement, ActionTargetStarted, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, Epoch: placement.Epoch, Permit: targetPermit, Now: targetPermitNow,
		TargetReady: true, RemoteRunning: true, LocalStopped: true,
	})
	if placement.Phase != PhaseIdle || placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeRunning || placement.PermitID != "" {
		t.Fatalf("remote start was not finalized safely: %#v", placement)
	}

	stopJobID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	stopPermit, stopPermitNow := verifiedTestRemoteStopPermit(t, placement.OwnerID, placement.TargetID,
		placement.ProfileID, stopJobID, placement.Epoch+1)
	remoteStopEvidence := PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: testProfile, TargetID: testTarget, JobID: stopJobID, Epoch: placement.Epoch,
		OwnerConfirmed: true, LocalStopped: true, StopPermit: stopPermit, Now: stopPermitNow,
	}
	withoutLocalStop = remoteStopEvidence
	withoutLocalStop.LocalStopped = false
	if _, err := AdvancePlacement(placement, ActionBeginRemoteStop, withoutLocalStop); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote stop began without proof that local copy is stopped: %v", err)
	}
	withoutPermit := remoteStopEvidence
	withoutPermit.StopPermit = nil
	if _, err := AdvancePlacement(placement, ActionBeginRemoteStop, withoutPermit); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote stop began without a verified stop permit: %v", err)
	}
	wrongJob := remoteStopEvidence
	wrongJob.JobID = "ffffffffffffffffffffffffffffffff"
	if _, err := AdvancePlacement(placement, ActionBeginRemoteStop, wrongJob); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote stop accepted a permit for another job: %v", err)
	}
	expiredPermit := remoteStopEvidence
	expiredPermit.Now = time.Unix(stopPermit.Permit().ExpiresAtUnix, 0).UTC()
	if _, err := AdvancePlacement(placement, ActionBeginRemoteStop, expiredPermit); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote stop accepted an expired permit: %v", err)
	}
	placement = advanceOK(t, placement, ActionBeginRemoteStop, remoteStopEvidence)
	if placement.Phase != PhaseStoppingTarget || placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeUnknown ||
		placement.Epoch != 3 || placement.PermitID != stopPermit.PermitID() || placement.PermitExpiresAt != stopPermit.Permit().ExpiresAtUnix {
		t.Fatalf("remote stop did not fence the prior workload: %#v", placement)
	}
	placement = advanceOK(t, placement, ActionRemoteStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, RemoteStopped: true, LocalStopped: true,
	})
	if _, err := AdvancePlacement(placement, ActionTargetStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, RemoteStopped: true, LocalStopped: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote stop was accepted as a return migration step: %v", err)
	}
	if placement.Phase != PhaseIdle || placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeStopped ||
		placement.JobID != "" || placement.PermitID != "" || placement.PermitExpiresAt != 0 {
		t.Fatalf("remote stop did not preserve remote data ownership: %#v", placement)
	}

	remoteStartJobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	remotePermit, remotePermitNow := verifiedTestPermitForJob(t, placement, LocationRemote, placement.Epoch+1, remoteStartJobID)
	startEvidence := PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: remoteStartJobID,
		Epoch: placement.Epoch, OwnerConfirmed: true, LocalStopped: true, Permit: remotePermit, Now: remotePermitNow,
	}
	withoutLocalStop = startEvidence
	withoutLocalStop.LocalStopped = false
	if _, err := AdvancePlacement(placement, ActionBeginRemoteStart, withoutLocalStop); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote restart permit was issued without fresh local-stop evidence: %v", err)
	}
	placement = advanceOK(t, placement, ActionBeginRemoteStart, startEvidence)
	if placement.Phase != PhaseTargetStartAuthorized || placement.ActiveLocation != LocationRemote || placement.PendingLocation != LocationRemote || placement.Epoch != 4 {
		t.Fatalf("remote start was not authorized under a new epoch: %#v", placement)
	}
	if _, err := AdvancePlacement(placement, ActionBeginRemoteStart, startEvidence); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("replayed remote start authorization was accepted: %v", err)
	}
	placement = advanceOK(t, placement, ActionTargetStartDispatched, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: placement.JobID, Epoch: placement.Epoch, LocalStopped: true, Permit: remotePermit, Now: remotePermitNow,
	})
	placement = advanceOK(t, placement, ActionTargetStarted, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: placement.JobID, Epoch: placement.Epoch, Permit: remotePermit, Now: remotePermitNow,
		TargetReady: true, RemoteRunning: true, LocalStopped: true,
	})
	if placement.Phase != PhaseIdle || placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeRunning {
		t.Fatalf("remote start from a stable remote placement failed: %#v", placement)
	}

	returnJobID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	returnPermit, returnPermitNow := verifiedTestRemoteStopPermit(t, placement.OwnerID, placement.TargetID,
		placement.ProfileID, returnJobID, placement.Epoch+1)
	returnEvidence := PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: returnJobID,
		Epoch: placement.Epoch, OwnerConfirmed: true, LocalStopped: true, StopPermit: returnPermit, Now: returnPermitNow,
	}
	withoutLocalStop = returnEvidence
	withoutLocalStop.LocalStopped = false
	if _, err := AdvancePlacement(placement, ActionBeginReturn, withoutLocalStop); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("return migration began while local copy was not proven stopped: %v", err)
	}
	withoutPermit = returnEvidence
	withoutPermit.StopPermit = nil
	if _, err := AdvancePlacement(placement, ActionBeginReturn, withoutPermit); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("return migration began without a signed remote-stop permit: %v", err)
	}
	priorReturnEpoch := placement.Epoch
	placement = advanceOK(t, placement, ActionBeginReturn, returnEvidence)
	if placement.Epoch != priorReturnEpoch+1 || placement.JobKind != JobReturn || placement.Phase != PhaseStoppingTarget {
		t.Fatalf("return migration did not fence the remote stop with a fresh epoch: %#v", placement)
	}
	if placement.PermitID != returnPermit.PermitID() || placement.PermitExpiresAt != returnPermit.Permit().ExpiresAtUnix {
		t.Fatalf("return migration did not retain its exact remote-stop permit binding: %#v", placement)
	}
	if placement.BackupID != "" || placement.BackupSHA256 != "" || placement.BackupBytes != 0 {
		t.Fatalf("return migration reused the prior offload backup instead of requiring a fresh remote backup: %#v", placement)
	}
	placement = advanceOK(t, placement, ActionTargetStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, RemoteStopped: true, LocalStopped: true,
		StopPermit: returnPermit, Now: returnPermitNow,
	})
	if placement.PermitID != "" || placement.PermitExpiresAt != 0 {
		t.Fatalf("return stop permit was not consumed after target stop: %#v", placement)
	}
	returnBackup := "0123456789abcdef0123456789abcdef"
	returnDigest := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	placement = advanceOK(t, placement, ActionLocalStaged, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, BackupVerified: true, LocalReady: true,
		BackupID: returnBackup, BackupSHA256: returnDigest, BackupBytes: 8192,
	})
	localPermit, localPermitNow := verifiedTestPermit(t, placement, LocationLocal, placement.Epoch+1)
	placement = advanceOK(t, placement, ActionAuthorizeLocalStart, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true, RemoteStopped: true,
		Permit: localPermit, Now: localPermitNow, BackupID: returnBackup, BackupSHA256: returnDigest, BackupBytes: 8192,
	})
	localDispatch := PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, RemoteStopped: true, Permit: localPermit, Now: localPermitNow,
	}
	withoutRemoteStop := localDispatch
	withoutRemoteStop.RemoteStopped = false
	if _, err = AdvancePlacement(placement, ActionLocalStartDispatched, withoutRemoteStop); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("local return start was dispatched before remote stopped proof: %v", err)
	}
	placement = advanceOK(t, placement, ActionLocalStartDispatched, localDispatch)
	placement = advanceOK(t, placement, ActionLocalStarted, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, Permit: localPermit, Now: localPermitNow,
		LocalReady: true, RemoteStopped: true,
	})
	if placement.Epoch != 6 || placement.Phase != PhaseIdle || placement.ActiveLocation != LocationLocal || placement.RuntimeState != RuntimeRunning || placement.PermitID != "" {
		t.Fatalf("local return was not finalized safely: %#v", placement)
	}
}

func TestPlacementUncertainTransitionsFenceConflictingStarts(t *testing.T) {
	placement, err := NewLocalPlacement(testOwner, testProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	placement = advanceOK(t, placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
	})
	placement = advanceOK(t, placement, ActionMarkUncertain, placementEvidence(placement))
	if placement.ActiveLocation != LocationLocal || placement.RuntimeState != RuntimeUnknown || placement.Phase != PhaseUncertain {
		t.Fatalf("stop uncertainty lost the known data owner or failed to block operations: %#v", placement)
	}
	placement = advanceOK(t, placement, ActionReconcileLocalStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, LocalStopped: true, RemoteStopped: true,
	})
	if placement.Phase != PhaseIdle || placement.ActiveLocation != LocationLocal || placement.RuntimeState != RuntimeStopped {
		t.Fatalf("local stop reconciliation did not return to a safe stable state: %#v", placement)
	}

	placement = advanceOK(t, placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
	})
	placement = advanceOK(t, placement, ActionSourceStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true,
	})
	placement = advanceOK(t, placement, ActionBackupVerified, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, BackupVerified: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	placement = advanceOK(t, placement, ActionTargetStaged, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, CandidateStaged: true, TargetReady: true,
		TargetProfileID: testTargetProfileID, RemoteStopped: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	if placement.TargetProfileID != testTargetProfileID {
		t.Fatalf("ready target stage did not store its target profile identity: %#v", placement)
	}
	targetPermit, targetPermitNow := verifiedTestPermit(t, placement, LocationRemote, placement.Epoch+1)
	placement = advanceOK(t, placement, ActionAuthorizeTargetStart, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true, LocalStopped: true,
		TargetReady: true, TargetProfileID: testTargetProfileID, RemoteStopped: true, Permit: targetPermit, Now: targetPermitNow,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	placement = advanceOK(t, placement, ActionMarkUncertain, placementEvidence(placement))
	if placement.ActiveLocation != LocationUnknown || placement.RuntimeState != RuntimeUnknown || placement.PermitID != targetPermit.PermitID() {
		t.Fatalf("start uncertainty did not preserve the unresolved permit: %#v", placement)
	}
	if _, err := AdvancePlacement(placement, ActionReconcileLocalStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, Epoch: placement.Epoch, LocalStopped: true, RemoteStopped: true,
	}); !errors.Is(err, ErrMissingEvidence) && !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("reconciliation incorrectly selected local ownership: %v", err)
	}
	if _, err := AdvancePlacement(placement, ActionReconcileTargetRunning, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, TargetProfileID: "target-999999999999999999999999",
		JobID: placement.JobID, Epoch: placement.Epoch, RemoteRunning: true, TargetReady: true, LocalStopped: true,
	}); !errors.Is(err, ErrMissingEvidence) {
		t.Fatalf("running reconciliation accepted a stale target profile ID: %v", err)
	}
	placement = advanceOK(t, placement, ActionReconcileTargetRunning, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: placement.JobID,
		Epoch: placement.Epoch, RemoteRunning: true, TargetReady: true, LocalStopped: true,
	})
	if placement.Phase != PhaseIdle || placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeRunning || placement.PermitID != "" {
		t.Fatalf("remote running reconciliation failed: %#v", placement)
	}

	stopJobID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	stopPermit, stopPermitNow := verifiedTestRemoteStopPermit(t, placement.OwnerID, placement.TargetID,
		placement.ProfileID, stopJobID, placement.Epoch+1)
	placement = advanceOK(t, placement, ActionBeginRemoteStop, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, JobID: stopJobID, Epoch: placement.Epoch,
		OwnerConfirmed: true, LocalStopped: true, StopPermit: stopPermit, Now: stopPermitNow,
	})
	placement = advanceOK(t, placement, ActionMarkUncertain, placementEvidence(placement))
	if placement.Phase != PhaseUncertain || placement.JobKind != JobRemoteStop || placement.ActiveLocation != LocationRemote ||
		placement.PermitID != stopPermit.PermitID() || placement.PermitExpiresAt != stopPermit.Permit().ExpiresAtUnix {
		t.Fatalf("lost remote-stop response lost known owner or job kind: %#v", placement)
	}
	placement = advanceOK(t, placement, ActionReconcileTargetStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, Epoch: placement.Epoch, RemoteStopped: true, LocalStopped: true,
	})
	if placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeStopped || placement.Phase != PhaseIdle ||
		placement.PermitID != "" || placement.PermitExpiresAt != 0 {
		t.Fatalf("remote-stop reconciliation did not remain fenced and stopped: %#v", placement)
	}

	remoteStartJobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	remotePermit, remotePermitNow := verifiedTestPermitForJob(t, placement, LocationRemote, placement.Epoch+1, remoteStartJobID)
	placement = advanceOK(t, placement, ActionBeginRemoteStart, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: remoteStartJobID, Epoch: placement.Epoch,
		OwnerConfirmed: true, LocalStopped: true, Permit: remotePermit, Now: remotePermitNow,
	})
	placement = advanceOK(t, placement, ActionTargetStartDispatched, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, JobID: placement.JobID, Epoch: placement.Epoch,
		LocalStopped: true, Permit: remotePermit, Now: remotePermitNow,
	})
	placement = advanceOK(t, placement, ActionMarkUncertain, placementEvidence(placement))
	if placement.Phase != PhaseUncertain || placement.ActiveLocation != LocationUnknown || placement.PendingLocation != LocationRemote || placement.PermitID == "" {
		t.Fatalf("lost remote-start response did not preserve unresolved target/permit: %#v", placement)
	}
	placement = advanceOK(t, placement, ActionReconcileTargetRunning, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID, Epoch: placement.Epoch, RemoteRunning: true, TargetReady: true, LocalStopped: true,
	})
	if placement.ActiveLocation != LocationRemote || placement.RuntimeState != RuntimeRunning || placement.Phase != PhaseIdle {
		t.Fatalf("remote-start reconciliation failed: %#v", placement)
	}
}

func TestPlacementRejectsMissingOrMismatchedBindings(t *testing.T) {
	placement, err := NewLocalPlacement(testOwner, testProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = AdvancePlacement(placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: 0, OwnerConfirmed: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("missing epoch was accepted: %v", err)
	}
	if _, err = AdvancePlacement(placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: "other-profile", TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("cross-profile evidence was accepted: %v", err)
	}
	if _, err = AdvancePlacement(placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: "../bad", Epoch: placement.Epoch, OwnerConfirmed: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("invalid target ID was accepted: %v", err)
	}
}

func TestPlacementEpochAndRevisionOverflowFailClosed(t *testing.T) {
	const maxUint64 = ^uint64(0)
	remotePlacement := Placement{
		OwnerID: testOwner, ProfileID: testProfile, ActiveLocation: LocationRemote, TargetID: testTarget,
		RuntimeState: RuntimeRunning, Phase: PhaseIdle, Epoch: maxUint64, Revision: 1,
	}
	if err := ValidatePlacement(remotePlacement); err != nil {
		t.Fatalf("valid max-epoch placement rejected: %v", err)
	}
	stopJobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdvancePlacement(remotePlacement, ActionBeginRemoteStop, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: stopJobID, Epoch: maxUint64,
		OwnerConfirmed: true, LocalStopped: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("remote stop wrapped a maximum epoch: %v", err)
	}
	returnPlacement := remotePlacement
	returnPlacement.JobKind = ""
	returnJobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdvancePlacement(returnPlacement, ActionBeginReturn, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: returnJobID, Epoch: maxUint64,
		OwnerConfirmed: true, LocalStopped: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("return migration wrapped a maximum epoch: %v", err)
	}

	localPlacement, err := NewLocalPlacement(testOwner, testProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	localPlacement.Revision = maxUint64
	offloadJobID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdvancePlacement(localPlacement, ActionBeginOffload, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: offloadJobID, Epoch: localPlacement.Epoch, OwnerConfirmed: true,
	}); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("placement wrapped a maximum revision: %v", err)
	}
}

func TestPlacementRejectsInvalidPhasesAndEmptyStartPermits(t *testing.T) {
	placement, err := NewLocalPlacement(testOwner, testProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	invalid := placement
	invalid.Phase = "unrecognized"
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("unknown phase was accepted: %v", err)
	}
	invalid = placement
	invalid.RuntimeState = "crashed"
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("unknown runtime was accepted: %v", err)
	}
	invalid = placement
	invalid.TargetID = testTarget
	invalid.ActiveLocation = LocationRemote
	invalid.Phase = PhaseTargetStartAuthorized
	invalid.PermitID = ""
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("authorized start without a permit was accepted: %v", err)
	}
	invalid = placement
	invalid.TargetID = testTarget
	invalid.JobID = "11111111111111111111111111111111"
	invalid.ActiveLocation = LocationLocal
	invalid.PendingLocation = LocationLocal
	invalid.Phase = PhaseTargetStartAuthorized
	invalid.PermitID = "0123456789abcdef0123456789abcdef"
	invalid.PermitExpiresAt = 1_800_000_120
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("target-start phase with local placement was accepted: %v", err)
	}
	invalid = placement
	invalid.TargetID = testTarget
	invalid.JobID = "11111111111111111111111111111111"
	invalid.ActiveLocation = LocationLocal
	invalid.Phase = PhaseStagingReturn
	invalid.RuntimeState = RuntimeStopped
	invalid.JobKind = JobOffload
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("return staging phase with local placement was accepted: %v", err)
	}
	invalid = placement
	invalid.TargetID = testTarget
	invalid.JobID = "11111111111111111111111111111111"
	invalid.ActiveLocation = LocationRemote
	invalid.Phase = PhaseStoppingTarget
	invalid.RuntimeState = RuntimeUnknown
	invalid.JobKind = JobOffload
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("offload job was accepted in the remote stop phase: %v", err)
	}
	invalid = placement
	invalid.TargetID = testTarget
	invalid.JobID = "11111111111111111111111111111111"
	invalid.ActiveLocation = LocationRemote
	invalid.Phase = PhaseStoppingTarget
	invalid.RuntimeState = RuntimeUnknown
	invalid.JobKind = JobReturn
	invalid.PermitID = "0123456789abcdef0123456789abcdef"
	invalid.PermitExpiresAt = 1_800_000_120
	if err = validatePlacement(invalid); err != nil {
		t.Fatalf("return stop phase rejected its bound permit: %v", err)
	}
	invalid.PermitID = ""
	invalid.PermitExpiresAt = 0
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("return stop phase without its signed permit was accepted: %v", err)
	}
	invalid.PermitID = "0123456789abcdef0123456789abcdef"
	invalid.PermitExpiresAt = 1_800_000_120
	invalid.JobKind = JobRemoteStop
	if err = validatePlacement(invalid); err != nil {
		t.Fatalf("remote-stop phase rejected its bound permit: %v", err)
	}
	invalid.Phase = PhaseUncertain
	if err = validatePlacement(invalid); err != nil {
		t.Fatalf("uncertain remote-stop phase did not preserve its retry binding: %v", err)
	}
	validUncertainStop := invalid
	invalid.PermitID = ""
	invalid.PermitExpiresAt = 0
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("uncertain remote-stop phase without a permit was accepted: %v", err)
	}
	invalid = validUncertainStop
	invalid.ActiveLocation = LocationUnknown
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("uncertain remote-stop phase without known remote ownership was accepted: %v", err)
	}
	invalid = validUncertainStop
	invalid.JobKind = JobReturn
	if err = validatePlacement(invalid); err != nil {
		t.Fatalf("uncertain return phase did not preserve its signed stop binding: %v", err)
	}
	invalid.PermitID = ""
	invalid.PermitExpiresAt = 0
	if err = validatePlacement(invalid); !errors.Is(err, ErrInvalidPlacement) {
		t.Fatalf("uncertain return phase without its signed stop binding was accepted: %v", err)
	}
}

func TestPlacementRequiresMatchingStagedBackupAndPermit(t *testing.T) {
	placement, err := NewLocalPlacement(testOwner, testProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	placement = advanceOK(t, placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
	})
	placement = advanceOK(t, placement, ActionSourceStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true,
	})
	placement = advanceOK(t, placement, ActionBackupVerified, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, BackupVerified: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	if _, err = AdvancePlacement(placement, ActionTargetStaged, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: placement.JobID, Epoch: placement.Epoch,
		TargetReady: true, RemoteStopped: true, BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	}); !errors.Is(err, ErrMissingEvidence) {
		t.Fatalf("target readiness was accepted as candidate-staged evidence: %v", err)
	}
	if _, err = AdvancePlacement(placement, ActionTargetStaged, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: placement.JobID, Epoch: placement.Epoch, CandidateStaged: true,
		BackupID: "11111111111111111111111111111111", BackupSHA256: testDigest, BackupBytes: 4096,
	}); !errors.Is(err, ErrMissingEvidence) {
		t.Fatalf("mismatched staged backup ID was accepted: %v", err)
	}
	if _, err = AdvancePlacement(placement, ActionTargetStaged, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: placement.JobID, Epoch: placement.Epoch, CandidateStaged: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	}); !errors.Is(err, ErrMissingEvidence) {
		t.Fatalf("target staging completed without proving the remote server stopped: %v", err)
	}
	placement = advanceOK(t, placement, ActionTargetStaged, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, CandidateStaged: true, RemoteStopped: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	if _, err = AdvancePlacement(placement, ActionAuthorizeTargetStart, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, JobID: placement.JobID, Epoch: placement.Epoch, OwnerConfirmed: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("start authorization without a one-use permit was accepted: %v", err)
	}
	stageOnlyPermit, stageOnlyPermitNow := verifiedTestPermitForJobAndTargetProfile(t, placement, LocationRemote,
		placement.Epoch+1, placement.JobID, testTargetProfileID)
	if _, err = AdvancePlacement(placement, ActionAuthorizeTargetStart, PlacementEvidence{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, TargetProfileID: testTargetProfileID,
		JobID: placement.JobID, Epoch: placement.Epoch, OwnerConfirmed: true, LocalStopped: true,
		TargetReady: true, RemoteStopped: true, Permit: stageOnlyPermit, Now: stageOnlyPermitNow,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("installing-only target receipt authorized start: %v", err)
	}
}

func TestPlacementAbortBeforeStartRequiresBothCopiesStopped(t *testing.T) {
	placement, err := NewLocalPlacement(testOwner, testProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	placement = advanceOK(t, placement, ActionBeginOffload, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
	})
	placement = advanceOK(t, placement, ActionSourceStopped, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true,
	})
	placement = advanceOK(t, placement, ActionBackupVerified, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, BackupVerified: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	placement = advanceOK(t, placement, ActionTargetStaged, PlacementEvidence{
		ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, CandidateStaged: true, TargetReady: true,
		TargetProfileID: testTargetProfileID, RemoteStopped: true,
		BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
	})
	base := PlacementEvidence{OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget,
		TargetProfileID: testTargetProfileID, JobID: placement.JobID, Epoch: placement.Epoch, LocalStopped: true}
	if _, err := AdvancePlacement(placement, ActionAbortBeforeStart, base); !errors.Is(err, ErrMissingEvidence) {
		t.Fatalf("abort released local ownership without remote-stopped evidence: %v", err)
	}
	remoteStopped := base
	remoteStopped.RemoteStopped = true
	localRunning := remoteStopped
	localRunning.LocalStopped = false
	if _, err := AdvancePlacement(placement, ActionAbortBeforeStart, localRunning); !errors.Is(err, ErrMissingEvidence) {
		t.Fatalf("abort released placement while the local copy was not stopped: %v", err)
	}
	placement = advanceOK(t, placement, ActionAbortBeforeStart, remoteStopped)
	if placement.Phase != PhaseIdle || placement.ActiveLocation != LocationLocal || placement.RuntimeState != RuntimeStopped || placement.JobID != "" {
		t.Fatalf("abort did not release into a safe local stopped placement: %#v", placement)
	}
	if placement.TargetProfileID != "" {
		t.Fatalf("pre-start abort retained a stale target profile ID: %#v", placement)
	}
}

func TestPlacementAbortRequiresRemoteStoppedEvidenceInEveryPrestartPhase(t *testing.T) {
	phases := []struct {
		name  string
		stage int
	}{
		{name: string(PhaseStoppingSource), stage: 0},
		{name: string(PhaseSnapshotting), stage: 1},
		{name: string(PhaseStagingTarget), stage: 2},
		{name: string(PhaseTargetStaged), stage: 3},
	}
	for _, phase := range phases {
		t.Run(phase.name, func(t *testing.T) {
			placement, err := NewLocalPlacement(testOwner, testProfile, false)
			if err != nil {
				t.Fatal(err)
			}
			placement = advanceOK(t, placement, ActionBeginOffload, PlacementEvidence{
				ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, OwnerConfirmed: true,
			})
			if phase.stage >= 1 {
				placement = advanceOK(t, placement, ActionSourceStopped, PlacementEvidence{
					ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, SourceStopped: true, LocalStopped: true,
				})
			}
			if phase.stage >= 2 {
				placement = advanceOK(t, placement, ActionBackupVerified, PlacementEvidence{
					ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, BackupVerified: true,
					BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
				})
			}
			if phase.stage >= 3 {
				placement = advanceOK(t, placement, ActionTargetStaged, PlacementEvidence{
					ProfileID: testProfile, TargetID: testTarget, Epoch: placement.Epoch, CandidateStaged: true, RemoteStopped: true,
					BackupID: testBackup, BackupSHA256: testDigest, BackupBytes: 4096,
				})
			}
			if placement.Phase != PlacementPhase(phase.name) {
				t.Fatalf("fixture phase = %q, want %q", placement.Phase, phase.name)
			}
			evidence := PlacementEvidence{
				OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget,
				JobID: placement.JobID, Epoch: placement.Epoch, LocalStopped: true,
			}
			if _, err := AdvancePlacement(placement, ActionAbortBeforeStart, evidence); !errors.Is(err, ErrMissingEvidence) {
				t.Fatalf("abort from %s accepted without remote-stop evidence: %v", phase.name, err)
			}
		})
	}
}

func advanceOK(t *testing.T, current Placement, action PlacementAction, evidence PlacementEvidence) Placement {
	t.Helper()
	if evidence.OwnerID == "" {
		evidence.OwnerID = current.OwnerID
	}
	if evidence.JobID == "" {
		if current.JobID != "" {
			evidence.JobID = current.JobID
		} else if action == ActionBeginOffload || action == ActionBeginReturn || action == ActionBeginRemoteStop {
			var err error
			evidence.JobID, err = NewStartPermitID()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if evidence.ProfileID == "" {
		evidence.ProfileID = current.ProfileID
	}
	if evidence.TargetID == "" && current.TargetID != "" {
		evidence.TargetID = current.TargetID
	}
	if evidence.Epoch == 0 {
		evidence.Epoch = current.Epoch
	}
	next, err := AdvancePlacement(current, action, evidence)
	if err != nil {
		t.Fatalf("AdvancePlacement(%q) failed: %v", action, err)
	}
	if next.Revision != current.Revision+1 {
		t.Fatalf("revision did not advance once: old=%d next=%d", current.Revision, next.Revision)
	}
	return next
}

func placementEvidence(current Placement) PlacementEvidence {
	return PlacementEvidence{OwnerID: current.OwnerID, ProfileID: current.ProfileID, TargetID: current.TargetID,
		TargetProfileID: current.TargetProfileID, JobID: current.JobID, Epoch: current.Epoch}
}

func verifiedTestPermit(t *testing.T, placement Placement, location PlacementLocation, epoch uint64) (*VerifiedStartPermit, time.Time) {
	t.Helper()
	return verifiedTestPermitForJob(t, placement, location, epoch, placement.JobID)
}

func verifiedTestPermitForJob(t *testing.T, placement Placement, location PlacementLocation, epoch uint64, jobID string) (*VerifiedStartPermit, time.Time) {
	return verifiedTestPermitForJobAndTargetProfile(t, placement, location, epoch, jobID)
}

func verifiedTestPermitForJobAndTargetProfile(t *testing.T, placement Placement, location PlacementLocation, epoch uint64,
	jobID string, explicitTargetProfileID ...string) (*VerifiedStartPermit, time.Time) {
	t.Helper()
	if len(explicitTargetProfileID) > 1 {
		t.Fatal("multiple target profile IDs supplied")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	permitID, err := NewStartPermitID()
	if err != nil {
		t.Fatal(err)
	}
	if !manifestIDPattern.MatchString(jobID) {
		t.Fatal("placement has no valid transaction job ID")
	}
	issuedAt := time.Unix(1_800_000_000, 0).UTC()
	now := issuedAt.Add(time.Second)
	targetProfileID := ""
	if location == LocationRemote {
		targetProfileID = placement.TargetProfileID
		if len(explicitTargetProfileID) == 1 {
			targetProfileID = explicitTargetProfileID[0]
		}
	} else if len(explicitTargetProfileID) == 1 {
		t.Fatal("local start permit cannot bind a target profile ID")
	}
	permit, err := NewStartPermit(testOwner, testProfile, testTarget, location, jobID, epoch, issuedAt,
		issuedAt.Add(MaxStartPermitLifetime), permitID, publicKey, targetProfileID)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignStartPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyStartPermit(permit, signature, publicKey, StartPermitExpectation{
		OwnerID: testOwner, ProfileID: testProfile, TargetID: testTarget, StartLocation: string(location), JobID: jobID, Epoch: epoch,
		TargetProfileID: targetProfileID,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return &verified, now
}

func verifiedTestRemoteStopPermit(t *testing.T, ownerID, targetID, profileID, jobID string, epoch uint64) (*VerifiedRemoteStopPermit, time.Time) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	permitID, err := NewRemoteStopPermitID()
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Unix(1_800_000_000, 0).UTC()
	now := issuedAt.Add(time.Second)
	permit, err := NewRemoteStopPermit(ownerID, targetID, profileID, jobID, epoch, issuedAt,
		issuedAt.Add(MaxRemoteStopPermitLifetime), permitID, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignRemoteStopPermit(permit, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyRemoteStopPermit(permit, signature, publicKey, RemoteStopPermitExpectation{
		OwnerID: ownerID, TargetID: targetID, ProfileID: profileID, JobID: jobID, Epoch: epoch,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return &verified, now
}
