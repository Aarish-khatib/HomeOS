package hostrpc

import (
	"encoding/json"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestMinecraftPlacementGateRequestValidationAndCanonicalComparison(t *testing.T) {
	now := time.Now().UTC()
	placement, err := minecraftremote.NewLocalPlacement("0123456789abcdef0123456789abcdef", "paper-main", false)
	if err != nil {
		t.Fatal(err)
	}
	state := MinecraftPlacementGateProjection(placement)
	if state.OwnerID != placement.OwnerID {
		t.Fatalf("placement gate projection owner ID = %q, want stable owner ID %q", state.OwnerID, placement.OwnerID)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	base := Request{Version: ProtocolVersion, RequestID: "gate-request-0001", IssuedAt: now,
		Operation: ProvisionMinecraftPlacementGate, MinecraftPlacementGateState: encoded}
	if err := base.Validate(now); err != nil {
		t.Fatalf("initial gate provision rejected a valid local projection: %v", err)
	}
	if !minecraftPlacementGateStateMatches(encoded, append([]byte(" \n"), encoded...)) {
		t.Fatal("gate comparison depended on JSON whitespace or formatting")
	}
	changed := state
	changed.ProfileID = "fabric-main"
	changedBytes, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	if minecraftPlacementGateStateMatches(encoded, changedBytes) {
		t.Fatal("gate comparison ignored a profile binding mismatch")
	}
	changed = state
	changed.OwnerID = "different-owner"
	changedBytes, err = json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	if minecraftPlacementGateStateMatches(encoded, changedBytes) {
		t.Fatal("gate comparison ignored a stable owner binding mismatch")
	}
	if minecraftPlacementGateStateMatches(encoded, []byte(`{"schema":1,"profileId":"paper-main","ownerId":"not-allowed"}`)) {
		t.Fatal("gate comparison accepted a noncanonical field or incomplete state")
	}
	duplicate := base
	duplicate.MinecraftPlacementGateState = []byte(`{"schema":1,"schema":1,"profileId":"paper-main","activeLocation":"local","runtimeState":"stopped","phase":"idle","epoch":1,"revision":1}`)
	if err := duplicate.Validate(now); err == nil {
		t.Fatal("gate request accepted duplicate JSON fields")
	}
	unknown := base
	unknown.MinecraftPlacementGateState = append(append([]byte(nil), encoded[:len(encoded)-1]...), []byte(`,"ownerSubject":"private-oidc-subject"}`)...)
	if err := unknown.Validate(now); err == nil {
		t.Fatal("gate request accepted an OIDC subject instead of the stable owner ID")
	}

	remotePlacement := placement
	remotePlacement.ActiveLocation = minecraftremote.LocationRemote
	remotePlacement.TargetID = "runner-1"
	remoteBytes, err := json.Marshal(MinecraftPlacementGateProjection(remotePlacement))
	if err != nil {
		t.Fatal(err)
	}
	provisionRemote := base
	provisionRemote.MinecraftPlacementGateState = remoteBytes
	if err := provisionRemote.Validate(now); err == nil {
		t.Fatal("gate provision accepted a remote placement as initial local state")
	}
	writeRemote := provisionRemote
	writeRemote.Operation = WriteMinecraftPlacementGate
	if err := writeRemote.Validate(now); err != nil {
		t.Fatalf("gate write rejected a valid remote placement projection: %v", err)
	}
	remoteStop := remotePlacement
	remoteStop.RuntimeState = minecraftremote.RuntimeUnknown
	remoteStop.Phase = minecraftremote.PhaseStoppingTarget
	remoteStop.Epoch = 2
	remoteStop.Revision = 2
	remoteStop.JobKind = minecraftremote.JobRemoteStop
	remoteStop.JobID = "11111111111111111111111111111111"
	remoteStop.PermitID = "22222222222222222222222222222222"
	remoteStop.PermitExpiresAt = now.Add(time.Minute).Unix()
	stopBytes, err := json.Marshal(MinecraftPlacementGateProjection(remoteStop))
	if err != nil {
		t.Fatal(err)
	}
	writeStop := writeRemote
	writeStop.MinecraftPlacementGateState = stopBytes
	if err := writeStop.Validate(now); err != nil {
		t.Fatalf("gate write rejected a remote-stop projection carrying its replay fence: %v", err)
	}
	returnWithPermit := remoteStop
	returnWithPermit.JobKind = minecraftremote.JobReturn
	returnBytes, err := json.Marshal(MinecraftPlacementGateProjection(returnWithPermit))
	if err != nil {
		t.Fatal(err)
	}
	writeReturn := writeRemote
	writeReturn.MinecraftPlacementGateState = returnBytes
	if err := writeReturn.Validate(now); err != nil {
		t.Fatalf("gate projection rejected a return stop carrying its signed replay fence: %v", err)
	}
	returnWithoutPermit := returnWithPermit
	returnWithoutPermit.PermitID = ""
	returnWithoutPermit.PermitExpiresAt = 0
	returnWithoutPermitBytes, err := json.Marshal(MinecraftPlacementGateProjection(returnWithoutPermit))
	if err != nil {
		t.Fatal(err)
	}
	writeReturn.MinecraftPlacementGateState = returnWithoutPermitBytes
	if err := writeReturn.Validate(now); err == nil {
		t.Fatal("return stop gate projection was accepted without a signed replay fence")
	}
	missing := base
	missing.MinecraftPlacementGateState = nil
	if err := missing.Validate(now); err == nil {
		t.Fatal("gate provision accepted a missing projection")
	}
}

func TestMinecraftPlacementGateProjectsAndRequiresExactTargetProfileForStart(t *testing.T) {
	placement, err := minecraftremote.NewLocalPlacement("0123456789abcdef0123456789abcdef", "paper-main", false)
	if err != nil {
		t.Fatal(err)
	}
	placement.ActiveLocation = minecraftremote.LocationRemote
	placement.PendingLocation = minecraftremote.LocationRemote
	placement.TargetID = "oracle-free"
	placement.TargetProfileID = "target-111111111111111111111111"
	placement.RuntimeState = minecraftremote.RuntimeStopped
	placement.Phase = minecraftremote.PhaseTargetStartAuthorized
	placement.Epoch = 2
	placement.Revision = 2
	placement.BackupID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	placement.BackupSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	placement.BackupBytes = 4096
	placement.JobKind = minecraftremote.JobOffload
	placement.JobID = "cccccccccccccccccccccccccccccccc"
	placement.PermitID = "dddddddddddddddddddddddddddddddd"
	placement.PermitExpiresAt = time.Now().Add(time.Minute).Unix()
	state := MinecraftPlacementGateProjection(placement)
	if state.TargetProfileID != placement.TargetProfileID {
		t.Fatalf("gate target profile projection = %q, want %q", state.TargetProfileID, placement.TargetProfileID)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMinecraftPlacementGateProjection(encoded); err != nil {
		t.Fatalf("exact target profile start gate rejected: %v", err)
	}
	state.TargetProfileID = ""
	encoded, err = json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMinecraftPlacementGateProjection(encoded); err == nil {
		t.Fatal("target-start gate without the exact prepared candidate was accepted")
	}
}
