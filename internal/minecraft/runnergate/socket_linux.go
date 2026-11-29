//go:build linux

// Package runnergate provides the target-side root-owned verifier socket for
// one exact HomeOS remote-stop permit and a read-only placement snapshot.
package runnergate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/minecraft/runnertrust"
)

const (
	DefaultSocketPath = "/run/homeos-minecraft-runner-stop/control.sock"
	maxRequestBytes   = 4096
	maxResponseBytes  = 2048
	requestTimeout    = 15 * time.Second
	stopTimeout       = 45 * time.Second
	statusTimeout     = 10 * time.Second
)

var (
	ErrUnavailable = errors.New("Minecraft remote-stop gate is unavailable")
	requestIDRE    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	profileIDRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,31}$`)
	targetIDRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	jobIDRE        = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type GateController interface {
	ReadMinecraftPlacementGate(context.Context) (hostrpc.MinecraftPlacementGateState, error)
	InstallMinecraftRemoteStopGate(context.Context, minecraftremote.RemoteStopPermit) error
	StopSelected(context.Context, string, string, string, uint64, string) error
	CompleteMinecraftRemoteStopGate(context.Context, minecraftremote.RemoteStopPermit) error
	StatusSelected(context.Context, string, string, string, uint64) (hostrpc.MinecraftRunnerStatusObservation, error)
}

type request struct {
	Version   int                               `json:"version"`
	RequestID string                            `json:"requestId"`
	Operation string                            `json:"operation"`
	ProfileID string                            `json:"profileId,omitempty"`
	TargetID  string                            `json:"targetId,omitempty"`
	JobID     string                            `json:"jobId,omitempty"`
	Epoch     uint64                            `json:"epoch,omitempty"`
	Permit    *minecraftremote.RemoteStopPermit `json:"permit,omitempty"`
	Signature string                            `json:"signature,omitempty"`
}

type response struct {
	Version        int       `json:"version"`
	RequestID      string    `json:"requestId"`
	OK             bool      `json:"ok"`
	State          string    `json:"state,omitempty"`
	ErrorCode      string    `json:"errorCode,omitempty"`
	ProfileID      string    `json:"profileId,omitempty"`
	TargetID       string    `json:"targetId,omitempty"`
	ActiveLocation string    `json:"activeLocation,omitempty"`
	RuntimeState   string    `json:"runtimeState,omitempty"`
	Phase          string    `json:"phase,omitempty"`
	Epoch          uint64    `json:"epoch,omitempty"`
	Revision       uint64    `json:"revision,omitempty"`
	JobID          string    `json:"jobId,omitempty"`
	ObservedAt     time.Time `json:"observedAt,omitempty"`
	HealthState    string    `json:"healthState,omitempty"`
}

// Server exposes only `read-placement` and `stop-selected` to the dedicated
// runner UID. The permit signature is checked against the separate root-owned
// placement-authority pin before any gate write or Hearthside stop call.
type Server struct {
	SocketPath string
	TrustPath  string
	AllowedUID uint32
	AllowedGID uint32
	Controller GateController
	Now        func() time.Time
}

func (server Server) Serve(ctx context.Context) error {
	if ctx == nil || server.Controller == nil || server.AllowedUID == 0 || server.AllowedGID == 0 ||
		!filepath.IsAbs(server.SocketPath) || filepath.Clean(server.SocketPath) != server.SocketPath ||
		!filepath.IsAbs(server.TrustPath) || filepath.Clean(server.TrustPath) != server.TrustPath {
		return ErrUnavailable
	}
	if server.Now == nil {
		server.Now = time.Now
	}
	if unix.Geteuid() != 0 {
		return ErrUnavailable
	}
	if err := prepareSocketDirectory(filepath.Dir(server.SocketPath), server.AllowedGID); err != nil {
		return err
	}
	if err := removeStaleSocket(server.SocketPath, server.AllowedGID); err != nil {
		return err
	}
	listener, err := net.Listen("unix", server.SocketPath)
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		_ = listener.Close()
		removeSocketInode(server.SocketPath, server.AllowedGID)
	}()
	if err := os.Chown(server.SocketPath, 0, int(server.AllowedGID)); err != nil || os.Chmod(server.SocketPath, 0660) != nil || !validSocket(server.SocketPath, server.AllowedGID) {
		return ErrUnavailable
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	semaphore := make(chan struct{}, 4)
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return ErrUnavailable
		}
		select {
		case semaphore <- struct{}{}:
			go func(connection net.Conn) {
				defer func() { <-semaphore; _ = connection.Close() }()
				server.handle(ctx, connection)
			}(connection)
		default:
			_ = connection.Close()
		}
	}
}

func (server Server) handle(ctx context.Context, connection net.Conn) {
	_ = connection.SetReadDeadline(time.Now().Add(requestTimeout))
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok || !server.peerAllowed(unixConnection) {
		return
	}
	encoded, err := io.ReadAll(io.LimitReader(connection, maxRequestBytes+1))
	if err != nil || len(encoded) == 0 || len(encoded) > maxRequestBytes || manifest.ValidateJSON(encoded) != nil {
		clear(encoded)
		return
	}
	defer clear(encoded)
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var input request
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || !requestIDRE.MatchString(input.RequestID) || input.Version != 1 {
		return
	}
	reply := response{Version: 1, RequestID: input.RequestID}
	switch input.Operation {
	case "read-placement":
		if input.ProfileID == "" || !profileIDRE.MatchString(input.ProfileID) || input.Permit != nil || input.Signature != "" {
			reply.ErrorCode = "invalid_request"
			break
		}
		state, readErr := server.Controller.ReadMinecraftPlacementGate(ctx)
		if readErr != nil || state.ProfileID != input.ProfileID {
			reply.ErrorCode = "placement_unavailable"
			break
		}
		reply.OK = true
		reply.ProfileID = state.ProfileID
		reply.TargetID = state.TargetID
		reply.ActiveLocation = string(state.ActiveLocation)
		reply.RuntimeState = string(state.RuntimeState)
		reply.Phase = string(state.Phase)
		reply.Epoch = state.Epoch
		reply.Revision = state.Revision
	case "stop-selected":
		if input.ProfileID != "" || input.Permit == nil || input.Signature == "" {
			reply.ErrorCode = "invalid_request"
			break
		}
		if server.stop(input) != nil {
			reply.ErrorCode = "operation_failed"
			break
		}
		reply.OK = true
		reply.State = "stopped"
	case "status-selected":
		if !exactObjectFields(encoded, "version", "requestId", "operation", "profileId", "targetId", "jobId", "epoch") ||
			input.Permit != nil || input.Signature != "" || !profileIDRE.MatchString(input.ProfileID) ||
			!targetIDRE.MatchString(input.TargetID) || input.TargetID == "local" ||
			!jobIDRE.MatchString(input.JobID) || input.Epoch == 0 || input.Epoch > math.MaxInt64 {
			reply.ErrorCode = "invalid_request"
			break
		}
		observed, statusErr := server.statusSelected(ctx, input)
		if statusErr != nil {
			reply.ErrorCode = "status_unavailable"
			break
		}
		reply.OK = true
		reply.ProfileID = observed.ProfileID
		reply.TargetID = observed.TargetID
		reply.JobID = observed.WorkflowID
		reply.Epoch = observed.Epoch
		reply.ObservedAt = observed.ObservedAt.UTC()
		reply.RuntimeState = observed.RuntimeState
		reply.HealthState = observed.HealthState
	default:
		reply.ErrorCode = "invalid_request"
	}
	encodedReply, err := json.Marshal(reply)
	if err != nil || len(encodedReply) == 0 || len(encodedReply) > maxResponseBytes {
		return
	}
	_ = connection.SetWriteDeadline(time.Now().Add(requestTimeout))
	_, _ = connection.Write(encodedReply)
	clear(encodedReply)
}

func exactObjectFields(encoded []byte, expected ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(encoded, &object) != nil || len(object) != len(expected) {
		return false
	}
	for _, field := range expected {
		if _, ok := object[field]; !ok {
			return false
		}
	}
	return true
}

func (server Server) statusSelected(parent context.Context, input request) (hostrpc.MinecraftRunnerStatusObservation, error) {
	if parent == nil || server.Controller == nil || server.AllowedUID == 0 || server.AllowedGID == 0 ||
		!profileIDRE.MatchString(input.ProfileID) || !targetIDRE.MatchString(input.TargetID) || input.TargetID == "local" ||
		!jobIDRE.MatchString(input.JobID) || input.Epoch == 0 || input.Epoch > math.MaxInt64 {
		return hostrpc.MinecraftRunnerStatusObservation{}, ErrUnavailable
	}
	_, pinnedKey, err := runnertrust.Load(server.TrustPath, input.TargetID)
	if err != nil {
		return hostrpc.MinecraftRunnerStatusObservation{}, ErrUnavailable
	}
	clear(pinnedKey)
	ctx, cancel := context.WithTimeout(parent, statusTimeout)
	defer cancel()
	observed, err := server.Controller.StatusSelected(ctx, input.ProfileID, input.TargetID, input.JobID, input.Epoch)
	if err != nil || !validTargetStatusObservation(observed, input) {
		return hostrpc.MinecraftRunnerStatusObservation{}, ErrUnavailable
	}
	return observed, nil
}

func validTargetStatusObservation(observed hostrpc.MinecraftRunnerStatusObservation, input request) bool {
	return observed.ProfileID == input.ProfileID && observed.TargetID == input.TargetID &&
		observed.WorkflowID == input.JobID && observed.Epoch == input.Epoch &&
		validTargetObservedAt(observed.ObservedAt) &&
		(observed.RuntimeState == "running" || observed.RuntimeState == "stopped" || observed.RuntimeState == "unknown") &&
		(observed.HealthState == "ready" || observed.HealthState == "unready" || observed.HealthState == "unknown") &&
		(observed.RuntimeState != "running" || observed.HealthState == "ready")
}

func validTargetObservedAt(observedAt time.Time) bool {
	return !observedAt.IsZero() && observedAt.Year() >= 2020 && observedAt.Year() <= 2200
}

func (server Server) stop(input request) error {
	pin, publicKey, err := runnertrust.Load(server.TrustPath, input.Permit.TargetID)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(publicKey)
	if pin.KeyID != input.Permit.SigningKeyID {
		return ErrUnavailable
	}
	verified, err := minecraftremote.VerifyRemoteStopPermit(*input.Permit, input.Signature, publicKey,
		minecraftremote.RemoteStopPermitExpectation{OwnerID: input.Permit.OwnerID, TargetID: pin.TargetID,
			ProfileID: input.Permit.ProfileID, JobID: input.Permit.JobID, Epoch: input.Permit.Epoch}, server.Now().UTC())
	if err != nil || !verified.Matches(input.Permit.OwnerID, pin.TargetID, input.Permit.ProfileID, input.Permit.JobID, input.Permit.Epoch) ||
		!verified.SignatureMatches(input.Signature) || verified.Permit() != *input.Permit {
		return ErrUnavailable
	}
	callCtx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	if err := server.Controller.InstallMinecraftRemoteStopGate(callCtx, *input.Permit); err != nil {
		return ErrUnavailable
	}
	if !verified.ValidAt(server.Now().UTC()) {
		return ErrUnavailable
	}
	if err := server.Controller.StopSelected(callCtx, input.Permit.ProfileID, pin.TargetID, input.Permit.JobID,
		input.Permit.Epoch, input.Permit.PermitID); err != nil {
		return ErrUnavailable
	}
	if err := server.Controller.CompleteMinecraftRemoteStopGate(callCtx, *input.Permit); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Client is the runner's narrow Unix socket peer. Stop retries must carry the
// identical signed permit; this client never replaces an expired permit.
type Client struct {
	SocketPath string
	TargetID   string
	Now        func() time.Time
}

type PlacementObservation struct {
	ProfileID      string
	TargetID       string
	ActiveLocation string
	RuntimeState   string
	Phase          string
	Epoch          uint64
	Revision       uint64
}

func (client Client) ReadPlacement(ctx context.Context, profileID string) (hostrpc.MinecraftPlacementGateState, error) {
	if !profileIDRE.MatchString(profileID) {
		return hostrpc.MinecraftPlacementGateState{}, ErrUnavailable
	}
	input := request{Version: 1, RequestID: newRequestID(), Operation: "read-placement", ProfileID: profileID}
	reply, err := client.call(ctx, input)
	if err != nil || !reply.OK || reply.ErrorCode != "" || reply.ProfileID != profileID ||
		!profileIDRE.MatchString(reply.ProfileID) || reply.Epoch == 0 || reply.Revision == 0 ||
		(reply.ActiveLocation != "local" && reply.ActiveLocation != "remote" && reply.ActiveLocation != "unknown") ||
		(reply.RuntimeState != "running" && reply.RuntimeState != "stopped" && reply.RuntimeState != "unknown") {
		return hostrpc.MinecraftPlacementGateState{}, ErrUnavailable
	}
	return hostrpc.MinecraftPlacementGateState{Schema: 1, ProfileID: reply.ProfileID, TargetID: reply.TargetID,
		ActiveLocation: minecraftremote.PlacementLocation(reply.ActiveLocation), RuntimeState: minecraftremote.RuntimeState(reply.RuntimeState),
		Phase: minecraftremote.PlacementPhase(reply.Phase), Epoch: reply.Epoch, Revision: reply.Revision}, nil
}

// StatusSelected asks Hearthside for one read-only observation bound to the
// exact remote-stop workflow. It never invokes stop or systemd control.
func (client Client) StatusSelected(ctx context.Context, profileID, workflowID string, epoch uint64) (hostrpc.MinecraftRunnerStatusObservation, error) {
	if !profileIDRE.MatchString(profileID) || !targetIDRE.MatchString(client.TargetID) || client.TargetID == "local" ||
		!jobIDRE.MatchString(workflowID) || epoch == 0 || epoch > math.MaxInt64 {
		return hostrpc.MinecraftRunnerStatusObservation{}, ErrUnavailable
	}
	input := request{Version: 1, RequestID: newRequestID(), Operation: "status-selected",
		ProfileID: profileID, TargetID: client.TargetID, JobID: workflowID, Epoch: epoch}
	reply, err := client.call(ctx, input)
	if err != nil || !reply.OK || reply.ErrorCode != "" || reply.State != "" ||
		reply.ProfileID != profileID || reply.TargetID != client.TargetID || reply.JobID != workflowID || reply.Epoch != epoch ||
		!validTargetObservedAt(reply.ObservedAt) ||
		(reply.RuntimeState != "running" && reply.RuntimeState != "stopped" && reply.RuntimeState != "unknown") ||
		(reply.HealthState != "ready" && reply.HealthState != "unready" && reply.HealthState != "unknown") ||
		(reply.RuntimeState == "running" && reply.HealthState != "ready") {
		return hostrpc.MinecraftRunnerStatusObservation{}, ErrUnavailable
	}
	return hostrpc.MinecraftRunnerStatusObservation{ProfileID: reply.ProfileID, TargetID: reply.TargetID,
		WorkflowID: reply.JobID, Epoch: reply.Epoch, ObservedAt: reply.ObservedAt.UTC(),
		RuntimeState: reply.RuntimeState, HealthState: reply.HealthState}, nil
}

func (client Client) StopSelected(ctx context.Context, permit minecraftremote.RemoteStopPermit, signature string) error {
	now := time.Now()
	if client.Now != nil {
		now = client.Now()
	}
	if client.TargetID == "" || permit.TargetID != client.TargetID || !validPermitNow(permit, now) || signature == "" {
		return ErrUnavailable
	}
	input := request{Version: 1, RequestID: newRequestID(), Operation: "stop-selected", Permit: &permit, Signature: signature}
	if _, err := client.call(ctx, input); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (client Client) Available(expectedKeyID string, publicKey ed25519.PublicKey) bool {
	if len(publicKey) != ed25519.PublicKeySize || expectedKeyID != minecraftremote.Ed25519KeyID(publicKey) || client.TargetID == "" {
		return false
	}
	pin, pinned, err := runnertrust.Load(runnertrust.DefaultPinPath, client.TargetID)
	if err != nil {
		return false
	}
	defer clear(pinned)
	if pin.KeyID != expectedKeyID || !bytes.Equal(pinned, publicKey) || client.SocketPath == "" {
		return false
	}
	var socketStat, directoryStat unix.Stat_t
	if unix.Lstat(client.SocketPath, &socketStat) != nil || unix.Lstat(filepath.Dir(client.SocketPath), &directoryStat) != nil {
		return false
	}
	return socketStat.Mode&unix.S_IFMT == unix.S_IFSOCK && socketStat.Uid == 0 && socketStat.Gid == uint32(unix.Getegid()) && socketStat.Mode&07777 == 0660 &&
		directoryStat.Mode&unix.S_IFMT == unix.S_IFDIR && directoryStat.Uid == 0 && directoryStat.Gid == uint32(unix.Getegid()) && directoryStat.Mode&07777 == 0750
}

func (client Client) call(ctx context.Context, input request) (response, error) {
	if ctx == nil || input.Version != 1 || !requestIDRE.MatchString(input.RequestID) ||
		!filepath.IsAbs(client.SocketPath) || filepath.Clean(client.SocketPath) != client.SocketPath {
		return response{}, ErrUnavailable
	}
	encoded, err := json.Marshal(input)
	if err != nil || len(encoded) == 0 || len(encoded) > maxRequestBytes {
		return response{}, ErrUnavailable
	}
	defer clear(encoded)
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", client.SocketPath)
	if err != nil {
		return response{}, ErrUnavailable
	}
	defer connection.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if connection.SetDeadline(deadline) != nil {
			return response{}, ErrUnavailable
		}
	}
	if _, err := connection.Write(encoded); err != nil {
		return response{}, ErrUnavailable
	}
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok || unixConnection.CloseWrite() != nil {
		return response{}, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(connection, maxResponseBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxResponseBytes || manifest.ValidateJSON(data) != nil {
		clear(data)
		return response{}, ErrUnavailable
	}
	defer clear(data)
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var reply response
	if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || reply.Version != 1 || reply.RequestID != input.RequestID {
		return response{}, ErrUnavailable
	}
	return reply, nil
}

func validPermitNow(permit minecraftremote.RemoteStopPermit, now time.Time) bool {
	return minecraftremote.ValidateRemoteStopPermit(permit) == nil && !now.IsZero() &&
		now.UTC().Unix() >= permit.IssuedAtUnix-int64(minecraftremote.MaxRemoteStopPermitFutureSkew/time.Second) &&
		now.UTC().Unix() < permit.ExpiresAtUnix
}

func newRequestID() string {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(raw[:])
}

func (server Server) peerAllowed(connection *net.UnixConn) bool {
	var peer *unix.Ucred
	var peerErr error
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	err = raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && peerErr == nil && peer != nil && peer.Uid == server.AllowedUID && peer.Gid == server.AllowedGID
}

func prepareSocketDirectory(path string, groupID uint32) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || groupID == 0 || unix.Geteuid() != 0 {
		return ErrUnavailable
	}
	if err := os.Mkdir(path, 0750); err != nil && !errors.Is(err, os.ErrExist) {
		return ErrUnavailable
	}
	if err := os.Chown(path, 0, int(groupID)); err != nil || os.Chmod(path, 0750) != nil {
		return ErrUnavailable
	}
	var stat unix.Stat_t
	if unix.Lstat(path, &stat) != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Gid != groupID || stat.Mode&07777 != 0750 {
		return ErrUnavailable
	}
	var parent unix.Stat_t
	if unix.Lstat(filepath.Dir(path), &parent) != nil || parent.Mode&unix.S_IFMT != unix.S_IFDIR || parent.Uid != 0 || parent.Mode&0022 != 0 {
		return ErrUnavailable
	}
	return nil
}

func removeStaleSocket(path string, groupID uint32) error {
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil || stat.Mode&unix.S_IFMT != unix.S_IFSOCK || stat.Uid != 0 || stat.Gid != groupID || stat.Mode&07777 != 0660 {
		return ErrUnavailable
	}
	if err := os.Remove(path); err != nil {
		return ErrUnavailable
	}
	return nil
}

func removeSocketInode(path string, groupID uint32) {
	if !validSocket(path, groupID) {
		return
	}
	_ = os.Remove(path)
}

func validSocket(path string, groupID uint32) bool {
	var stat unix.Stat_t
	return unix.Lstat(path, &stat) == nil && stat.Mode&unix.S_IFMT == unix.S_IFSOCK && stat.Uid == 0 &&
		stat.Gid == groupID && stat.Mode&07777 == 0660
}
