//go:build linux

package hearthside

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"homeos/internal/hostrpc"
	minecraftremote "homeos/internal/minecraft/remote"
)

const (
	maxPlacementBackupOpenResponse = 4096
	maxPlacementBackupOpenFDs      = 64
)

// OpenMinecraftPlacementBackupFD opens only the immutable placement backup
// already bound to the caller's durable profile/job/epoch and offload target.
// Hearthside sends the verified archive as one read-only SCM_RIGHTS descriptor;
// neither its path nor its bytes are returned in JSON.
func (c *SystemdController) OpenMinecraftPlacementBackupFD(ctx context.Context, profileID, targetID, placementJobID string,
	placementEpoch uint64, backupID, sha256 string, sizeBytes uint64) (hostrpc.MinecraftPlacementBackupResult, *os.File, error) {
	if c == nil || ctx == nil || !serverProfileIDPattern.MatchString(profileID) ||
		!runnerTargetIDPattern.MatchString(targetID) || targetID == "local" || !backupIDPattern.MatchString(placementJobID) ||
		placementEpoch == 0 || placementEpoch > math.MaxInt64 || !backupIDPattern.MatchString(backupID) ||
		!serverDigestPattern.MatchString(sha256) || sizeBytes == 0 || sizeBytes > uint64(minecraftremote.MaxTransferArchiveBytes) {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Minecraft placement backup open binding is invalid")
	}
	requestID, err := newControlRequestID()
	if err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Minecraft placement backup open request ID is unavailable")
	}
	request := controlRequest{Version: 1, RequestID: requestID, Operation: "open-placement-backup", ProfileID: profileID,
		TargetID: targetID, PlacementJobID: placementJobID, PlacementEpoch: placementEpoch, BackupID: backupID,
		SHA256: sha256, SizeBytes: sizeBytes, ConfirmPlacement: "EXPORT " + profileID + " TO " + targetID}
	encodedRequest, err := json.Marshal(request)
	if err != nil || len(encodedRequest) == 0 || len(encodedRequest) > maxControlRequest {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Minecraft placement backup open request is invalid")
	}
	defer clear(encodedRequest)

	callCtx, cancel := context.WithTimeout(ctx, placementBackupTimeout)
	defer cancel()
	path := c.socketPath
	if path == "" {
		path = controlSocketPath
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside control socket path is invalid")
	}
	dial := c.dialSocket
	if dial == nil {
		dial = func(dialCtx context.Context, socketPath string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dialCtx, "unix", socketPath)
		}
	}
	connection, err := dial(callCtx, path)
	if err != nil {
		if connection != nil {
			_ = connection.Close()
		}
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside control socket could not be reached")
	}
	if connection == nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside control socket could not be reached")
	}
	defer connection.Close()
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside control transport is not a Unix socket")
	}
	if deadline, ok := callCtx.Deadline(); ok {
		if err := unixConnection.SetDeadline(deadline); err != nil {
			return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside control deadline is unavailable")
		}
	}
	stopCancel := context.AfterFunc(callCtx, func() { _ = unixConnection.SetDeadline(time.Now()) })
	defer stopCancel()
	if err := writeControlSocketRequest(unixConnection, encodedRequest); err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open request could not be sent")
	}
	if err := unixConnection.CloseWrite(); err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open request could not be completed")
	}

	responseBytes, receivedFDs, err := readPlacementBackupOpenResponse(unixConnection)
	if err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, err
	}
	defer clear(responseBytes)
	defer closeReceivedPlacementBackupFDs(receivedFDs)
	if len(responseBytes) == 0 || len(responseBytes) > maxPlacementBackupOpenResponse {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open response is invalid")
	}
	var response controlEnvelope
	if decodeStrictJSON(responseBytes, &response) != nil || response.Version != 1 || response.RequestID != requestID {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open response does not match its request")
	}
	if !response.OK {
		if len(receivedFDs) != 0 || len(response.Backup) != 0 || response.Unpublished != nil || len(response.Backups) != 0 || len(response.Profiles) != 0 ||
			response.PrivateTunnelTokensExcluded != nil || len(response.Preview) != 0 || len(response.Candidate) != 0 ||
			!placementBackupOpenErrorCodeAllowed(response.ErrorCode) || !hasExactPlacementBackupJSONFields(responseBytes, "version", "requestId", "ok", "errorCode") {
			return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open error response is invalid")
		}
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup could not be opened")
	}
	if response.ErrorCode != "" || response.Unpublished != nil || len(response.Backups) != 0 || len(response.Profiles) != 0 ||
		response.PrivateTunnelTokensExcluded != nil || len(response.Preview) != 0 || len(response.Candidate) != 0 || len(response.Backup) == 0 ||
		len(receivedFDs) != 1 || !hasExactPlacementBackupJSONFields(responseBytes, "version", "requestId", "ok", "backup") ||
		!hasExactPlacementBackupJSONFields(response.Backup, "backupId", "sha256", "sizeBytes", "profileId", "hearthsideBuild", "family", "gameVersion", "softwareVersion",
			"javaMajor", "launchKind", "entrypoint", "entrypointSha256") {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open response contains missing or unrelated data")
	}
	result, err := hostrpc.DecodeMinecraftPlacementBackupResult(response.Backup, profileID)
	if err != nil || result.BackupID != backupID || result.SHA256 != sha256 || result.SizeBytes != sizeBytes {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup open metadata does not match the request")
	}
	ownerUIDResolver := c.placementBackupOwnerUID
	if ownerUIDResolver == nil {
		ownerUIDResolver = lookupMinecraftKitOwnerUID
	}
	ownerUID, err := ownerUIDResolver()
	if err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Minecraft backup owner identity is unavailable")
	}
	fd := receivedFDs[0]
	if err := validateMinecraftPlacementBackupFD(fd, ownerUID, sizeBytes); err != nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, err
	}
	archive := os.NewFile(uintptr(fd), "minecraft-placement-backup")
	if archive == nil {
		return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup descriptor is invalid")
	}
	receivedFDs[0] = -1
	return result, archive, nil
}

func lookupMinecraftKitOwnerUID() (uint32, error) {
	account, err := user.Lookup("minecraft-kit")
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return 0, err
	}
	if uid == 0 {
		return 0, errors.New("Minecraft service account must not be root")
	}
	return uint32(uid), nil
}

func writeControlSocketRequest(connection *net.UnixConn, request []byte) error {
	for len(request) > 0 {
		written, err := connection.Write(request)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		request = request[written:]
	}
	return nil
}

func readPlacementBackupOpenResponse(connection *net.UnixConn) (data []byte, receivedFDs []int, resultErr error) {
	defer func() {
		if resultErr != nil {
			closeReceivedPlacementBackupFDs(receivedFDs)
			receivedFDs = nil
		}
	}()
	data = make([]byte, 0, maxPlacementBackupOpenResponse)
	buffer := make([]byte, maxPlacementBackupOpenResponse+1)
	oob := make([]byte, unix.CmsgSpace(maxPlacementBackupOpenFDs*4))
	for {
		n, oobn, flags, _, err := connection.ReadMsgUnix(buffer, oob)
		if oobn > 0 {
			messages, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
			for _, message := range messages {
				if message.Header.Level != unix.SOL_SOCKET || message.Header.Type != unix.SCM_RIGHTS {
					resultErr = errors.New("Hearthside placement backup response contains unrelated control data")
					continue
				}
				fds, rightsErr := unix.ParseUnixRights(&message)
				receivedFDs = append(receivedFDs, fds...)
				if rightsErr != nil {
					resultErr = errors.New("Hearthside placement backup descriptors are invalid")
				}
			}
			if parseErr != nil {
				resultErr = errors.New("Hearthside placement backup control data is invalid")
			}
		}
		if flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
			resultErr = errors.New("Hearthside placement backup response was truncated")
		}
		if resultErr != nil {
			return nil, receivedFDs, resultErr
		}
		if n > 0 {
			if len(data)+n > maxPlacementBackupOpenResponse {
				resultErr = errors.New("Hearthside placement backup response exceeds its size limit")
				return nil, receivedFDs, resultErr
			}
			data = append(data, buffer[:n]...)
		}
		if errors.Is(err, io.EOF) {
			if len(data) == 0 {
				resultErr = errors.New("Hearthside placement backup response is empty")
				return nil, receivedFDs, resultErr
			}
			return data, receivedFDs, nil
		}
		if err != nil {
			resultErr = errors.New("Hearthside placement backup response could not be received")
			return nil, receivedFDs, resultErr
		}
		if n == 0 && oobn == 0 {
			resultErr = errors.New("Hearthside placement backup response made no progress")
			return nil, receivedFDs, resultErr
		}
	}
}

func closeReceivedPlacementBackupFDs(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

func validateMinecraftPlacementBackupFD(fd int, ownerUID uint32, expectedSize uint64) error {
	if fd < 0 || expectedSize == 0 {
		return errors.New("Hearthside placement backup descriptor is invalid")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.New("Hearthside placement backup descriptor is not read-only")
	}
	var metadata unix.Stat_t
	if err := unix.Fstat(fd, &metadata); err != nil || metadata.Mode&unix.S_IFMT != unix.S_IFREG || metadata.Uid != ownerUID ||
		metadata.Mode&0o7777 != 0o600 || metadata.Nlink != 1 || metadata.Size < 0 || uint64(metadata.Size) != expectedSize {
		return errors.New("Hearthside placement backup descriptor metadata is invalid")
	}
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		return errors.New("Hearthside placement backup descriptor could not be rewound")
	}
	unix.CloseOnExec(fd)
	return nil
}

func placementBackupOpenErrorCodeAllowed(code string) bool {
	switch code {
	case "backup_unavailable", "invalid_request", "peer_rejected", "operation_failed", "response_too_large":
		return true
	default:
		return false
	}
}

func hasExactPlacementBackupJSONFields(data []byte, expectedFields ...string) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	expected := make(map[string]struct{}, len(expectedFields))
	for _, field := range expectedFields {
		expected[field] = struct{}{}
	}
	seen := make(map[string]struct{}, len(expectedFields))
	for decoder.More() {
		token, err := decoder.Token()
		field, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		if _, expected := expected[field]; !expected {
			return false
		}
		if _, duplicate := seen[field]; duplicate {
			return false
		}
		seen[field] = struct{}{}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	if _, err := decoder.Token(); err != nil || len(seen) != len(expected) {
		return false
	}
	return decoder.Decode(new(any)) == io.EOF
}
