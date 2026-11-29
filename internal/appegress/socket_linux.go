//go:build linux

package appegress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	controlProtocolVersion = 1
	maxControlRequest      = 4096
	defaultControlTimeout  = 3 * time.Second
)

type ControlRequest struct {
	Version     int                 `json:"version"`
	Operation   string              `json:"operation"`
	AppID       string              `json:"appId"`
	Grants      Grants              `json:"grants"`
	Assignments []NetworkAssignment `json:"assignments,omitempty"`
}

type ControlResponse struct {
	Version    int            `json:"version"`
	OK         bool           `json:"ok"`
	ErrorCode  string         `json:"errorCode,omitempty"`
	Assignment *AppAssignment `json:"assignment,omitempty"`
}

type SocketServer struct {
	Path     string
	GroupID  int
	Manager  *Manager
	Timeout  time.Duration
	listener *net.UnixListener
}

func (s *SocketServer) Serve(ctx context.Context) error {
	if s.Manager == nil || !filepath.IsAbs(s.Path) || filepath.Clean(s.Path) != s.Path || s.GroupID < 0 {
		return errors.New("app egress socket configuration is invalid")
	}
	timeout := s.Timeout
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = defaultControlTimeout
	}
	if err := ensureSocketDirectory(filepath.Dir(s.Path)); err != nil {
		return err
	}
	if err := removeStaleControlSocket(s.Path); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.Path, Net: "unix"})
	if err != nil {
		return fmt.Errorf("listen on app egress control socket: %w", err)
	}
	s.listener = listener
	if err := os.Chmod(s.Path, 0o660); err != nil {
		listener.Close()
		return err
	}
	if err := os.Chown(s.Path, 0, s.GroupID); err != nil {
		listener.Close()
		return err
	}
	closed := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-closed:
		}
	}()
	defer close(closed)
	defer listener.Close()
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if temporary, ok := err.(net.Error); ok && temporary.Temporary() {
				continue
			}
			return fmt.Errorf("accept app egress request: %w", err)
		}
		go s.handle(ctx, connection, timeout)
	}
}

func (s *SocketServer) handle(parent context.Context, connection *net.UnixConn, timeout time.Duration) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	uid, err := unixPeerUID(connection)
	if err != nil || uid != 0 {
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "unauthorized"})
		return
	}
	reader := bufio.NewReaderSize(connection, maxControlRequest+1)
	frame, err := reader.ReadSlice('\n')
	if err != nil || len(frame) > maxControlRequest {
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
		return
	}
	frame = bytes.TrimSuffix(frame, []byte{'\n'})
	if err := rejectDuplicateJSONKeys(frame); err != nil {
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	var request ControlRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || request.Version != controlProtocolVersion || !validAppID(request.AppID) {
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
		return
	}
	if request.Operation == "inspect" && !validInspectRequestShape(frame) {
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
		return
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var assignment AppAssignment
	switch request.Operation {
	case "inspect":
		if request.Grants != (Grants{}) || len(request.Assignments) != 0 {
			s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
			return
		}
		assignment, err = s.Manager.Inspect(ctx, request.AppID)
		if errors.Is(err, ErrAssignmentNotFound) {
			s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "assignment_not_found"})
			return
		}
	case "ensure":
		if len(request.Assignments) != 0 {
			s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
			return
		}
		assignment, err = s.Manager.Ensure(ctx, request.AppID, request.Grants)
	case "adopt":
		if len(request.Assignments) == 0 || len(request.Assignments) > 3 {
			s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
			return
		}
		assignment, err = s.Manager.Adopt(ctx, request.AppID, request.Grants, request.Assignments)
	case "release":
		if request.Grants != (Grants{}) || len(request.Assignments) != 0 {
			s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
			return
		}
		err = s.Manager.Release(ctx, request.AppID)
		if err != nil {
			s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "policy_update_failed"})
			return
		}
		s.write(connection, ControlResponse{Version: controlProtocolVersion, OK: true})
		return
	default:
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: "invalid_request"})
		return
	}
	if err != nil {
		errorCode := "policy_update_failed"
		if request.Operation == "inspect" {
			errorCode = "registry_unavailable"
		}
		s.write(connection, ControlResponse{Version: controlProtocolVersion, ErrorCode: errorCode})
		return
	}
	s.write(connection, ControlResponse{Version: controlProtocolVersion, OK: true, Assignment: &assignment})
}

func (s *SocketServer) write(connection *net.UnixConn, response ControlResponse) {
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > maxControlRequest {
		encoded = []byte(`{"version":1,"ok":false,"errorCode":"response_error"}`)
	}
	encoded = append(encoded, '\n')
	_, _ = connection.Write(encoded)
}

func validInspectRequestShape(frame []byte) bool {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(frame, &fields); err != nil || len(fields) != 3 {
		return false
	}
	for _, name := range []string{"version", "operation", "appId"} {
		if _, exists := fields[name]; !exists {
			return false
		}
	}
	return true
}

type Client struct {
	SocketPath string
	Timeout    time.Duration
}

func (c Client) Ensure(ctx context.Context, appID string, grants Grants) (AppAssignment, error) {
	return c.request(ctx, ControlRequest{Version: controlProtocolVersion, Operation: "ensure", AppID: appID, Grants: grants})
}

func (c Client) Inspect(ctx context.Context, appID string) (AppAssignment, error) {
	return c.request(ctx, ControlRequest{Version: controlProtocolVersion, Operation: "inspect", AppID: appID})
}

func (c Client) Adopt(ctx context.Context, appID string, grants Grants, assignments []NetworkAssignment) (AppAssignment, error) {
	return c.request(ctx, ControlRequest{Version: controlProtocolVersion, Operation: "adopt", AppID: appID, Grants: grants, Assignments: assignments})
}

func (c Client) Release(ctx context.Context, appID string) error {
	_, err := c.request(ctx, ControlRequest{Version: controlProtocolVersion, Operation: "release", AppID: appID})
	return err
}

func (c Client) request(ctx context.Context, request ControlRequest) (AppAssignment, error) {
	appID := request.AppID
	grants := request.Grants
	if !validAppID(appID) || !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath {
		return AppAssignment{}, errors.New("app egress request is invalid")
	}
	if request.Operation == "ensure" && len(request.Assignments) != 0 ||
		request.Operation == "adopt" && (len(request.Assignments) == 0 || len(request.Assignments) > 3) ||
		request.Operation == "inspect" && (request.Grants != (Grants{}) || len(request.Assignments) != 0) ||
		request.Operation == "release" && (request.Grants != (Grants{}) || len(request.Assignments) != 0) ||
		request.Operation != "ensure" && request.Operation != "adopt" && request.Operation != "inspect" && request.Operation != "release" {
		return AppAssignment{}, errors.New("app egress request is invalid")
	}
	timeout := c.Timeout
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = defaultControlTimeout
	}
	connection, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return AppAssignment{}, errors.New("app egress policy service is unavailable")
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return AppAssignment{}, err
	}
	var encoded []byte
	if request.Operation == "inspect" {
		encoded, err = json.Marshal(struct {
			Version   int    `json:"version"`
			Operation string `json:"operation"`
			AppID     string `json:"appId"`
		}{Version: request.Version, Operation: request.Operation, AppID: request.AppID})
	} else {
		encoded, err = json.Marshal(request)
	}
	if err != nil || len(encoded)+1 > maxControlRequest {
		return AppAssignment{}, errors.New("app egress request exceeds the supported size")
	}
	if _, err := connection.Write(append(encoded, '\n')); err != nil {
		return AppAssignment{}, errors.New("app egress policy request failed")
	}
	responseData, err := bufio.NewReaderSize(connection, maxControlRequest+1).ReadSlice('\n')
	if err != nil || len(responseData) > maxControlRequest {
		return AppAssignment{}, errors.New("app egress policy response is invalid")
	}
	var response ControlResponse
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimSuffix(responseData, []byte{'\n'})))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil || decoder.Decode(new(any)) != io.EOF || response.Version != controlProtocolVersion {
		return AppAssignment{}, errors.New("app egress policy update was refused")
	}
	if !response.OK {
		if request.Operation == "inspect" && response.ErrorCode == "assignment_not_found" && response.Assignment == nil {
			return AppAssignment{}, ErrAssignmentNotFound
		}
		if response.Assignment != nil || response.ErrorCode == "" {
			return AppAssignment{}, errors.New("app egress policy response is invalid")
		}
		return AppAssignment{}, errors.New("app egress policy update was refused")
	}
	if response.ErrorCode != "" {
		return AppAssignment{}, errors.New("app egress policy response is invalid")
	}
	if request.Operation == "release" {
		if response.Assignment != nil {
			return AppAssignment{}, errors.New("app egress release response is invalid")
		}
		return AppAssignment{}, nil
	}
	if response.Assignment == nil || response.Assignment.AppID != appID || request.Operation != "inspect" && response.Assignment.Grants != grants {
		return AppAssignment{}, errors.New("app egress policy update was refused")
	}
	return *response.Assignment, nil
}

func ensureSocketDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o750 {
		return errors.New("app egress socket directory type or mode is invalid")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("app egress socket directory must be root-owned")
	}
	return nil
}

func removeStaleControlSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("refusing to replace a non-socket app egress path")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("app egress socket is not root-owned")
	}
	connection, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
	if dialErr == nil {
		_ = connection.Close()
		return errors.New("app egress control socket is already active")
	}
	if strings.Contains(strings.ToLower(dialErr.Error()), "permission denied") {
		return errors.New("app egress control socket may be active")
	}
	return os.Remove(path)
}

func unixPeerUID(connection *net.UnixConn) (uint32, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credential *unix.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		credential, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if socketErr != nil {
		return 0, socketErr
	}
	return credential.Uid, nil
}
