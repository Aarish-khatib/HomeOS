//go:build linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"homeos/internal/appegress"
)

const (
	defaultSocketPath   = "/run/homeos-app-egress/control.sock"
	defaultRegistryPath = "/var/lib/homeos-app-egress/registry.json"
	defaultNFTBinary    = "/usr/sbin/nft"
	defaultDockerConfig = "/etc/docker/daemon.json"
)

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] != "migrate-existing" {
			slog.Error("unsupported app egress command")
			os.Exit(2)
		}
		if err := runExistingNetworkMigration(os.Args[2:]); err != nil {
			slog.Error("existing app network migration refused", "error", err)
			os.Exit(1)
		}
		return
	}
	if os.Geteuid() != 0 {
		slog.Error("app egress service requires root")
		os.Exit(2)
	}
	groupID, err := controlGroupID(os.Getenv("HOMEOS_APP_EGRESS_CONTROL_GID"))
	if err != nil {
		slog.Error("app egress control group is unavailable")
		os.Exit(2)
	}
	socketPath := envPath("HOMEOS_APP_EGRESS_SOCKET", defaultSocketPath)
	registryPath := envPath("HOMEOS_APP_EGRESS_REGISTRY", defaultRegistryPath)
	nftBinary := envPath("HOMEOS_APP_EGRESS_NFT", defaultNFTBinary)
	dockerConfig := envPath("HOMEOS_APP_EGRESS_DOCKER_CONFIG", defaultDockerConfig)
	manager := &appegress.Manager{
		RegistryPath: registryPath,
		Applier:      appegress.Applier{Binary: nftBinary},
		HostRoutes:   appegress.HostRoutePrefixes,
		DockerPools:  func() ([]netip.Prefix, error) { return appegress.DockerConfigPrefixes(dockerConfig) },
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := manager.Start(ctx); err != nil {
		slog.Error("app egress policy initialization failed")
		os.Exit(1)
	}
	server := appegress.SocketServer{Path: socketPath, GroupID: groupID, Manager: manager}
	if err := server.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("app egress control service stopped")
		os.Exit(1)
	}
}

func controlGroupID(configured string) (int, error) {
	if configured != "" {
		id, err := strconv.Atoi(configured)
		if err != nil || id < 0 {
			return 0, errors.New("invalid configured group ID")
		}
		return id, nil
	}
	group, err := user.LookupGroup("homeos-app-egress-control")
	if err != nil {
		return 0, err
	}
	id, err := strconv.Atoi(group.Gid)
	if err != nil || id < 0 {
		return 0, errors.New("invalid app egress control group ID")
	}
	return id, nil
}

func envPath(name, fallback string) string {
	value := os.Getenv(name)
	if value == "" {
		return filepath.Clean(fallback)
	}
	return filepath.Clean(value)
}
