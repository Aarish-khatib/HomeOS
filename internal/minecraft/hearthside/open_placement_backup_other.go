//go:build !linux

package hearthside

import (
	"context"
	"errors"
	"os"

	"homeos/internal/hostrpc"
)

func (c *SystemdController) OpenMinecraftPlacementBackupFD(_ context.Context, _, _, _ string, _ uint64,
	_, _ string, _ uint64) (hostrpc.MinecraftPlacementBackupResult, *os.File, error) {
	return hostrpc.MinecraftPlacementBackupResult{}, nil, errors.New("Hearthside placement backup descriptor export is supported only on Linux")
}
