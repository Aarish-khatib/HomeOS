//go:build !linux

package compose

import (
	"context"
	"errors"
)

func (Runner) HostResources(context.Context) ([]byte, error) {
	return nil, errors.New("host resource snapshots are supported on Linux only")
}
