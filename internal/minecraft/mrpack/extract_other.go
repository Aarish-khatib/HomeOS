//go:build !linux

package mrpack

import (
	"errors"
	"io"
)

// ExtractOverridesIntoStage is unavailable until a platform-native no-follow
// extraction adapter is implemented for the target operating system.
func ExtractOverridesIntoStage(io.ReaderAt, int64, Side, int) (Pack, error) {
	return Pack{}, errors.New("safe Modrinth override extraction is currently supported only on Linux")
}
