//go:build !linux

package assistant

import "os"

func providerPathOwnedByService(os.FileInfo) bool { return true }
