//go:build !linux

package packstore

import (
	"io"
	"time"
)

func openStore(string, int64) (*Store, error) { return nil, ErrUnsupportedOS }
func closeStore(*Store) error                 { return nil }
func putArchive(int, string, int64, string, io.Reader, int64) error {
	return ErrUnsupportedOS
}
func inspectExisting(int, string, int64) (archiveInfo, error) { return archiveInfo{}, ErrUnsupportedOS }
func openArchive(int, string, int64) (io.ReadCloser, error)   { return nil, ErrUnsupportedOS }
func deleteArchive(int, string) error                         { return ErrUnsupportedOS }
func cleanupStaleTemps(int, time.Duration) (int, error)       { return 0, ErrUnsupportedOS }
func cleanupUnreferenced(int, map[string]struct{}, time.Duration) (int, error) {
	return 0, ErrUnsupportedOS
}
func isNotExist(error) bool { return false }

type archiveInfo struct {
	size   int64
	digest string
}
