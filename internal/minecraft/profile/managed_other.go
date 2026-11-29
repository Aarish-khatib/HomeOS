//go:build !linux

package profile

import (
	"errors"
	"os"
)

type FileAccess string

const (
	ManagedReadOnly      FileAccess = "read-only"
	ManagedCreateNewFile FileAccess = "create-new-file"
)

func (s *Store) OpenManagedDir(id, kind string) (*ManagedDir, error) {
	return nil, errors.New("descriptor-relative managed paths are currently supported on Linux only")
}

func (s *Store) OpenManagedFile(id, kind, relative string, access FileAccess) (*os.File, error) {
	return nil, errors.New("descriptor-relative managed paths are currently supported on Linux only")
}

func (d *ManagedDir) OpenFile(relative string, access FileAccess) (*os.File, error) {
	return nil, errors.New("descriptor-relative managed paths are currently supported on Linux only")
}
