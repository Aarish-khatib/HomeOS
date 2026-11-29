package profile

import (
	"errors"
	"os"
	"sync"
)

// ManagedDir is a capability for one securely opened instance directory. Its
// file descriptor stays private so callers cannot substitute an unrelated root.
type ManagedDir struct {
	mu   sync.Mutex
	file *os.File
}

func (d *ManagedDir) Close() error {
	if d == nil {
		return errors.New("managed directory handle is invalid")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.file == nil {
		return errors.New("managed directory handle is invalid")
	}
	return d.file.Close()
}
