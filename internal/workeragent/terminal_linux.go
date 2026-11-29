//go:build linux

package workeragent

import "golang.org/x/sys/unix"

func disablePairingEcho(inputHandle uintptr) (func(), error) {
	termios, err := unix.IoctlGetTermios(int(inputHandle), unix.TCGETS)
	if err != nil {
		return func() {}, nil
	}
	original := *termios
	termios.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(int(inputHandle), unix.TCSETS, termios); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(int(inputHandle), unix.TCSETS, &original) }, nil
}
