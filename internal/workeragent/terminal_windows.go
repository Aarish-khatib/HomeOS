//go:build windows

package workeragent

import "golang.org/x/sys/windows"

func disablePairingEcho(inputHandle uintptr) (func(), error) {
	var original uint32
	if err := windows.GetConsoleMode(windows.Handle(inputHandle), &original); err != nil {
		return func() {}, nil
	}
	if err := windows.SetConsoleMode(windows.Handle(inputHandle), original&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(windows.Handle(inputHandle), original) }, nil
}
