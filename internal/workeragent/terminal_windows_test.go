//go:build windows

package workeragent

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRedirectedPairingInputDoesNotAttemptConsoleModeChange(t *testing.T) {
	var readHandle, writeHandle windows.Handle
	if err := windows.CreatePipe(&readHandle, &writeHandle, nil, 0); err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(readHandle)
	defer windows.CloseHandle(writeHandle)
	restore, err := disablePairingEcho(uintptr(readHandle))
	if err != nil {
		t.Fatalf("redirected stdin should not require console mode: %v", err)
	}
	if restore == nil {
		t.Fatal("redirected stdin should provide a safe no-op restore callback")
	}
	restore()
}
