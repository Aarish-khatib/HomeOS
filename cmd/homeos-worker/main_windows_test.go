//go:build windows

package main

import (
	"os"
	"testing"
)

func TestWindowsWorkerUsesOnlyInterruptForForegroundShutdown(t *testing.T) {
	signals := workerSignals()
	if len(signals) != 1 || signals[0] != os.Interrupt {
		t.Fatalf("Windows worker signals = %#v, want Ctrl+C interrupt only", signals)
	}
}
