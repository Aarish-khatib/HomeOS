//go:build linux

package main

import (
	"os"
	"syscall"
)

func workerSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }
