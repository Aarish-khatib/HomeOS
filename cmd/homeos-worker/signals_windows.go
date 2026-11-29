//go:build windows

package main

import "os"

func workerSignals() []os.Signal { return []os.Signal{os.Interrupt} }
