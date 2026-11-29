//go:build linux && !homeos_test

package main

func appEgressControlSocketPath() (string, error) {
	return "/run/homeos-app-egress/control.sock", nil
}
