//go:build !linux

package main

import (
	"context"
	"errors"
	"os"

	"homeos/internal/minecraft/mrpack"
)

func extractPackOverridesSafely(*os.File, int64, mrpack.Side, string) (string, error) {
	return "", errors.New("safe Modrinth override extraction is currently supported only on Linux")
}

func stagePackContentSafely(context.Context, *os.File, int64, mrpack.Side, string, mrpack.Pack, []string, bool, mrpack.DownloadOptions) (string, mrpack.DownloadReport, error) {
	return "", mrpack.DownloadReport{}, errors.New("safe Modrinth content staging is currently supported only on Linux")
}
