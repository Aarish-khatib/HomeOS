//go:build linux && homeos_test

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func appEgressControlSocketPath() (string, error) {
	path := os.Getenv("HOMEOS_TEST_EGRESS_SOCKET")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("test helper requires HOMEOS_TEST_EGRESS_SOCKET to be an absolute normalized path")
	}
	root := filepath.Clean(os.TempDir())
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("test helper egress socket must be beneath the temporary directory")
	}
	return path, nil
}
