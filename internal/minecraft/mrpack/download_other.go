//go:build !linux

package mrpack

import (
	"context"
	"errors"
	"net/http"
	"time"
)

type DownloadOptions struct {
	Client      *http.Client
	Concurrency int
	Timeout     time.Duration
	OnProgress  func(completedFiles int, completedBytes int64, totalFiles int, totalBytes int64)
}

type DownloadReport struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

func DownloadSelectedFiles(context.Context, Pack, []string, int, DownloadOptions) (DownloadReport, error) {
	return DownloadReport{}, errors.New("safe Modrinth downloads are currently supported only on Linux")
}
