// Package dataexport creates encrypted, machine-readable exports of
// HomeOS-managed SQLite datasets. Application-owned volume contents are
// intentionally handled by the separate app-backup feature.
package dataexport

import (
	"context"
	"time"
)

type DatasetName string

const (
	Household DatasetName = "household"
	Apps      DatasetName = "apps"
	Activity  DatasetName = "activity"
	Workers   DatasetName = "workers"
	Atlas     DatasetName = "atlas"
)

type Options struct {
	DatabasePath  string
	RecipientFile string
	OutputPath    string
	Datasets      []DatasetName
	Now           func() time.Time
	MaxRows       int
	MaxBytes      int64
}

type DatasetResult struct {
	Name  DatasetName
	Count int
}

type Result struct {
	OutputName    string
	Datasets      []DatasetResult
	EncryptedSize int64
}

func Export(ctx context.Context, options Options) (Result, error) {
	return export(ctx, options)
}
