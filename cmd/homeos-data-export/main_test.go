package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"homeos/internal/dataexport"
)

func TestRunRequiresRootBeforeCallingExporter(t *testing.T) {
	called := false
	err := run([]string{"--database", "/db", "--output", "/out/export.json.age", "--recipient-file", "/recipients", "--datasets", "apps"}, 1000,
		func(context.Context, dataexport.Options) (dataexport.Result, error) {
			called = true
			return dataexport.Result{}, nil
		}, &bytes.Buffer{})
	if err == nil || called {
		t.Fatalf("root gate failed: err=%v called=%t", err, called)
	}
}

func TestRunRejectsDuplicateSelectionBeforeExport(t *testing.T) {
	called := false
	err := run([]string{"--database", "/db", "--output", "/out/export.json.age", "--recipient-file", "/recipients", "--datasets", "apps,apps"}, 0,
		func(context.Context, dataexport.Options) (dataexport.Result, error) {
			called = true
			return dataexport.Result{}, nil
		}, &bytes.Buffer{})
	if err == nil || called {
		t.Fatalf("duplicate selection should fail in exporter validation: err=%v called=%t", err, called)
	}
}

func TestRunRejectsRepeatedFlagBeforeExport(t *testing.T) {
	called := false
	err := run([]string{"--database", "/db", "--database", "/other.db", "--output", "/out/export.json.age", "--recipient-file", "/recipients", "--datasets", "apps"}, 0,
		func(context.Context, dataexport.Options) (dataexport.Result, error) {
			called = true
			return dataexport.Result{}, nil
		}, &bytes.Buffer{})
	if err == nil || called {
		t.Fatalf("repeated flag should fail before export: err=%v called=%t", err, called)
	}
}

func TestRunRejectsMissingRequiredFlagsBeforeExport(t *testing.T) {
	called := false
	err := run([]string{"--database", "/db"}, 0,
		func(context.Context, dataexport.Options) (dataexport.Result, error) {
			called = true
			return dataexport.Result{}, nil
		}, &bytes.Buffer{})
	if err == nil || called {
		t.Fatalf("missing flags should fail before export: err=%v called=%t", err, called)
	}
}

func TestRunRejectsUnknownDatasetBeforeExport(t *testing.T) {
	called := false
	err := run([]string{"--database", "/db", "--output", "/out/export.json.age", "--recipient-file", "/recipients", "--datasets", "apps,arbitrary"}, 0,
		func(context.Context, dataexport.Options) (dataexport.Result, error) {
			called = true
			return dataexport.Result{}, nil
		}, &bytes.Buffer{})
	if err == nil || called {
		t.Fatalf("unknown dataset should fail before export: err=%v called=%t", err, called)
	}
}

func TestRunPrintsOnlyExportSummary(t *testing.T) {
	var output bytes.Buffer
	err := run([]string{"--database", "/private/state/homeos.db", "--output", "/safe/export.json.age", "--recipient-file", "/private/recipients", "--datasets", "workers,apps"}, 0,
		func(_ context.Context, options dataexport.Options) (dataexport.Result, error) {
			if len(options.Datasets) != 2 || options.Datasets[0] != dataexport.Workers || options.Datasets[1] != dataexport.Apps {
				return dataexport.Result{}, errors.New("arguments were not preserved")
			}
			return dataexport.Result{OutputName: "export.json.age", Datasets: []dataexport.DatasetResult{{Name: dataexport.Apps, Count: 4}}, EncryptedSize: 256}, nil
		}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "export.json.age") || strings.Contains(output.String(), "/private/") {
		t.Fatalf("unexpected user-facing output: %q", output.String())
	}
}
