package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"homeos/internal/dataexport"
)

type exporter func(context.Context, dataexport.Options) (dataexport.Result, error)

type singleString struct {
	value string
	set   bool
}

func (value *singleString) String() string { return value.value }

func (value *singleString) Set(input string) error {
	if value.set {
		return errors.New("flag may be specified only once")
	}
	value.value = input
	value.set = true
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Geteuid(), dataexport.Export, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "homeos-data-export:", err)
		os.Exit(1)
	}
}

func run(args []string, euid int, export exporter, output io.Writer) error {
	if euid != 0 {
		return errors.New("this command must run as root")
	}
	flags := flag.NewFlagSet("homeos-data-export", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var database, destination, recipientFile, datasetsText singleString
	flags.Var(&database, "database", "absolute HomeOS SQLite database path")
	flags.Var(&destination, "output", "absolute path for a new encrypted export")
	flags.Var(&recipientFile, "recipient-file", "root-owned age recipient file")
	flags.Var(&datasetsText, "datasets", "comma-separated dataset names")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid command arguments")
	}
	if flags.NArg() != 0 || database.value == "" || destination.value == "" || recipientFile.value == "" || datasetsText.value == "" {
		return errors.New("--database, --output, --recipient-file, and --datasets are required")
	}
	parts := strings.Split(datasetsText.value, ",")
	datasets := make([]dataexport.DatasetName, 0, len(parts))
	seen := make(map[dataexport.DatasetName]struct{}, len(parts))
	for _, part := range parts {
		name := dataexport.DatasetName(strings.TrimSpace(part))
		if name == "" {
			return errors.New("dataset selection contains an empty name")
		}
		switch name {
		case dataexport.Household, dataexport.Apps, dataexport.Activity, dataexport.Workers, dataexport.Atlas:
		default:
			return errors.New("dataset selection contains an unsupported name")
		}
		if _, exists := seen[name]; exists {
			return errors.New("dataset selection contains duplicates")
		}
		seen[name] = struct{}{}
		datasets = append(datasets, name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, err := export(ctx, dataexport.Options{
		DatabasePath: database.value, RecipientFile: recipientFile.value,
		OutputPath: destination.value, Datasets: datasets,
	})
	if err != nil {
		return err
	}
	var counts strings.Builder
	for index, dataset := range result.Datasets {
		if index != 0 {
			counts.WriteString(", ")
		}
		fmt.Fprintf(&counts, "%s=%d", dataset.Name, dataset.Count)
	}
	_, err = fmt.Fprintf(output, "Encrypted export %s (%s; %d bytes)\n", result.OutputName, counts.String(), result.EncryptedSize)
	return err
}
