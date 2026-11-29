package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"homeos/internal/minecraft/mrpack"
)

type stringList []string

func (s *stringList) String() string         { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error { *s = append(*s, value); return nil }

func main() {
	archivePath := flag.String("pack", "", "path to a local .mrpack archive")
	targetSide := flag.String("side", string(mrpack.Client), "target environment: client or server")
	requiredOnly := flag.Bool("required-only", false, "omit optional files from the import plan")
	extractTo := flag.String("extract-overrides-to", "", "atomically extract validated overrides into a new directory")
	stageContentTo := flag.String("stage-content-to", "", "download selected mod files and overrides into a new private directory (Linux only)")
	var selectedOptional stringList
	flag.Var(&selectedOptional, "select-optional", "select an optional file by exact relative path; repeat as needed")
	flag.Parse()
	if flag.NArg() != 0 || *archivePath == "" {
		fatal("--pack is required and positional arguments are not accepted")
	}
	if !filepath.IsAbs(*archivePath) || filepath.Clean(*archivePath) != *archivePath {
		fatal("pack path must be absolute and normalized")
	}
	info, err := os.Lstat(*archivePath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		fatal("pack must be an existing regular file")
	}
	if info.Size() <= 0 || info.Size() > mrpack.MaxArchiveBytes {
		fatal("pack size is outside the supported range")
	}
	archive, err := os.Open(*archivePath)
	if err != nil {
		fatal("open pack: %v", err)
	}
	defer archive.Close()
	openedInfo, err := archive.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		fatal("pack changed while it was being opened")
	}
	plan, err := mrpack.Inspect(archive, info.Size(), mrpack.Side(*targetSide))
	if err != nil {
		fatal("inspect pack: %v", err)
	}
	plan, err = selectPlanFiles(plan, *requiredOnly, selectedOptional)
	if err != nil {
		fatal("select optional files: %v", err)
	}
	if *extractTo != "" && *stageContentTo != "" {
		fatal("--extract-overrides-to and --stage-content-to cannot be combined")
	}
	if *extractTo != "" {
		if _, err := extractPackOverridesSafely(archive, info.Size(), mrpack.Side(*targetSide), *extractTo); err != nil {
			fatal("extract pack overrides: %v", err)
		}
	}
	var output any = plan
	if *stageContentTo != "" {
		stagePlan := plan
		if len(selectedOptional) == 0 {
			stagePlan, err = selectPlanFiles(plan, true, nil)
			if err != nil {
				fatal("select required files for staging: %v", err)
			}
		}
		runContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		stagedPath, report, err := stagePackContentSafely(runContext, archive, info.Size(), mrpack.Side(*targetSide), *stageContentTo, stagePlan, selectedOptional, true, mrpack.DownloadOptions{})
		if err != nil {
			fatal("stage pack content: %v", err)
		}
		output = struct {
			Plan      mrpack.Pack           `json:"plan"`
			StagedTo  string                `json:"stagedTo"`
			Downloads mrpack.DownloadReport `json:"downloads"`
		}{Plan: plan, StagedTo: stagedPath, Downloads: report}
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		fatal("write inspection result: %v", err)
	}
}

func selectPlanFiles(plan mrpack.Pack, requiredOnly bool, selectedOptional []string) (mrpack.Pack, error) {
	if requiredOnly && len(selectedOptional) > 0 {
		return mrpack.Pack{}, fmt.Errorf("--required-only cannot be combined with --select-optional")
	}
	if !requiredOnly && len(selectedOptional) == 0 {
		return plan, nil
	}
	selected, err := mrpack.SelectFiles(plan, selectedOptional)
	if err != nil {
		return mrpack.Pack{}, err
	}
	plan.Files = selected
	return plan, nil
}

func fatal(format string, values ...any) {
	fmt.Fprintf(os.Stderr, "homeos-mrpack-inspect: "+format+"\n", values...)
	os.Exit(1)
}
