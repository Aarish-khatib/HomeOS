//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"homeos/internal/runtime/compose"
	"homeos/internal/supportbundle"
)

func main() {
	if err := run(os.Args[1:], os.Geteuid(), isTerminal(os.Stdin) && isTerminal(os.Stdout), supportbundle.LinuxCollector{Runner: compose.ExecRunner{}}, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "homeos-support:", err)
		os.Exit(1)
	}
}

func run(args []string, effectiveUID int, terminal bool, collector supportbundle.Collector, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("homeos-support", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	recipientFile := flags.String("recipient-file", "", "root-owned age recipient file")
	destination := flags.String("output", "", "absolute path for a new encrypted bundle in a root-owned private directory")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid command arguments")
	}
	if flags.NArg() != 0 || *recipientFile == "" || *destination == "" {
		return errors.New("--recipient-file and --output are required")
	}
	return supportbundle.Run(context.Background(), supportbundle.RunOptions{
		EffectiveUID: effectiveUID, Terminal: terminal, Collector: collector,
		RecipientFile: *recipientFile, OutputPath: *destination, Input: input, Output: output,
	})
}

func isTerminal(file *os.File) bool {
	if file == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS)
	return err == nil
}
