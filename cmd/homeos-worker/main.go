package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"homeos/internal/workeragent"
)

func main() {
	if len(os.Args) < 2 {
		fatal("usage: homeos-worker pair|run [options]")
	}
	switch os.Args[1] {
	case "pair":
		pair(os.Args[2:])
	case "run":
		run(os.Args[2:])
	default:
		fatal("unknown command; use pair or run")
	}
}

func pair(arguments []string) {
	flags := flag.NewFlagSet("pair", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	coordinator := flags.String("coordinator", "", "HomeOS coordinator origin URL")
	workerID := flags.String("worker-id", "", "unique worker ID")
	label := flags.String("label", "", "display label")
	defaultStateDir, err := workeragent.DefaultStateDir()
	if err != nil {
		fatal("worker state directory is unavailable")
	}
	stateDir := flags.String("state-dir", defaultStateDir, "private worker state directory")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		fatal("invalid pair arguments")
	}
	if *coordinator == "" || *workerID == "" || strings.TrimSpace(*label) == "" {
		fatal("pair requires --coordinator, --worker-id, and --label")
	}
	fmt.Fprint(os.Stderr, "Enter the one-time HomeOS pairing code: ")
	err = workeragent.Pair(context.Background(), workeragent.PairOptions{Coordinator: *coordinator,
		WorkerID: *workerID, Label: *label, StateDir: *stateDir, Input: os.Stdin, InputHandle: os.Stdin.Fd()})
	fmt.Fprintln(os.Stderr)
	if err != nil {
		fatal("pairing failed: %v", err)
	}
	fmt.Fprintf(os.Stdout, "Worker %s paired. The private key is stored in %s.\n", *workerID, *stateDir)
}

func run(arguments []string) {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	defaultStateDir, err := workeragent.DefaultStateDir()
	if err != nil {
		fatal("worker state directory is unavailable")
	}
	stateDir := flags.String("state-dir", defaultStateDir, "private worker state directory")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		fatal("invalid run arguments")
	}
	ctx, stop := signal.NotifyContext(context.Background(), workerSignals()...)
	defer stop()
	if err := workeragent.Run(ctx, *stateDir, workeragent.NewHTTPClient(), nil); err != nil {
		fatal("worker stopped: %v", err)
	}
}

func fatal(format string, values ...any) {
	fmt.Fprintf(os.Stderr, "homeos-worker: "+format+"\n", values...)
	os.Exit(2)
}
