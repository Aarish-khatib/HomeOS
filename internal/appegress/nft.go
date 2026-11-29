package appegress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
)

const MaxRulesetBytes = 1 << 20

type NFTExecutor interface {
	Run(context.Context, string, []string, []byte) error
}

type ExecNFTExecutor struct{}

func (ExecNFTExecutor) Run(ctx context.Context, binary string, args []string, input []byte) error {
	command := exec.CommandContext(ctx, binary, args...)
	command.Stdin = bytes.NewReader(input)
	var output limitedOutput
	command.Stdout = &output
	command.Stderr = &output
	if err := command.Run(); err != nil {
		return fmt.Errorf("nftables transaction failed: %w", err)
	}
	if output.exceeded {
		return errors.New("nftables output exceeded the supported limit")
	}
	return nil
}

type Applier struct {
	Binary   string
	Executor NFTExecutor
}

func (a Applier) Apply(ctx context.Context, rules []byte) error {
	if !filepath.IsAbs(a.Binary) || filepath.Clean(a.Binary) != a.Binary {
		return errors.New("nftables executable path must be absolute and normalized")
	}
	if len(rules) == 0 || len(rules) > MaxRulesetBytes {
		return errors.New("nftables ruleset has an invalid size")
	}
	executor := a.Executor
	if executor == nil {
		executor = ExecNFTExecutor{}
	}
	if err := executor.Run(ctx, a.Binary, []string{"-f", "-"}, rules); err != nil {
		return errors.New("could not atomically apply HomeOS app-egress ruleset")
	}
	return nil
}

type limitedOutput struct {
	bytes.Buffer
	exceeded bool
}

func (b *limitedOutput) Write(data []byte) (int, error) {
	const maxOutput = 16 << 10
	remaining := maxOutput - b.Len()
	if remaining <= 0 {
		b.exceeded = true
		return len(data), nil
	}
	if len(data) > remaining {
		b.exceeded = true
		_, _ = b.Buffer.Write(data[:remaining])
		return len(data), nil
	}
	return b.Buffer.Write(data)
}
