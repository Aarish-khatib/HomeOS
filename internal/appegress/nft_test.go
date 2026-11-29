package appegress

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestApplierRunsFixedNftTransactionWithRulesOnStdin(t *testing.T) {
	fake := &recordingNFTExecutor{}
	rules := []byte("table inet homeos_app_egress {\n}\n")
	applier := Applier{Binary: "/usr/sbin/nft", Executor: fake}
	if err := applier.Apply(context.Background(), rules); err != nil {
		t.Fatal(err)
	}
	if fake.binary != "/usr/sbin/nft" || !reflect.DeepEqual(fake.args, []string{"-f", "-"}) || string(fake.input) != string(rules) {
		t.Fatalf("executor command = %q %#v %q", fake.binary, fake.args, fake.input)
	}
}

func TestApplierRejectsUnsafeExecutableAndDoesNotExposeExecutorError(t *testing.T) {
	fake := &recordingNFTExecutor{err: errors.New("private command output")}
	if err := (Applier{Binary: "nft", Executor: fake}).Apply(context.Background(), []byte("rules")); err == nil {
		t.Fatal("expected relative nftables executable to be rejected")
	}
	err := (Applier{Binary: "/usr/sbin/nft", Executor: fake}).Apply(context.Background(), []byte("rules"))
	if err == nil || err.Error() != "could not atomically apply HomeOS app-egress ruleset" {
		t.Fatalf("nftables error = %v", err)
	}
}

type recordingNFTExecutor struct {
	binary string
	args   []string
	input  []byte
	err    error
}

func (f *recordingNFTExecutor) Run(_ context.Context, binary string, args []string, input []byte) error {
	f.binary = binary
	f.args = append([]string(nil), args...)
	f.input = append([]byte(nil), input...)
	return f.err
}
