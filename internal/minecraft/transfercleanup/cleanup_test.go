package transfercleanup

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"homeos/internal/store"
)

type fakeJournal struct {
	transfer  store.MinecraftTransfer
	ackErrors int
	events    *[]string
	ackCalls  int
}

func (j *fakeJournal) GetMinecraftTransfer(_ context.Context, _, _, _ string) (store.MinecraftTransfer, error) {
	return j.transfer, nil
}

func (j *fakeJournal) CompleteAbortedMinecraftTransferCleanup(context.Context, string, string, string, time.Time) error {
	j.ackCalls++
	*j.events = append(*j.events, "ack")
	if j.ackErrors > 0 {
		j.ackErrors--
		return errors.New("injected acknowledgment failure")
	}
	return nil
}

type fakeRemover struct {
	err    error
	events *[]string
	calls  int
}

func (r *fakeRemover) Remove(_ string) error {
	r.calls++
	*r.events = append(*r.events, "remove")
	return r.err
}

func TestCleanupAbortedTransferDoesNotReleaseOnRemoveFailure(t *testing.T) {
	events := []string{}
	journal := &fakeJournal{transfer: store.MinecraftTransfer{State: store.MinecraftTransferAborted}, events: &events}
	remover := &fakeRemover{err: errors.New("injected remove failure"), events: &events}
	err := CleanupAbortedTransfer(context.Background(), journal, remover, "owner", "profile", "transfer", time.Now())
	if err == nil || journal.ackCalls != 0 || !reflect.DeepEqual(events, []string{"remove"}) {
		t.Fatalf("cleanup err=%v acknowledgments=%d events=%v; removal failure must retain reservation", err, journal.ackCalls, events)
	}
}

func TestCleanupAbortedTransferRetriesRemovalBeforeAcknowledgment(t *testing.T) {
	events := []string{}
	journal := &fakeJournal{transfer: store.MinecraftTransfer{State: store.MinecraftTransferAborted}, ackErrors: 1, events: &events}
	remover := &fakeRemover{events: &events}
	now := time.Now().UTC()
	if err := CleanupAbortedTransfer(context.Background(), journal, remover, "owner", "profile", "transfer", now); err == nil {
		t.Fatal("first cleanup should report injected journal failure")
	}
	if err := CleanupAbortedTransfer(context.Background(), journal, remover, "owner", "profile", "transfer", now); err != nil {
		t.Fatalf("cleanup retry: %v", err)
	}
	if remover.calls != 2 || journal.ackCalls != 2 || !reflect.DeepEqual(events, []string{"remove", "ack", "remove", "ack"}) {
		t.Fatalf("remove calls=%d acknowledgment calls=%d events=%v, want removal before each acknowledgment", remover.calls, journal.ackCalls, events)
	}
}

func TestCleanupAbortedTransferRejectsLiveTransfer(t *testing.T) {
	events := []string{}
	journal := &fakeJournal{transfer: store.MinecraftTransfer{State: store.MinecraftTransferActive}, events: &events}
	remover := &fakeRemover{events: &events}
	err := CleanupAbortedTransfer(context.Background(), journal, remover, "owner", "profile", "transfer", time.Now())
	if !errors.Is(err, ErrTransferNotAborted) || remover.calls != 0 || journal.ackCalls != 0 {
		t.Fatalf("cleanup err=%v remover calls=%d acknowledgment calls=%d, want refuse live transfer", err, remover.calls, journal.ackCalls)
	}
}
