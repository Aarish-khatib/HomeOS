package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"homeos/internal/store"
)

type Repository interface {
	CreateJob(context.Context, store.Job) (store.Job, bool, error)
	GetJob(context.Context, string) (store.Job, error)
	TransitionJob(context.Context, string, string, string, string) error
}

type Manager struct {
	repository Repository
}

func NewManager(repository Repository) (*Manager, error) {
	if repository == nil {
		return nil, errors.New("job repository is required")
	}
	return &Manager{repository: repository}, nil
}

func (m *Manager) Submit(ctx context.Context, appID, requestKey, operation, actor string) (store.Job, bool, error) {
	if strings.TrimSpace(appID) == "" || strings.TrimSpace(requestKey) == "" || strings.TrimSpace(actor) == "" {
		return store.Job{}, false, errors.New("app ID, request key, and actor are required")
	}
	jobID, err := newID()
	if err != nil {
		return store.Job{}, false, err
	}
	return m.repository.CreateJob(ctx, store.Job{
		ID: jobID, AppID: appID, RequestKey: requestKey, Operation: operation,
		State: string(Queued), RequestedBy: actor,
	})
}

func (m *Manager) Transition(ctx context.Context, jobID string, next State, message string) (store.Job, error) {
	job, err := m.repository.GetJob(ctx, jobID)
	if err != nil {
		return store.Job{}, fmt.Errorf("load job before transition: %w", err)
	}
	current := State(job.State)
	if !CanTransition(current, next) {
		return store.Job{}, fmt.Errorf("job transition %s -> %s is not allowed", current, next)
	}
	if err := m.repository.TransitionJob(ctx, jobID, job.State, string(next), message); err != nil {
		return store.Job{}, err
	}
	return m.repository.GetJob(ctx, jobID)
}

func newID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", fmt.Errorf("generate lifecycle job ID: %w", err)
	}
	return hex.EncodeToString(bytes[:]), nil
}
