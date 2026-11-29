package authz

import (
	"context"
	"errors"
	"fmt"
	"time"

	"homeos/internal/store"
)

var ErrDenied = errors.New("access denied")

type Action string

const (
	Read    Action = "read"
	Operate Action = "operate"
	Manage  Action = "manage"
	Admin   Action = "admin"
)

type Repository interface {
	GetUser(context.Context, string) (store.User, error)
	GetDevice(context.Context, string) (store.Device, error)
	ListRoleGrants(context.Context, string) ([]store.RoleGrant, error)
}

type Manager struct {
	repository Repository
	now        func() time.Time
}

func NewManager(repository Repository) (*Manager, error) {
	if repository == nil {
		return nil, errors.New("authorization repository is required")
	}
	return &Manager{repository: repository, now: time.Now}, nil
}

func (m *Manager) Authorize(ctx context.Context, subject, deviceID, appID string, action Action) (string, error) {
	if subject == "" || deviceID == "" || !validAction(action) {
		return "", ErrDenied
	}
	user, err := m.repository.GetUser(ctx, subject)
	if err != nil || user.Disabled {
		return "", ErrDenied
	}
	device, err := m.repository.GetDevice(ctx, deviceID)
	if err != nil || device.UserSubject != subject || device.RevokedAt != nil {
		return "", ErrDenied
	}
	grants, err := m.repository.ListRoleGrants(ctx, subject)
	if err != nil {
		return "", fmt.Errorf("load access grants: %w", err)
	}
	bestSpecificity := -1
	bestRole := ""
	now := m.now()
	for _, grant := range grants {
		if grant.ExpiresAt != nil && !grant.ExpiresAt.After(now) {
			continue
		}
		if grant.DeviceID != "" && grant.DeviceID != deviceID {
			continue
		}
		if grant.AppID != "" && grant.AppID != appID {
			continue
		}
		specificity := 0
		if grant.DeviceID != "" {
			specificity += 2
		}
		if grant.AppID != "" {
			specificity++
		}
		if specificity > bestSpecificity || (specificity == bestSpecificity && roleRank(grant.Role) > roleRank(bestRole)) {
			bestSpecificity = specificity
			bestRole = grant.Role
		}
	}
	if bestRole == "" || !roleAllows(bestRole, action) {
		return "", ErrDenied
	}
	return bestRole, nil
}

func validAction(action Action) bool {
	switch action {
	case Read, Operate, Manage, Admin:
		return true
	default:
		return false
	}
}

func roleAllows(role string, action Action) bool {
	switch role {
	case "owner", "admin":
		return true
	case "operator":
		return action == Read || action == Operate
	case "viewer":
		return action == Read
	default:
		return false
	}
}

func roleRank(role string) int {
	switch role {
	case "owner":
		return 4
	case "admin":
		return 3
	case "operator":
		return 2
	case "viewer":
		return 1
	default:
		return 0
	}
}
