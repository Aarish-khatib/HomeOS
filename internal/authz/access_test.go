package authz

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestAuthorizeAppliesPersonDeviceAndAppScope(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	if err := repository.PutUser(ctx, store.User{Subject: "user-1", DisplayName: "Home User"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(ctx, store.Device{ID: "phone-1", UserSubject: "user-1", PublicKey: "key-one", Label: "Phone"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(ctx, store.Device{ID: "tablet-1", UserSubject: "user-1", PublicKey: "key-two", Label: "Tablet"}); err != nil {
		t.Fatal(err)
	}
	grants := []store.RoleGrant{
		{UserSubject: "user-1", Role: "admin"},
		{UserSubject: "user-1", AppID: "minecraft", Role: "viewer"},
		{UserSubject: "user-1", DeviceID: "phone-1", AppID: "media", Role: "operator"},
	}
	for _, grant := range grants {
		if err := repository.AddRoleGrant(ctx, grant); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authorize(ctx, "user-1", "phone-1", "media", Operate); err != nil {
		t.Fatalf("scoped operator access denied: %v", err)
	}
	if _, err := manager.Authorize(ctx, "user-1", "phone-1", "minecraft", Operate); !errors.Is(err, ErrDenied) {
		t.Fatalf("app-specific viewer did not narrow global admin grant: %v", err)
	}
	if _, err := manager.Authorize(ctx, "user-1", "tablet-1", "media", Manage); err != nil {
		t.Fatalf("global admin access denied: %v", err)
	}
	if _, err := manager.Authorize(ctx, "user-1", "tablet-1", "media", Operate); err != nil {
		t.Fatalf("global admin operation denied: %v", err)
	}
	if _, err := manager.Authorize(ctx, "user-1", "unknown-device", "media", Read); !errors.Is(err, ErrDenied) {
		t.Fatalf("unknown device was authorized: %v", err)
	}
}

func TestAuthorizeDeniesRevokedDevicesDisabledUsersAndExpiredGrants(t *testing.T) {
	ctx := context.Background()
	repository, err := store.Open(ctx, filepath.Join(t.TempDir(), "homeos.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	if err := repository.PutUser(ctx, store.User{Subject: "user-2", DisplayName: "Second User"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.EnrollDevice(ctx, store.Device{ID: "laptop-1", UserSubject: "user-2", PublicKey: "key-three", Label: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().Add(-time.Minute)
	if err := repository.AddRoleGrant(ctx, store.RoleGrant{UserSubject: "user-2", Role: "owner", ExpiresAt: &expired}); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authorize(ctx, "user-2", "laptop-1", "", Read); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired grant authorized access: %v", err)
	}
	if err := repository.AddRoleGrant(ctx, store.RoleGrant{UserSubject: "user-2", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.RevokeDevice(ctx, "laptop-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authorize(ctx, "user-2", "laptop-1", "", Read); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked device authorized access: %v", err)
	}
	if err := repository.PutUser(ctx, store.User{Subject: "user-2", DisplayName: "Second User", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authorize(ctx, "user-2", "laptop-1", "", Admin); !errors.Is(err, ErrDenied) {
		t.Fatalf("disabled user authorized access: %v", err)
	}
}
