package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DAVCredential holds metadata for a device-scoped calendar credential.
// SecretHash is never serialized or returned by management APIs.
type DAVCredential struct {
	ID          string    `json:"id"`
	Owner       string    `json:"ownerSubject,omitempty"`
	DeviceID    string    `json:"deviceId"`
	DeviceLabel string    `json:"deviceLabel"`
	AppID       string    `json:"appId"`
	SecretHash  string    `json:"-"`
	CreatedAt   time.Time `json:"createdAt"`
	LastUsedAt  time.Time `json:"lastUsedAt,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"`
	RevokedAt   time.Time `json:"revokedAt,omitempty"`
}

// CreateDAVCredential inserts a credential, or returns the existing record
// for the same owner/device/idempotency key with created=false.
func (s *Store) CreateDAVCredential(ctx context.Context, credential DAVCredential, idempotencyKey, requestHash string) (DAVCredential, bool, error) {
	if !validDAVHex(credential.ID, 32) || !validDAVHex(credential.SecretHash, 64) ||
		credential.Owner == "" || credential.DeviceID == "" || credential.AppID != "calendar" ||
		!validDAVHex(requestHash, 64) || credential.CreatedAt.IsZero() || len(idempotencyKey) < 20 || len(idempotencyKey) > 128 {
		return DAVCredential{}, false, errors.New("DAV credential fields are invalid")
	}
	keyDigest := sha256.Sum256([]byte(idempotencyKey))
	keyHash := hex.EncodeToString(keyDigest[:])
	expiresAt := ""
	if !credential.ExpiresAt.IsZero() {
		expiresAt = timestamp(credential.ExpiresAt)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DAVCredential{}, false, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO dav_credentials(credential_id,owner_subject,device_id,app_id,secret_hash,idempotency_hash,request_hash,created_at,expires_at)
		VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(owner_subject,device_id,idempotency_hash) DO NOTHING`,
		credential.ID, credential.Owner, credential.DeviceID, credential.AppID, credential.SecretHash, keyHash, requestHash,
		timestamp(credential.CreatedAt), expiresAt)
	if err != nil {
		return DAVCredential{}, false, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return DAVCredential{}, false, err
	}
	if inserted == 1 {
		if err := tx.Commit(); err != nil {
			return DAVCredential{}, false, err
		}
		return credential, true, nil
	}
	var existing DAVCredential
	var created, lastUsed, expiry, revoked string
	var priorRequestHash string
	err = tx.QueryRowContext(ctx, `SELECT credential_id,owner_subject,device_id,app_id,secret_hash,request_hash,created_at,last_used_at,expires_at,revoked_at
		FROM dav_credentials WHERE owner_subject=? AND device_id=? AND idempotency_hash=?`, credential.Owner, credential.DeviceID, keyHash).
		Scan(&existing.ID, &existing.Owner, &existing.DeviceID, &existing.AppID, &existing.SecretHash, &priorRequestHash, &created, &lastUsed, &expiry, &revoked)
	if err != nil {
		return DAVCredential{}, false, err
	}
	if priorRequestHash != requestHash {
		return DAVCredential{}, false, ErrDAVCredentialIdempotencyConflict
	}
	if existing.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return DAVCredential{}, false, fmt.Errorf("parse DAV credential creation time: %w", err)
	}
	if lastUsed != "" {
		if existing.LastUsedAt, err = time.Parse(time.RFC3339Nano, lastUsed); err != nil {
			return DAVCredential{}, false, fmt.Errorf("parse DAV credential last-used time: %w", err)
		}
	}
	if expiry != "" {
		if existing.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiry); err != nil {
			return DAVCredential{}, false, fmt.Errorf("parse DAV credential expiry: %w", err)
		}
	}
	if revoked != "" {
		if existing.RevokedAt, err = time.Parse(time.RFC3339Nano, revoked); err != nil {
			return DAVCredential{}, false, fmt.Errorf("parse DAV credential revocation: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return DAVCredential{}, false, err
	}
	return existing, false, nil
}

var ErrDAVCredentialIdempotencyConflict = errors.New("DAV credential idempotency key was reused with different input")

// ListDAVCredentials returns a user's credentials, or all household
// credentials when ownerSubject is empty. Secret hashes are never selected.
func (s *Store) ListDAVCredentials(ctx context.Context, ownerSubject string) ([]DAVCredential, error) {
	query := `SELECT c.credential_id,c.owner_subject,c.device_id,d.label,c.app_id,c.created_at,c.last_used_at,c.expires_at,c.revoked_at
		FROM dav_credentials c JOIN enrolled_devices d ON d.device_id=c.device_id`
	args := []any{}
	if ownerSubject != "" {
		query += ` WHERE c.owner_subject=?`
		args = append(args, ownerSubject)
	}
	query += ` ORDER BY c.created_at DESC,c.credential_id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []DAVCredential
	for rows.Next() {
		var item DAVCredential
		var created, lastUsed, expiry, revoked string
		if err := rows.Scan(&item.ID, &item.Owner, &item.DeviceID, &item.DeviceLabel, &item.AppID, &created, &lastUsed, &expiry, &revoked); err != nil {
			return nil, err
		}
		if item.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
			return nil, fmt.Errorf("parse DAV credential creation time: %w", err)
		}
		if lastUsed != "" {
			if item.LastUsedAt, err = time.Parse(time.RFC3339Nano, lastUsed); err != nil {
				return nil, fmt.Errorf("parse DAV credential last-used time: %w", err)
			}
		}
		if expiry != "" {
			if item.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiry); err != nil {
				return nil, fmt.Errorf("parse DAV credential expiry: %w", err)
			}
		}
		if revoked != "" {
			if item.RevokedAt, err = time.Parse(time.RFC3339Nano, revoked); err != nil {
				return nil, fmt.Errorf("parse DAV credential revocation: %w", err)
			}
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// GetDAVCredential returns the secret hash and revocation metadata for one
// native DAV authentication attempt. Callers must still recheck the owner,
// enrolled device, and current app grant through authz.Manager.
func (s *Store) GetDAVCredential(ctx context.Context, id string) (DAVCredential, error) {
	if !validDAVHex(id, 32) {
		return DAVCredential{}, sql.ErrNoRows
	}
	var item DAVCredential
	var created, lastUsed, expiry, revoked string
	err := s.db.QueryRowContext(ctx, `SELECT credential_id,owner_subject,device_id,app_id,secret_hash,created_at,last_used_at,expires_at,revoked_at
		FROM dav_credentials WHERE credential_id=?`, id).
		Scan(&item.ID, &item.Owner, &item.DeviceID, &item.AppID, &item.SecretHash, &created, &lastUsed, &expiry, &revoked)
	if err != nil {
		return DAVCredential{}, err
	}
	if item.CreatedAt, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return DAVCredential{}, fmt.Errorf("parse DAV credential creation time: %w", err)
	}
	if lastUsed != "" {
		if item.LastUsedAt, err = time.Parse(time.RFC3339Nano, lastUsed); err != nil {
			return DAVCredential{}, fmt.Errorf("parse DAV credential last-used time: %w", err)
		}
	}
	if expiry != "" {
		if item.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiry); err != nil {
			return DAVCredential{}, fmt.Errorf("parse DAV credential expiry: %w", err)
		}
	}
	if revoked != "" {
		if item.RevokedAt, err = time.Parse(time.RFC3339Nano, revoked); err != nil {
			return DAVCredential{}, fmt.Errorf("parse DAV credential revocation: %w", err)
		}
	}
	return item, nil
}

// MarkDAVCredentialUsed monotonically records the most recent request that
// passed HomeOS authentication and authorization. It stores no request data.
func (s *Store) MarkDAVCredentialUsed(ctx context.Context, id string, usedAt time.Time) error {
	if !validDAVHex(id, 32) || usedAt.IsZero() {
		return errors.New("DAV credential last-used fields are invalid")
	}
	used := timestamp(usedAt)
	result, err := s.db.ExecContext(ctx, `UPDATE dav_credentials
		SET last_used_at=CASE WHEN last_used_at='' OR last_used_at<? THEN ? ELSE last_used_at END
		WHERE credential_id=?`, used, used, id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RevokeDAVCredential revokes an owned credential. When allowAny is true, the
// caller is a household Owner/Admin and ownerSubject is ignored. Missing and
// unauthorized IDs both return found=false.
func (s *Store) RevokeDAVCredential(ctx context.Context, id, ownerSubject string, allowAny bool, revokedAt time.Time) (bool, error) {
	if !validDAVHex(id, 32) || revokedAt.IsZero() || !allowAny && ownerSubject == "" {
		return false, errors.New("DAV credential revocation fields are invalid")
	}
	query := `UPDATE dav_credentials SET revoked_at=? WHERE credential_id=? AND revoked_at=''`
	args := []any{timestamp(revokedAt), id}
	if !allowAny {
		query += ` AND owner_subject=?`
		args = append(args, ownerSubject)
	}
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if changed == 1 {
		return true, nil
	}
	query = `SELECT 1 FROM dav_credentials WHERE credential_id=?`
	args = []any{id}
	if !allowAny {
		query += ` AND owner_subject=?`
		args = append(args, ownerSubject)
	}
	var exists int
	err = s.db.QueryRowContext(ctx, query, args...).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func validDAVHex(value string, length int) bool {
	if len(value) != length || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
