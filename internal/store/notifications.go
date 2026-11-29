package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	MaxNotificationsPerUser = 500
	MaxNotificationPageSize = 100
	notificationRetention   = 90 * 24 * time.Hour
)

var notificationSourceIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func validNotificationType(value string) bool {
	switch value {
	case "app-job-failed", "worker-job-failed", "minecraft-client-job-failed", "minecraft-client-job-reconciliation", "catalog-install-plan-attention":
		return true
	default:
		return false
	}
}

func newNotificationID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errors.New("notification ID could not be generated")
	}
	return hex.EncodeToString(raw[:]), nil
}

func notificationTimestamp(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// insertFailureNotificationTx stores fixed metadata only. It must be called
// inside the transaction that changes the source job to a terminal or
// owner-attention state.
func insertFailureNotificationTx(ctx context.Context, tx *sql.Tx, subject, eventType, sourceID string, now time.Time) error {
	if subject == "" || len(subject) > 512 || !validNotificationType(eventType) || !notificationSourceIDPattern.MatchString(sourceID) || now.IsZero() {
		return errors.New("notification metadata is invalid")
	}
	now = now.UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM notifications WHERE user_subject=? AND created_at<?`,
		subject, notificationTimestamp(now.Add(-notificationRetention))); err != nil {
		return fmt.Errorf("prune expired notifications: %w", err)
	}
	notificationID, err := newNotificationID()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at)
		VALUES(?,?,?,?,?) ON CONFLICT(user_subject,event_type,source_id) DO NOTHING`,
		notificationID, subject, eventType, sourceID, notificationTimestamp(now)); err != nil {
		return fmt.Errorf("insert notification: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notifications WHERE user_subject=? AND notification_id NOT IN (
		SELECT notification_id FROM notifications WHERE user_subject=? ORDER BY created_at DESC,notification_id DESC LIMIT ?)`,
		subject, subject, MaxNotificationsPerUser); err != nil {
		return fmt.Errorf("enforce notification limit: %w", err)
	}
	return nil
}

func (s *Store) ListNotifications(ctx context.Context, subject, beforeID string, limit int) ([]Notification, error) {
	if subject == "" || len(subject) > 512 || beforeID != "" && !notificationSourceIDPattern.MatchString(beforeID) || limit < 1 || limit > MaxNotificationPageSize {
		return nil, errors.New("notification query is invalid")
	}
	query := `SELECT notification_id,user_subject,event_type,source_id,created_at,read_at
		FROM notifications WHERE user_subject=?`
	args := []any{subject}
	if beforeID != "" {
		query += ` AND (created_at,notification_id) < (SELECT created_at,notification_id FROM notifications WHERE user_subject=? AND notification_id=?)`
		args = append(args, subject, beforeID)
	}
	query += ` ORDER BY created_at DESC,notification_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list notifications: %w", err)
	}
	defer rows.Close()
	items := make([]Notification, 0, limit)
	for rows.Next() {
		var item Notification
		var createdAt, readAt string
		if err := rows.Scan(&item.ID, &item.UserSubject, &item.Type, &item.SourceID, &createdAt, &readAt); err != nil {
			return nil, fmt.Errorf("scan notification: %w", err)
		}
		if item.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if readAt != "" {
			parsed, parseErr := parseTimestamp(readAt)
			if parseErr != nil {
				return nil, parseErr
			}
			item.ReadAt = &parsed
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate notifications: %w", err)
	}
	return items, nil
}

func (s *Store) MarkNotificationRead(ctx context.Context, subject, notificationID string, now time.Time) error {
	if subject == "" || len(subject) > 512 || !notificationSourceIDPattern.MatchString(notificationID) || now.IsZero() {
		return errors.New("notification read request is invalid")
	}
	result, err := s.db.ExecContext(ctx, `UPDATE notifications SET read_at=CASE WHEN read_at='' THEN ? ELSE read_at END
		WHERE notification_id=? AND user_subject=?`, notificationTimestamp(now), notificationID, subject)
	if err != nil {
		return fmt.Errorf("mark notification read: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check notification read: %w", err)
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}
