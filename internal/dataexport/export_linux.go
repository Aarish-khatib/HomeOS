//go:build linux

package dataexport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"

	"homeos/internal/atlas/evidence"
)

const (
	SchemaVersion       = 1
	MinHomeOSSchema     = 30
	DefaultMaxRows      = 100_000
	DefaultMaxPlaintext = 64 << 20
	maxRecipientBytes   = 8 << 10
	maxRecipients       = 16
)

var exportNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,118}\.json\.age$`)

// exportHooks make the filesystem failure boundaries deterministic in tests.
// Production always uses the defaults installed by defaultExportHooks.
type exportHooks struct {
	readRecipients func(string) ([]age.Recipient, error)
	wrapOutput     func(io.Writer) io.Writer
	syncFile       func(*os.File) error
	syncDirectory  func(int) error
	beforePublish  func(int, string) error
}

func defaultExportHooks() exportHooks {
	return exportHooks{
		readRecipients: readRecipients,
		wrapOutput:     func(w io.Writer) io.Writer { return w },
		syncFile:       func(file *os.File) error { return file.Sync() },
		syncDirectory:  unix.Fsync,
		beforePublish:  func(int, string) error { return nil },
	}
}

type exportEnvelope struct {
	Format        string            `json:"format"`
	SchemaVersion int               `json:"schemaVersion"`
	ExportedAt    time.Time         `json:"exportedAt"`
	Datasets      []exportedDataset `json:"datasets"`
}

type exportedDataset struct {
	Name    DatasetName     `json:"name"`
	Count   int             `json:"count"`
	SHA256  string          `json:"sha256"`
	Records json.RawMessage `json:"records"`
}

type exportWriter struct {
	w       io.Writer
	written int64
	limit   int64
}

func (w *exportWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > w.limit-w.written {
		return 0, errors.New("export exceeds the plaintext size limit")
	}
	n, err := w.w.Write(data)
	w.written += int64(n)
	return n, err
}

type boundedDataset struct {
	name    DatasetName
	count   int
	content []byte
	digest  string
}

type recordAccumulator[T any] struct {
	values []T
	bytes  int64
	limit  int64
}

func (records *recordAccumulator[T]) append(value T) error {
	encoded, err := json.Marshal(value)
	if err != nil || records.bytes+int64(len(encoded))+1 > records.limit {
		return errors.New("dataset serialization is invalid or oversized")
	}
	records.values = append(records.values, value)
	records.bytes += int64(len(encoded)) + 1
	return nil
}

func export(ctx context.Context, options Options) (Result, error) {
	return exportWithHooks(ctx, options, defaultExportHooks())
}

func exportWithHooks(ctx context.Context, options Options, hooks exportHooks) (Result, error) {
	defaults := defaultExportHooks()
	if hooks.readRecipients == nil {
		hooks.readRecipients = defaults.readRecipients
	}
	if hooks.wrapOutput == nil {
		hooks.wrapOutput = defaults.wrapOutput
	}
	if hooks.syncFile == nil {
		hooks.syncFile = defaults.syncFile
	}
	if hooks.syncDirectory == nil {
		hooks.syncDirectory = defaults.syncDirectory
	}
	if hooks.beforePublish == nil {
		hooks.beforePublish = defaults.beforePublish
	}
	if os.Geteuid() != 0 {
		return Result{}, errors.New("data export requires root")
	}
	maxRows := options.MaxRows
	if maxRows <= 0 || maxRows > DefaultMaxRows {
		maxRows = DefaultMaxRows
	}
	maxBytes := options.MaxBytes
	if maxBytes <= 0 || maxBytes > DefaultMaxPlaintext {
		maxBytes = DefaultMaxPlaintext
	}
	if err := validateOptions(options); err != nil {
		return Result{}, err
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	exportedAt := now().UTC()
	if exportedAt.IsZero() {
		return Result{}, errors.New("export clock is invalid")
	}
	recipients, err := hooks.readRecipients(options.RecipientFile)
	if err != nil {
		return Result{}, errors.New("recipient file is invalid")
	}
	database, conn, tx, err := openSnapshot(ctx, options.DatabasePath)
	if err != nil {
		return Result{}, errors.New("HomeOS database is unavailable or invalid")
	}
	defer database.Close()
	defer conn.Close()
	defer tx.Rollback()
	datasets := make([]boundedDataset, 0, len(options.Datasets))
	selected := append([]DatasetName(nil), options.Datasets...)
	sort.Slice(selected, func(i, j int) bool { return selected[i] < selected[j] })
	var plaintextBytes int64
	for _, name := range selected {
		remaining := maxBytes - plaintextBytes
		if remaining <= 0 {
			return Result{}, errors.New("export exceeds the plaintext size limit")
		}
		dataset, err := readDataset(ctx, tx, name, maxRows, remaining)
		if err != nil {
			return Result{}, fmt.Errorf("could not read selected dataset %q", name)
		}
		plaintextBytes += int64(len(dataset.content))
		if plaintextBytes > maxBytes {
			return Result{}, errors.New("export exceeds the plaintext size limit")
		}
		datasets = append(datasets, dataset)
	}
	if err := tx.Commit(); err != nil {
		return Result{}, errors.New("could not finish the consistent export snapshot")
	}
	outputDirectory, outputName, err := openOutputDirectory(options.OutputPath)
	if err != nil {
		return Result{}, errors.New("output path is not a new file in a protected root directory")
	}
	defer unix.Close(outputDirectory)
	temporaryName, err := createTemporaryName(outputDirectory)
	if err != nil {
		return Result{}, errors.New("could not create an export staging file")
	}
	fileFD, err := unix.Openat(outputDirectory, temporaryName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return Result{}, errors.New("could not create an export staging file")
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(outputDirectory, temporaryName, 0)
		}
	}()
	file := os.NewFile(uintptr(fileFD), "homeos-data-export")
	if file == nil {
		_ = unix.Close(fileFD)
		return Result{}, errors.New("could not open an export staging file")
	}
	if err := unix.Fchmod(fileFD, 0o600); err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not protect the export staging file")
	}
	cryptWriter, err := age.Encrypt(hooks.wrapOutput(file), recipients...)
	if err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not initialize export encryption")
	}
	bounded := &exportWriter{w: cryptWriter, limit: maxBytes}
	if err := writeEnvelope(bounded, exportedAt, datasets); err != nil {
		_ = cryptWriter.Close()
		_ = file.Close()
		return Result{}, errors.New("could not encrypt the selected data")
	}
	if err := cryptWriter.Close(); err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not finalize export encryption")
	}
	if err := hooks.syncFile(file); err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not sync the encrypted export")
	}
	fileInfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not verify the encrypted export")
	}
	var publishedStat unix.Stat_t
	if err := unix.Fstat(fileFD, &publishedStat); err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not verify the encrypted export")
	}
	if err := file.Close(); err != nil {
		return Result{}, errors.New("could not close the encrypted export")
	}
	if err := hooks.beforePublish(outputDirectory, outputName); err != nil {
		_ = file.Close()
		return Result{}, errors.New("could not publish the encrypted export without overwriting")
	}
	if err := unix.Renameat2(outputDirectory, temporaryName, outputDirectory, outputName, unix.RENAME_NOREPLACE); err != nil {
		return Result{}, errors.New("could not publish the encrypted export without overwriting")
	}
	published = true
	if err := hooks.syncDirectory(outputDirectory); err != nil {
		removePublishedFile(outputDirectory, outputName, publishedStat)
		published = false
		return Result{}, errors.New("could not sync the export directory")
	}
	result := Result{OutputName: outputName, EncryptedSize: fileInfo.Size(), Datasets: make([]DatasetResult, 0, len(datasets))}
	for _, dataset := range datasets {
		result.Datasets = append(result.Datasets, DatasetResult{Name: dataset.name, Count: dataset.count})
	}
	return result, nil
}

func validateOptions(options Options) error {
	if !filepath.IsAbs(options.DatabasePath) || filepath.Clean(options.DatabasePath) != options.DatabasePath ||
		!filepath.IsAbs(options.RecipientFile) || filepath.Clean(options.RecipientFile) != options.RecipientFile ||
		!filepath.IsAbs(options.OutputPath) || filepath.Clean(options.OutputPath) != options.OutputPath {
		return errors.New("database, recipient and output paths must be absolute and normalized")
	}
	if !exportNamePattern.MatchString(filepath.Base(options.OutputPath)) || len(options.Datasets) == 0 || len(options.Datasets) > 5 {
		return errors.New("output filename or dataset selection is invalid")
	}
	if filepath.Base(options.DatabasePath) == "." || filepath.Base(options.RecipientFile) == "." {
		return errors.New("database or recipient file path is invalid")
	}
	seen := make(map[DatasetName]struct{}, len(options.Datasets))
	for _, name := range options.Datasets {
		if !validDatasetName(name) {
			return errors.New("dataset selection contains an unsupported name")
		}
		if _, exists := seen[name]; exists {
			return errors.New("dataset selection contains duplicates")
		}
		seen[name] = struct{}{}
	}
	return nil
}

func validDatasetName(name DatasetName) bool {
	switch name {
	case Household, Apps, Activity, Workers, Atlas:
		return true
	default:
		return false
	}
}

func openSnapshot(ctx context.Context, databasePath string) (*sql.DB, *sql.Conn, *sql.Tx, error) {
	info, err := os.Lstat(databasePath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, nil, nil, errors.New("database path is not a regular non-symlink file")
	}
	uri := (&url.URL{Scheme: "file", Path: databasePath}).String() + "?mode=ro"
	database, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, nil, nil, err
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	conn, err := database.Conn(ctx)
	if err != nil {
		database.Close()
		return nil, nil, nil, err
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA query_only=ON"); err != nil {
		conn.Close()
		database.Close()
		return nil, nil, nil, err
	}
	var integrity string
	if err := conn.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		conn.Close()
		database.Close()
		return nil, nil, nil, errors.New("database integrity check failed")
	}
	var schema int
	if err := conn.QueryRowContext(ctx, "SELECT COALESCE(MAX(version),0) FROM schema_migrations").Scan(&schema); err != nil || schema < MinHomeOSSchema {
		conn.Close()
		database.Close()
		return nil, nil, nil, errors.New("database schema is unsupported")
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		conn.Close()
		database.Close()
		return nil, nil, nil, err
	}
	return database, conn, tx, nil
}

func readDataset(ctx context.Context, tx *sql.Tx, name DatasetName, maxRows int, maxBytes int64) (boundedDataset, error) {
	var records []byte
	var count int
	var err error
	switch name {
	case Household:
		records, count, err = readHousehold(ctx, tx, maxRows, maxBytes)
	case Apps:
		records, count, err = readApps(ctx, tx, maxRows, maxBytes)
	case Activity:
		records, count, err = readActivity(ctx, tx, maxRows, maxBytes)
	case Workers:
		records, count, err = readWorkers(ctx, tx, maxRows, maxBytes)
	case Atlas:
		records, count, err = readAtlas(ctx, tx, maxRows, maxBytes)
	default:
		err = errors.New("unsupported dataset")
	}
	if err != nil {
		return boundedDataset{}, err
	}
	digest := sha256.Sum256(records)
	return boundedDataset{name: name, count: count, content: records, digest: hex.EncodeToString(digest[:])}, nil
}

type householdRecord struct {
	Kind        string     `json:"kind"`
	Subject     string     `json:"subject"`
	DisplayName string     `json:"displayName,omitempty"`
	Disabled    bool       `json:"disabled,omitempty"`
	AppID       string     `json:"appId,omitempty"`
	DeviceID    string     `json:"deviceId,omitempty"`
	Role        string     `json:"role,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   *time.Time `json:"updatedAt,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
}

type appRecord struct {
	AppID     string    `json:"appId"`
	Publisher string    `json:"publisher"`
	Source    string    `json:"source"`
	Version   string    `json:"version"`
	Digest    string    `json:"digest"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type activityRecord struct {
	Kind      string    `json:"kind"`
	ID        string    `json:"id"`
	AppID     string    `json:"appId,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	DeviceID  string    `json:"deviceId,omitempty"`
	WorkerID  string    `json:"workerId,omitempty"`
	EventType string    `json:"eventType,omitempty"`
	SourceID  string    `json:"sourceId,omitempty"`
	Operation string    `json:"operation,omitempty"`
	State     string    `json:"state,omitempty"`
	Action    string    `json:"action,omitempty"`
	Target    string    `json:"target,omitempty"`
	Result    string    `json:"result,omitempty"`
	Attempt   int       `json:"attempt,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
	ReadAt    time.Time `json:"readAt,omitempty"`
}

type workerRecord struct {
	WorkerID     string          `json:"workerId"`
	OwnerSubject string          `json:"ownerSubject"`
	Label        string          `json:"label"`
	Platform     string          `json:"platform"`
	Capabilities json.RawMessage `json:"capabilities"`
	State        string          `json:"state"`
	PairedAt     time.Time       `json:"pairedAt"`
	LastSeenAt   time.Time       `json:"lastSeenAt,omitempty"`
}

type atlasRecord struct {
	SourceID    string               `json:"sourceId"`
	Observation evidence.Observation `json:"observation"`
}

func readHousehold(ctx context.Context, tx *sql.Tx, maxRows int, maxBytes int64) ([]byte, int, error) {
	records := recordAccumulator[householdRecord]{limit: maxBytes}
	users, err := tx.QueryContext(ctx, `SELECT subject,display_name,disabled,created_at,updated_at FROM household_users ORDER BY subject`)
	if err != nil {
		return nil, 0, err
	}
	for users.Next() {
		var record householdRecord
		var disabled int
		var created, updated string
		if err := users.Scan(&record.Subject, &record.DisplayName, &disabled, &created, &updated); err != nil {
			users.Close()
			return nil, 0, err
		}
		record.Kind, record.Disabled = "user", disabled != 0
		record.CreatedAt, err = parseTime(created)
		if err != nil {
			users.Close()
			return nil, 0, err
		}
		updatedAt, timeErr := parseTime(updated)
		err = timeErr
		if err != nil {
			users.Close()
			return nil, 0, err
		}
		if !updatedAt.IsZero() {
			record.UpdatedAt = &updatedAt
		}
		if err := records.append(record); err != nil {
			users.Close()
			return nil, 0, err
		}
		if len(records.values) > maxRows {
			users.Close()
			return nil, 0, errors.New("dataset row limit exceeded")
		}
	}
	if err := users.Err(); err != nil {
		users.Close()
		return nil, 0, err
	}
	if err := users.Close(); err != nil {
		return nil, 0, err
	}
	grants, err := tx.QueryContext(ctx, `SELECT user_subject,app_id,device_id,role,created_at,COALESCE(expires_at,'') FROM role_grants ORDER BY user_subject,app_id,device_id,role`)
	if err != nil {
		return nil, 0, err
	}
	for grants.Next() {
		var record householdRecord
		var created, expires string
		if err := grants.Scan(&record.Subject, &record.AppID, &record.DeviceID, &record.Role, &created, &expires); err != nil {
			grants.Close()
			return nil, 0, err
		}
		record.Kind = "role-grant"
		record.CreatedAt, err = parseTime(created)
		if err == nil && expires != "" {
			var expiry time.Time
			expiry, err = parseTime(expires)
			if err == nil {
				record.ExpiresAt = &expiry
			}
		}
		if err != nil {
			grants.Close()
			return nil, 0, err
		}
		if err := records.append(record); err != nil {
			grants.Close()
			return nil, 0, err
		}
		if len(records.values) > maxRows {
			grants.Close()
			return nil, 0, errors.New("dataset row limit exceeded")
		}
	}
	if err := grants.Err(); err != nil {
		grants.Close()
		return nil, 0, err
	}
	if err := grants.Close(); err != nil {
		return nil, 0, err
	}
	return encodeRecords(records.values, maxRows, maxBytes)
}

func readApps(ctx context.Context, tx *sql.Tx, maxRows int, maxBytes int64) ([]byte, int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT app_id,publisher,source,version,digest,state,created_at,updated_at FROM apps WHERE state<>'removed' ORDER BY app_id`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	records := recordAccumulator[appRecord]{limit: maxBytes}
	for rows.Next() {
		var record appRecord
		var created, updated string
		if err := rows.Scan(&record.AppID, &record.Publisher, &record.Source, &record.Version, &record.Digest, &record.State, &created, &updated); err != nil {
			return nil, 0, err
		}
		if record.CreatedAt, err = parseTime(created); err == nil {
			record.UpdatedAt, err = parseTime(updated)
		}
		if err != nil {
			return nil, 0, err
		}
		if err := records.append(record); err != nil {
			return nil, 0, err
		}
		if len(records.values) > maxRows {
			return nil, 0, errors.New("dataset row limit exceeded")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return encodeRecords(records.values, maxRows, maxBytes)
}

func readActivity(ctx context.Context, tx *sql.Tx, maxRows int, maxBytes int64) ([]byte, int, error) {
	records := recordAccumulator[activityRecord]{limit: maxBytes}
	appendQuery := func(query string, scan func(*sql.Rows) (activityRecord, error)) error {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			record, err := scan(rows)
			if err != nil {
				return err
			}
			if err := records.append(record); err != nil {
				return err
			}
			if len(records.values) > maxRows {
				return errors.New("dataset row limit exceeded")
			}
		}
		return rows.Err()
	}
	if err := appendQuery(`SELECT notification_id,user_subject,event_type,source_id,created_at,COALESCE(read_at,'') FROM notifications ORDER BY notification_id`, func(rows *sql.Rows) (activityRecord, error) {
		var row activityRecord
		var created, read string
		if err := rows.Scan(&row.ID, &row.Subject, &row.EventType, &row.SourceID, &created, &read); err != nil {
			return row, err
		}
		row.Kind = "notification"
		row.CreatedAt, _ = parseTime(created)
		if created != "" && row.CreatedAt.IsZero() {
			return row, errors.New("notification timestamp is invalid")
		}
		if read != "" {
			row.ReadAt, _ = parseTime(read)
			if row.ReadAt.IsZero() {
				return row, errors.New("notification read timestamp is invalid")
			}
		}
		return row, nil
	}); err != nil {
		return nil, 0, err
	}
	if err := appendQuery(`SELECT event_id,app_id,event_type,created_at FROM app_events ORDER BY event_id`, func(rows *sql.Rows) (activityRecord, error) {
		var row activityRecord
		var id int64
		var created string
		if err := rows.Scan(&id, &row.AppID, &row.EventType, &created); err != nil {
			return row, err
		}
		row.Kind, row.ID = "app-event", fmt.Sprintf("%d", id)
		row.CreatedAt, _ = parseTime(created)
		if row.CreatedAt.IsZero() {
			return row, errors.New("app event timestamp is invalid")
		}
		return row, nil
	}); err != nil {
		return nil, 0, err
	}
	if err := appendQuery(`SELECT job_id,app_id,operation,state,requested_by,created_at,updated_at FROM lifecycle_jobs ORDER BY job_id`, func(rows *sql.Rows) (activityRecord, error) {
		var row activityRecord
		var created, updated string
		if err := rows.Scan(&row.ID, &row.AppID, &row.Operation, &row.State, &row.Subject, &created, &updated); err != nil {
			return row, err
		}
		row.Kind = "app-job"
		row.CreatedAt, _ = parseTime(created)
		row.UpdatedAt, _ = parseTime(updated)
		if row.CreatedAt.IsZero() || row.UpdatedAt.IsZero() {
			return row, errors.New("app job timestamp is invalid")
		}
		return row, nil
	}); err != nil {
		return nil, 0, err
	}
	if err := appendQuery(`SELECT event_id,actor_subject,device_id,action,target,result,created_at FROM audit_events ORDER BY event_id`, func(rows *sql.Rows) (activityRecord, error) {
		var row activityRecord
		var id int64
		var created string
		if err := rows.Scan(&id, &row.Subject, &row.DeviceID, &row.Action, &row.Target, &row.Result, &created); err != nil {
			return row, err
		}
		row.Kind, row.ID = "audit", fmt.Sprintf("%d", id)
		row.CreatedAt, _ = parseTime(created)
		if row.CreatedAt.IsZero() {
			return row, errors.New("audit timestamp is invalid")
		}
		return row, nil
	}); err != nil {
		return nil, 0, err
	}
	if err := appendQuery(`SELECT job_id,owner_subject,worker_id,job_type,state,attempt,created_at,updated_at FROM worker_jobs ORDER BY job_id`, func(rows *sql.Rows) (activityRecord, error) {
		var row activityRecord
		var created, updated string
		if err := rows.Scan(&row.ID, &row.Subject, &row.WorkerID, &row.Operation, &row.State, &row.Attempt, &created, &updated); err != nil {
			return row, err
		}
		row.Kind = "worker-job"
		row.CreatedAt, _ = parseTime(created)
		row.UpdatedAt, _ = parseTime(updated)
		if row.CreatedAt.IsZero() || row.UpdatedAt.IsZero() {
			return row, errors.New("worker job timestamp is invalid")
		}
		return row, nil
	}); err != nil {
		return nil, 0, err
	}
	sort.Slice(records.values, func(i, j int) bool {
		if records.values[i].Kind == records.values[j].Kind {
			return records.values[i].ID < records.values[j].ID
		}
		return records.values[i].Kind < records.values[j].Kind
	})
	return encodeRecords(records.values, maxRows, maxBytes)
}

func readWorkers(ctx context.Context, tx *sql.Tx, maxRows int, maxBytes int64) ([]byte, int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT worker_id,owner_subject,label,platform,capabilities_json,state,paired_at,COALESCE(last_seen_at,'') FROM homeos_workers ORDER BY worker_id`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	records := recordAccumulator[workerRecord]{limit: maxBytes}
	for rows.Next() {
		var record workerRecord
		var capabilities []byte
		var paired, lastSeen string
		if err := rows.Scan(&record.WorkerID, &record.OwnerSubject, &record.Label, &record.Platform, &capabilities, &record.State, &paired, &lastSeen); err != nil {
			return nil, 0, err
		}
		var capabilityNames []string
		if err := json.Unmarshal(capabilities, &capabilityNames); err != nil || capabilityNames == nil {
			return nil, 0, errors.New("worker capabilities are invalid")
		}
		record.Capabilities, err = json.Marshal(capabilityNames)
		if err != nil {
			return nil, 0, errors.New("worker capabilities are invalid")
		}
		record.PairedAt, err = parseTime(paired)
		if err == nil && lastSeen != "" {
			record.LastSeenAt, err = parseTime(lastSeen)
		}
		if err != nil || record.PairedAt.IsZero() {
			return nil, 0, errors.New("worker timestamps are invalid")
		}
		if err := records.append(record); err != nil {
			return nil, 0, err
		}
		if len(records.values) > maxRows {
			return nil, 0, errors.New("dataset row limit exceeded")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return encodeRecords(records.values, maxRows, maxBytes)
}

func readAtlas(ctx context.Context, tx *sql.Tx, maxRows int, maxBytes int64) ([]byte, int, error) {
	type sourceTable struct{ sourceID, tableName string }
	sources := []sourceTable{{"usgs-earthquakes", "atlas_observations"}, {"adsblol-aircraft", "atlas_aircraft_observations"},
		{"firms-fire-detections", "atlas_firms_fire_observations"}, {"gdacs-global-disasters", "atlas_gdacs_disaster_observations"}}
	records := recordAccumulator[atlasRecord]{limit: maxBytes}
	for _, source := range sources {
		query := "SELECT observation_id,record_json FROM " + source.tableName + " ORDER BY observation_id"
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return nil, 0, err
		}
		for rows.Next() {
			var id string
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return nil, 0, err
			}
			observation, err := evidence.Decode(raw)
			if err != nil || observation.ID != id || observation.Source.ID != source.sourceID {
				rows.Close()
				return nil, 0, errors.New("Atlas record is invalid")
			}
			if err := records.append(atlasRecord{SourceID: source.sourceID, Observation: observation}); err != nil {
				rows.Close()
				return nil, 0, err
			}
			if len(records.values) > maxRows {
				rows.Close()
				return nil, 0, errors.New("dataset row limit exceeded")
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if err := rows.Close(); err != nil {
			return nil, 0, err
		}
	}
	sort.Slice(records.values, func(i, j int) bool {
		if records.values[i].SourceID == records.values[j].SourceID {
			return records.values[i].Observation.ID < records.values[j].Observation.ID
		}
		return records.values[i].SourceID < records.values[j].SourceID
	})
	return encodeRecords(records.values, maxRows, maxBytes)
}

func encodeRecords(records any, maxRows int, maxBytes int64) ([]byte, int, error) {
	count := 0
	var encoded []byte
	var err error
	switch value := records.(type) {
	case []householdRecord:
		count = len(value)
		encoded, err = encodeTypedRecords(value, maxBytes)
	case []appRecord:
		count = len(value)
		encoded, err = encodeTypedRecords(value, maxBytes)
	case []activityRecord:
		count = len(value)
		encoded, err = encodeTypedRecords(value, maxBytes)
	case []workerRecord:
		count = len(value)
		encoded, err = encodeTypedRecords(value, maxBytes)
	case []atlasRecord:
		count = len(value)
		encoded, err = encodeTypedRecords(value, maxBytes)
	default:
		return nil, 0, errors.New("dataset type is unsupported")
	}
	if err != nil {
		return nil, 0, errors.New("dataset serialization is invalid or oversized")
	}
	if count > maxRows {
		return nil, 0, errors.New("dataset row limit exceeded")
	}
	return encoded, count, nil
}

func encodeTypedRecords[T any](records []T, maxBytes int64) ([]byte, error) {
	var output bytes.Buffer
	if maxBytes < 2 {
		return nil, errors.New("dataset serialization is oversized")
	}
	output.WriteByte('[')
	for index, record := range records {
		encoded, err := json.Marshal(record)
		if err != nil {
			return nil, err
		}
		extra := int64(len(encoded))
		if index > 0 {
			extra++
		}
		if int64(output.Len())+extra+1 > maxBytes {
			return nil, errors.New("dataset serialization is oversized")
		}
		if index > 0 {
			output.WriteByte(',')
		}
		output.Write(encoded)
	}
	output.WriteByte(']')
	return output.Bytes(), nil
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, errors.New("stored timestamp is invalid")
	}
	return parsed.UTC(), nil
}

func writeEnvelope(w io.Writer, exportedAt time.Time, datasets []boundedDataset) error {
	if _, err := io.WriteString(w, `{"format":"homeos-native-export","schemaVersion":1,"exportedAt":`); err != nil {
		return err
	}
	timestamp, err := json.Marshal(exportedAt)
	if err != nil {
		return err
	}
	if _, err := w.Write(timestamp); err != nil {
		return err
	}
	if _, err := io.WriteString(w, `,"datasets":[`); err != nil {
		return err
	}
	for i, dataset := range datasets {
		if i > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		name, _ := json.Marshal(dataset.name)
		if _, err := fmt.Fprintf(w, `{"name":%s,"count":%d,"sha256":%q,"records":`, name, dataset.count, dataset.digest); err != nil {
			return err
		}
		if _, err := w.Write(dataset.content); err != nil {
			return err
		}
		if _, err := io.WriteString(w, "}"); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, "]}")
	return err
}

func readRecipients(path string) ([]age.Recipient, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxRecipientBytes {
		return nil, errors.New("recipient file is invalid")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Mode&0o022 != 0 {
		return nil, errors.New("recipient file permissions are invalid")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > maxRecipientBytes {
		return nil, errors.New("recipient file cannot be read")
	}
	var recipients []age.Recipient
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(recipients) >= maxRecipients {
			return nil, errors.New("recipient count exceeds its limit")
		}
		recipient, err := age.ParseX25519Recipient(line)
		if err != nil {
			return nil, errors.New("recipient entry is invalid")
		}
		recipients = append(recipients, recipient)
	}
	if len(recipients) == 0 {
		return nil, errors.New("recipient file contains no recipients")
	}
	return recipients, nil
}

func openOutputDirectory(outputPath string) (int, string, error) {
	directory := filepath.Dir(outputPath)
	name := filepath.Base(outputPath)
	if !exportNamePattern.MatchString(name) {
		return -1, "", errors.New("output file name is invalid")
	}
	fd, err := openDirectoryNoSymlinks(directory)
	if err != nil {
		return -1, "", err
	}
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil || info.Uid != 0 || info.Mode&0o777 != 0o700 || info.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 || info.Mode&unix.S_IFMT != unix.S_IFDIR {
		unix.Close(fd)
		return -1, "", errors.New("output directory owner or mode is invalid")
	}
	if err := unix.Fstatat(fd, name, &unix.Stat_t{}, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		unix.Close(fd)
		return -1, "", errors.New("output already exists")
	} else if !errors.Is(err, unix.ENOENT) {
		unix.Close(fd)
		return -1, "", errors.New("output path cannot be checked")
	}
	return fd, name, nil
}

func openDirectoryNoSymlinks(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, errors.New("directory path is invalid")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if component == "" {
			continue
		}
		next, openErr := unix.Openat(fd, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}

func createTemporaryName(directoryFD int) (string, error) {
	var random [16]byte
	for attempts := 0; attempts < 5; attempts++ {
		if _, err := rand.Read(random[:]); err != nil {
			return "", err
		}
		name := ".homeos-data-export-" + hex.EncodeToString(random[:]) + ".tmp"
		var existing unix.Stat_t
		err := unix.Fstatat(directoryFD, name, &existing, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			continue
		}
		if !errors.Is(err, unix.ENOENT) {
			return "", err
		}
		return name, nil
	}
	return "", errors.New("could not allocate export temporary name")
}

func removePublishedFile(directoryFD int, name string, published unix.Stat_t) {
	var current unix.Stat_t
	if err := unix.Fstatat(directoryFD, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return
	}
	if current.Dev != published.Dev || current.Ino != published.Ino || current.Mode&unix.S_IFMT != unix.S_IFREG {
		return
	}
	if unix.Unlinkat(directoryFD, name, 0) == nil {
		_ = unix.Fsync(directoryFD)
	}
}

func hashRecords(records []byte) string {
	var digest hash.Hash = sha256.New()
	_, _ = digest.Write(records)
	return hex.EncodeToString(digest.Sum(nil))
}
