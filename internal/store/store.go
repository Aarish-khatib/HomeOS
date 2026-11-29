package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"

	"homeos/internal/manifest"
	"homeos/internal/workerjob"
)

const schemaVersion = 51

func validRecoveryDeviceID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for i, r := range value {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || i > 0 && (r == '.' || r == '_' || r == '-')) {
			return false
		}
	}
	return true
}

type Store struct {
	db                          *sql.DB
	workerJobsMu                sync.Mutex
	minecraftTransferDownloadMu sync.Mutex
}

type App struct {
	ID        string          `json:"appId"`
	Publisher string          `json:"publisher"`
	Source    string          `json:"source"`
	Version   string          `json:"version"`
	Digest    string          `json:"digest"`
	State     string          `json:"state"`
	Manifest  json.RawMessage `json:"manifest"`
	LastError string          `json:"lastError,omitempty"`
	CreatedAt time.Time       `json:"createdAt"`
	UpdatedAt time.Time       `json:"updatedAt"`
}

type AppSecretPresence struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

type AuditEvent struct {
	ID           int64     `json:"id"`
	RequestID    string    `json:"requestId"`
	ActorSubject string    `json:"actorSubject"`
	DeviceID     string    `json:"deviceId,omitempty"`
	Action       string    `json:"action"`
	Target       string    `json:"target"`
	Result       string    `json:"result"`
	CreatedAt    time.Time `json:"createdAt"`
}

type AppEvent struct {
	ID        int64     `json:"id"`
	AppID     string    `json:"appId"`
	Type      string    `json:"type"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"createdAt"`
}

// Notification exposes only fixed event metadata. Source error text and job
// inputs are deliberately kept out of this durable, cross-device inbox.
type Notification struct {
	ID          string     `json:"id"`
	Type        string     `json:"eventType"`
	SourceID    string     `json:"sourceId"`
	CreatedAt   time.Time  `json:"createdAt"`
	ReadAt      *time.Time `json:"readAt,omitempty"`
	UserSubject string     `json:"-"`
}

type Job struct {
	ID            string          `json:"jobId"`
	AppID         string          `json:"appId"`
	RequestKey    string          `json:"requestKey"`
	Operation     string          `json:"operation"`
	State         string          `json:"state"`
	PriorAppState string          `json:"-"`
	RequestedBy   string          `json:"requestedBy"`
	Error         string          `json:"error,omitempty"`
	Result        json.RawMessage `json:"result,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
	UpdatedAt     time.Time       `json:"updatedAt"`
}

type User struct {
	Subject     string    `json:"subject"`
	DisplayName string    `json:"displayName"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type Device struct {
	ID          string     `json:"deviceId"`
	UserSubject string     `json:"userSubject"`
	PublicKey   string     `json:"publicKey"`
	Label       string     `json:"label"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastSeenAt  *time.Time `json:"lastSeenAt,omitempty"`
}

// Worker records one opted-in worker device. PublicKey is intentionally
// available to repository callers for authentication, but API handlers must
// redact it before serialization.
type Worker struct {
	ID           string     `json:"workerId"`
	OwnerSubject string     `json:"ownerSubject"`
	PublicKey    string     `json:"-"`
	Label        string     `json:"label"`
	Platform     string     `json:"platform"`
	Capabilities []string   `json:"declaredCapabilities"`
	State        string     `json:"state"`
	PairedAt     time.Time  `json:"pairedAt"`
	LastSeenAt   *time.Time `json:"lastSeenAt,omitempty"`
}

type WorkerJobResult = workerjob.Result

// WorkerJob contains private input and lease state; API handlers must build
// explicit response types instead of serializing it directly.
type WorkerJob struct {
	ID             string           `json:"jobId"`
	OwnerSubject   string           `json:"-"`
	WorkerID       string           `json:"workerId"`
	RoutingMode    string           `json:"routingMode"`
	CandidateIDs   []string         `json:"-"`
	Type           string           `json:"type"`
	InputText      string           `json:"-"`
	State          string           `json:"state"`
	Attempt        int              `json:"attempt"`
	LeaseToken     string           `json:"-"`
	LeaseTokenHash string           `json:"-"`
	LeaseExpiresAt *time.Time       `json:"leaseExpiresAt,omitempty"`
	Result         *WorkerJobResult `json:"result,omitempty"`
	CreatedAt      time.Time        `json:"createdAt"`
	UpdatedAt      time.Time        `json:"updatedAt"`
}

type RoleGrant struct {
	ID          int64      `json:"grantId"`
	UserSubject string     `json:"userSubject"`
	DeviceID    string     `json:"deviceId,omitempty"`
	AppID       string     `json:"appId,omitempty"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
}

func Open(ctx context.Context, databasePath string) (*Store, error) {
	return open(ctx, databasePath, 0o600)
}

// OpenHomeOS opens HomeOS's shared live metadata database. The database and
// SQLite sidecars remain writable by their owner while granting read-only
// access to the dedicated system group on the setgid state directory.
func OpenHomeOS(ctx context.Context, databasePath string) (*Store, error) {
	return open(ctx, databasePath, 0o640)
}

func open(ctx context.Context, databasePath string, databaseMode uint32) (*Store, error) {
	if !filepath.IsAbs(databasePath) || filepath.Clean(databasePath) != databasePath {
		return nil, errors.New("database path must be absolute and normalized")
	}
	if err := os.MkdirAll(filepath.Dir(databasePath), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	dsn := (&url.URL{Scheme: "file", Path: filepath.ToSlash(databasePath)}).String()
	dsn += "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open SQLite database: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to SQLite database: %w", err)
	}
	store := &Store{db: db}
	if err := store.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := setDatabasePermissions(databasePath, databaseMode); err != nil {
		db.Close()
		return nil, fmt.Errorf("restrict database and SQLite sidecar permissions: %w", err)
	}
	return store, nil
}

func setDatabasePermissions(databasePath string, databaseMode uint32) error {
	directoryFD, err := openDatabaseDirectory(filepath.Dir(databasePath))
	if err != nil {
		return fmt.Errorf("open database directory: %w", err)
	}
	defer unix.Close(directoryFD)
	var directoryStat unix.Stat_t
	if err := unix.Fstat(directoryFD, &directoryStat); err != nil {
		return fmt.Errorf("inspect database directory: %w", err)
	}
	for _, name := range []string{filepath.Base(databasePath), filepath.Base(databasePath) + "-wal", filepath.Base(databasePath) + "-shm"} {
		fileFD, err := unix.Openat(directoryFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open %s without following symlinks: %w", name, err)
		}
		var fileStat unix.Stat_t
		statErr := unix.Fstat(fileFD, &fileStat)
		if statErr == nil && (fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Uid != directoryStat.Uid || fileStat.Gid != directoryStat.Gid) {
			statErr = fmt.Errorf("%s is not a regular database file owned by the service with its directory group", name)
		}
		if statErr == nil {
			statErr = unix.Fchmod(fileFD, databaseMode)
		}
		closeErr := unix.Close(fileFD)
		if statErr != nil || closeErr != nil {
			return errors.Join(statErr, closeErr)
		}
	}
	return nil
}

func openDatabaseDirectory(path string) (int, error) {
	const procFDPath = "/proc/self/fd/"
	if strings.HasPrefix(path, procFDPath) {
		value := strings.TrimPrefix(path, procFDPath)
		if descriptor, err := strconv.Atoi(value); err == nil && descriptor >= 0 {
			duplicate, dupErr := unix.Dup(descriptor)
			if dupErr != nil {
				return -1, dupErr
			}
			unix.CloseOnExec(duplicate)
			return duplicate, nil
		}
	}
	return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	const migration = `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS apps (
	app_id TEXT PRIMARY KEY,
	publisher TEXT NOT NULL,
	source TEXT NOT NULL,
	version TEXT NOT NULL,
	digest TEXT NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('staged','installing','running','stopped','failed','removing','removed')),
	manifest_json TEXT NOT NULL,
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_events (
	event_id INTEGER PRIMARY KEY AUTOINCREMENT,
	app_id TEXT NOT NULL,
	event_type TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS app_events_app_created_idx ON app_events(app_id, created_at DESC);
CREATE TABLE IF NOT EXISTS lifecycle_jobs (
	job_id TEXT PRIMARY KEY,
	app_id TEXT NOT NULL,
	request_key TEXT NOT NULL UNIQUE,
	operation TEXT NOT NULL CHECK (operation IN ('install','start','stop','restart','update','backup','restore','remove')),
	state TEXT NOT NULL CHECK (state IN ('queued','validating','preparing','running','health-checking','succeeded','failed','rolling-back','rolled-back','cancelled','needs-reconciliation')),
	requested_by TEXT NOT NULL,
	error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS lifecycle_jobs_app_created_idx ON lifecycle_jobs(app_id, created_at DESC);
CREATE TABLE IF NOT EXISTS app_backup_records (
	backup_id TEXT PRIMARY KEY CHECK(length(backup_id)=32 AND backup_id NOT GLOB '*[^0-9a-f]*'),
	job_id TEXT NOT NULL UNIQUE REFERENCES lifecycle_jobs(job_id),
	app_id TEXT NOT NULL,
	app_digest TEXT NOT NULL CHECK(length(app_digest)=71 AND substr(app_digest,1,7)='sha256:' AND substr(app_digest,8) NOT GLOB '*[^0-9a-f]*'),
	signing_key_id TEXT NOT NULL CHECK(length(signing_key_id)=64 AND signing_key_id NOT GLOB '*[^0-9a-f]*'),
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS app_backup_records_app_created_idx ON app_backup_records(app_id, created_at DESC, backup_id DESC);
CREATE TABLE IF NOT EXISTS audit_events (
	event_id INTEGER PRIMARY KEY AUTOINCREMENT,
	request_id TEXT NOT NULL,
	actor_subject TEXT NOT NULL,
	device_id TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	result TEXT NOT NULL CHECK (result IN ('success','failure','denied')),
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_created_idx ON audit_events(created_at DESC, event_id DESC);
CREATE TABLE IF NOT EXISTS catalog_sources (
	source_id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	base_url TEXT NOT NULL,
	trust_state TEXT NOT NULL CHECK (trust_state IN ('built-in','trusted','disabled')),
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS catalog_source_state (
	source_id TEXT PRIMARY KEY,
	generation INTEGER NOT NULL CHECK (generation > 0),
	index_digest TEXT NOT NULL,
	accepted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS catalog_install_plans (
	plan_id TEXT PRIMARY KEY,
	request_key TEXT NOT NULL UNIQUE,
	requested_by TEXT NOT NULL,
	source_id TEXT NOT NULL,
	index_digest TEXT NOT NULL,
	index_generation INTEGER NOT NULL CHECK (index_generation > 0),
	plan_digest TEXT NOT NULL,
	plan_json TEXT NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('queued','validating','staging','starting','health-checking','succeeded','rolling-back','rolled-back','needs-reconciliation','failed','cancelled')),
	error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS catalog_install_plan_steps (
	plan_id TEXT NOT NULL REFERENCES catalog_install_plans(plan_id) ON DELETE CASCADE,
	ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
	app_id TEXT NOT NULL,
	version TEXT NOT NULL,
	package_digest TEXT NOT NULL,
	manifest_digest TEXT NOT NULL,
	manifest_json TEXT NOT NULL,
	state TEXT NOT NULL CHECK (state IN ('queued','staging','staged','starting','running','compensating','rolled-back','needs-reconciliation','failed','cancelled')),
	error TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(plan_id, ordinal),
	UNIQUE(plan_id, app_id)
);
CREATE TABLE IF NOT EXISTS catalog_install_app_claims (
	app_id TEXT PRIMARY KEY,
	plan_id TEXT NOT NULL REFERENCES catalog_install_plans(plan_id) ON DELETE CASCADE,
	claimed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS household_users (
	subject TEXT PRIMARY KEY,
	display_name TEXT NOT NULL,
	disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
	notification_id TEXT PRIMARY KEY CHECK (length(notification_id)=32 AND notification_id NOT GLOB '*[^0-9a-f]*'),
	user_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
	event_type TEXT NOT NULL CHECK (event_type IN ('app-job-failed','worker-job-failed','minecraft-client-job-failed','minecraft-client-job-reconciliation','catalog-install-plan-attention')),
	source_id TEXT NOT NULL CHECK (length(source_id)=32 AND source_id NOT GLOB '*[^0-9a-f]*'),
	created_at TEXT NOT NULL,
	read_at TEXT NOT NULL DEFAULT '',
	UNIQUE(user_subject,event_type,source_id)
);
CREATE INDEX IF NOT EXISTS notifications_owner_idx ON notifications(user_subject,created_at DESC,notification_id DESC);
CREATE TABLE IF NOT EXISTS bootstrap_tokens (
	token_hash TEXT PRIMARY KEY,
	expires_at TEXT NOT NULL,
	consumed_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS owner_recovery_grants (
	token_hash TEXT PRIMARY KEY,
	user_subject TEXT NOT NULL REFERENCES household_users(subject),
	revoke_device_ids TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	consumed_at TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS owner_recovery_active_subject_idx ON owner_recovery_grants(user_subject) WHERE consumed_at='';
CREATE TABLE IF NOT EXISTS enrolled_devices (
	device_id TEXT PRIMARY KEY,
	user_subject TEXT NOT NULL REFERENCES household_users(subject),
	public_key TEXT NOT NULL UNIQUE,
	label TEXT NOT NULL,
	revoked_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS role_grants (
	grant_id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_subject TEXT NOT NULL REFERENCES household_users(subject),
	device_id TEXT NOT NULL DEFAULT '',
	app_id TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL CHECK (role IN ('owner','admin','operator','viewer')),
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL DEFAULT '',
	UNIQUE(user_subject,device_id,app_id,role)
);
CREATE INDEX IF NOT EXISTS role_grants_subject_idx ON role_grants(user_subject, app_id, device_id);
CREATE TABLE IF NOT EXISTS device_proof_nonces (
	nonce TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES enrolled_devices(device_id) ON DELETE CASCADE,
	expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS device_proof_nonces_expiry_idx ON device_proof_nonces(expires_at);
CREATE TABLE IF NOT EXISTS secret_references (
	secret_id TEXT PRIMARY KEY,
	app_id TEXT NOT NULL,
	provider TEXT NOT NULL,
	external_key TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_update_transactions (
	update_id TEXT PRIMARY KEY,
	app_id TEXT NOT NULL REFERENCES apps(app_id),
	old_version TEXT NOT NULL,
	old_digest TEXT NOT NULL,
	old_manifest_json TEXT NOT NULL,
	new_version TEXT NOT NULL,
	new_digest TEXT NOT NULL,
	new_manifest_json TEXT NOT NULL,
	source_id TEXT NOT NULL,
	index_generation INTEGER NOT NULL CHECK (index_generation > 0),
	index_digest TEXT NOT NULL,
	package_digest TEXT NOT NULL,
	backup_path TEXT NOT NULL,
	backup_digest TEXT NOT NULL,
	phase TEXT NOT NULL CHECK (phase IN ('prepared','snapshotted','applying','verifying','committing','rolling-back','rolled-back','needs-reconciliation','committed')),
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS app_update_active_app_idx ON app_update_transactions(app_id)
	WHERE phase NOT IN ('rolled-back','committed');
CREATE TABLE IF NOT EXISTS atlas_observations (
	observation_id TEXT PRIMARY KEY,
	observed_at TEXT NOT NULL,
	retrieved_at TEXT NOT NULL,
	record_json TEXT NOT NULL CHECK(length(record_json) BETWEEN 1 AND 32768)
);
CREATE INDEX IF NOT EXISTS atlas_observations_observed_idx ON atlas_observations(observed_at DESC, observation_id);
CREATE TABLE IF NOT EXISTS atlas_usgs_state (
	source_id TEXT PRIMARY KEY CHECK(source_id='usgs-earthquakes'),
	last_checked_at TEXT NOT NULL,
	last_success_at TEXT NOT NULL DEFAULT '',
	availability TEXT NOT NULL CHECK(availability IN ('online','offline')),
	record_count INTEGER NOT NULL DEFAULT 0 CHECK(record_count BETWEEN 0 AND 10000)
);
CREATE TABLE IF NOT EXISTS atlas_aircraft_observations (
	observation_id TEXT PRIMARY KEY,
	observed_at TEXT NOT NULL,
	retrieved_at TEXT NOT NULL,
	record_json TEXT NOT NULL CHECK(length(record_json) BETWEEN 1 AND 32768)
);
CREATE TABLE IF NOT EXISTS atlas_aircraft_state (
	source_id TEXT PRIMARY KEY CHECK(source_id='adsblol-aircraft'),
	last_checked_at TEXT NOT NULL,
	last_success_at TEXT NOT NULL DEFAULT '',
	cache_at TEXT NOT NULL DEFAULT '',
	retry_after_at TEXT NOT NULL DEFAULT '',
	availability TEXT NOT NULL CHECK(availability IN ('online','offline')),
	freshness TEXT NOT NULL CHECK(freshness IN ('current','stale','unknown')),
	record_count INTEGER NOT NULL DEFAULT 0 CHECK(record_count BETWEEN 0 AND 1000)
);
CREATE TABLE IF NOT EXISTS atlas_firms_fire_observations (
	observation_id TEXT PRIMARY KEY,
	observed_at TEXT NOT NULL,
	retrieved_at TEXT NOT NULL,
	record_json TEXT NOT NULL CHECK(length(record_json) BETWEEN 1 AND 32768)
);
CREATE INDEX IF NOT EXISTS atlas_firms_fire_observations_observed_idx ON atlas_firms_fire_observations(observed_at DESC, observation_id);
CREATE TABLE IF NOT EXISTS atlas_firms_fire_state (
	source_id TEXT PRIMARY KEY CHECK(source_id='firms-fire-detections'),
	last_checked_at TEXT NOT NULL,
	last_success_at TEXT NOT NULL DEFAULT '',
	retry_after_at TEXT NOT NULL DEFAULT '',
	availability TEXT NOT NULL CHECK(availability IN ('online','offline')),
	freshness TEXT NOT NULL CHECK(freshness IN ('current','stale','unknown')),
	record_count INTEGER NOT NULL DEFAULT 0 CHECK(record_count BETWEEN 0 AND 1000)
);
CREATE TABLE IF NOT EXISTS atlas_gdacs_disaster_observations (
	observation_id TEXT PRIMARY KEY,
	observed_at TEXT NOT NULL,
	retrieved_at TEXT NOT NULL,
	record_json TEXT NOT NULL CHECK(length(record_json) BETWEEN 1 AND 32768)
);
CREATE INDEX IF NOT EXISTS atlas_gdacs_disaster_observations_observed_idx ON atlas_gdacs_disaster_observations(observed_at DESC, observation_id);
CREATE TABLE IF NOT EXISTS atlas_gdacs_disaster_state (
	source_id TEXT PRIMARY KEY CHECK(source_id='gdacs-global-disasters'),
	last_checked_at TEXT NOT NULL,
	last_success_at TEXT NOT NULL DEFAULT '',
	retry_after_at TEXT NOT NULL DEFAULT '',
	availability TEXT NOT NULL CHECK(availability IN ('online','offline')),
	freshness TEXT NOT NULL CHECK(freshness IN ('current','stale','unknown')),
	record_count INTEGER NOT NULL DEFAULT 0 CHECK(record_count BETWEEN 0 AND 500)
);
CREATE TABLE IF NOT EXISTS resource_samples (
	sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
	scope TEXT NOT NULL CHECK(scope IN ('system','app')),
	app_id TEXT NOT NULL DEFAULT '',
	observed_at TEXT NOT NULL,
	payload_json TEXT NOT NULL CHECK(length(payload_json) BETWEEN 2 AND 65536),
	CHECK((scope='system' AND app_id='') OR (scope='app' AND length(app_id) BETWEEN 1 AND 64)),
	UNIQUE(scope,app_id,observed_at)
);
CREATE INDEX IF NOT EXISTS resource_samples_window_idx ON resource_samples(scope,app_id,observed_at DESC,sample_id DESC);
CREATE TABLE IF NOT EXISTS homeos_workers (
	worker_id TEXT PRIMARY KEY,
	owner_subject TEXT NOT NULL REFERENCES household_users(subject),
	public_key TEXT NOT NULL UNIQUE,
	label TEXT NOT NULL,
	platform TEXT NOT NULL CHECK (platform IN ('linux','windows','macos','android')),
	capabilities_json TEXT NOT NULL CHECK(length(capabilities_json) BETWEEN 2 AND 2048),
	state TEXT NOT NULL CHECK(state IN ('active','paused','revoked')),
	paired_at TEXT NOT NULL,
	last_seen_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS homeos_workers_owner_idx ON homeos_workers(owner_subject,worker_id);
CREATE TABLE IF NOT EXISTS worker_pairing_codes (
	worker_id TEXT PRIMARY KEY,
	owner_subject TEXT NOT NULL REFERENCES household_users(subject),
	code_hash TEXT NOT NULL UNIQUE CHECK(length(code_hash)=64 AND code_hash NOT GLOB '*[^0-9a-f]*'),
	expires_at TEXT NOT NULL,
	consumed_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS worker_pairing_codes_expiry_idx ON worker_pairing_codes(expires_at);
CREATE TABLE IF NOT EXISTS worker_proof_nonces (
	worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id) ON DELETE CASCADE,
	request_id TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	PRIMARY KEY(worker_id,request_id)
);
CREATE INDEX IF NOT EXISTS worker_proof_nonces_expiry_idx ON worker_proof_nonces(expires_at);
CREATE TABLE IF NOT EXISTS worker_jobs (
	job_id TEXT PRIMARY KEY,
	owner_subject TEXT NOT NULL REFERENCES household_users(subject),
	worker_id TEXT REFERENCES homeos_workers(worker_id),
	routing_mode TEXT NOT NULL DEFAULT 'pinned' CHECK(routing_mode IN ('pinned','pool')),
	job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary','text.json-summary','text.log-summary','text.markdown-heading-summary')),
	input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
	state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
	attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
	lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
	lease_expires_at TEXT NOT NULL DEFAULT '',
	result_json TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	CHECK((state='leased' AND worker_id IS NOT NULL AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR
	      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
	CHECK((state='succeeded' AND length(result_json) BETWEEN 2 AND 1024) OR
	      (state<>'succeeded' AND result_json='')),
	CHECK(routing_mode='pool' OR worker_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
CREATE INDEX IF NOT EXISTS worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);
CREATE TABLE IF NOT EXISTS data_retention_previews (
	preview_id TEXT PRIMARY KEY CHECK(length(preview_id)=32 AND preview_id NOT GLOB '*[^0-9a-f]*'),
	owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
	device_id TEXT NOT NULL,
	create_request_key TEXT NOT NULL CHECK(length(create_request_key) BETWEEN 20 AND 128),
	selection_json TEXT NOT NULL CHECK(length(CAST(selection_json AS BLOB)) BETWEEN 2 AND 128),
	policy_revision TEXT NOT NULL CHECK(policy_revision='expired-metadata-v1'),
	snapshot_json TEXT NOT NULL CHECK(length(CAST(snapshot_json AS BLOB)) BETWEEN 2 AND 1024),
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	consumed_at TEXT NOT NULL DEFAULT '',
	applied_at TEXT NOT NULL DEFAULT '',
	apply_request_key TEXT NOT NULL DEFAULT '',
	apply_request_hash TEXT NOT NULL DEFAULT '',
	apply_result_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(apply_result_json AS BLOB)) <= 2048),
	UNIQUE(owner_subject,create_request_key),
	CHECK(apply_request_key='' OR length(apply_request_key) BETWEEN 20 AND 128),
	CHECK(apply_request_hash='' OR (length(apply_request_hash)=64 AND apply_request_hash NOT GLOB '*[^0-9a-f]*')),
	CHECK((apply_request_key='' AND apply_request_hash='' AND apply_result_json='') OR
	      (apply_request_key<>'' AND length(apply_request_hash)=64 AND length(apply_result_json)>=2))
);
CREATE UNIQUE INDEX IF NOT EXISTS data_retention_previews_apply_key_idx
	ON data_retention_previews(owner_subject,apply_request_key) WHERE apply_request_key<>'';
CREATE TABLE IF NOT EXISTS minecraft_client_jobs (
	job_id TEXT PRIMARY KEY,
	owner_subject TEXT NOT NULL REFERENCES household_users(subject),
	worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
	request_key TEXT NOT NULL,
	job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile','minecraft.client.provision-java','minecraft.client.status-session','minecraft.client.stop-session','minecraft.client.import-modrinth-pack','minecraft.client.backup-profile','minecraft.client.restore-profile')),
	input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
	state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
	attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
	lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
	lease_expires_at TEXT NOT NULL DEFAULT '',
	lease_started_at TEXT NOT NULL DEFAULT '',
	result_json TEXT NOT NULL DEFAULT '',
	error_code TEXT NOT NULL DEFAULT '',
	progress_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(progress_json AS BLOB)) <= 512),
	progress_updated_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(owner_subject,request_key),
	CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
	      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
	CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR (state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
);
CREATE INDEX IF NOT EXISTS minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
CREATE INDEX IF NOT EXISTS minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);
`
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, migration); err != nil {
		return fmt.Errorf("create HomeOS schema: %w", err)
	}
	var version int
	err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version)
	if err != nil {
		return fmt.Errorf("read database schema version: %w", err)
	}
	if version > schemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", version, schemaVersion)
	}
	if version < 8 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE atlas_usgs_state ADD COLUMN feed_generated_at TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add Atlas feed generation metadata: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE atlas_usgs_state ADD COLUMN freshness TEXT NOT NULL DEFAULT 'unknown' CHECK(freshness IN ('current','stale','unknown'))`); err != nil {
			return fmt.Errorf("add Atlas feed freshness metadata: %w", err)
		}
	}
	if version < 12 {
		if _, err := tx.ExecContext(ctx, `UPDATE resource_samples SET observed_at =
			substr(observed_at,1,19)||'.'||
			substr((CASE WHEN instr(observed_at,'.')>0 THEN substr(observed_at,21,instr(observed_at,'Z')-21) ELSE '' END)||'000000000',1,9)||'Z'`); err != nil {
			return fmt.Errorf("normalize resource sample timestamps: %w", err)
		}
	}
	if version < 4 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE lifecycle_jobs ADD COLUMN prior_app_state TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add lifecycle prior-state column: %w", err)
		}
	}
	if version < 16 {
		var hasResultColumn bool
		columns, err := tx.QueryContext(ctx, `PRAGMA table_info(lifecycle_jobs)`)
		if err != nil {
			return fmt.Errorf("inspect lifecycle job columns: %w", err)
		}
		for columns.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				columns.Close()
				return fmt.Errorf("read lifecycle job column: %w", err)
			}
			if name == "result_json" {
				hasResultColumn = true
			}
		}
		if err := columns.Err(); err != nil {
			columns.Close()
			return fmt.Errorf("iterate lifecycle job columns: %w", err)
		}
		columns.Close()
		if !hasResultColumn {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE lifecycle_jobs ADD COLUMN result_json TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("add lifecycle job result column: %w", err)
			}
		}
	}
	if version < 18 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS minecraft_client_jobs_claim_idx; DROP INDEX IF EXISTS minecraft_client_jobs_owner_idx;
			ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v17;
			CREATE TABLE minecraft_client_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				request_key TEXT NOT NULL,
				job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile')),
				input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				lease_started_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				error_code TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				UNIQUE(owner_subject,request_key),
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
				CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				      (state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
			);
			INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,
				CASE WHEN state='leased' THEN updated_at ELSE '' END,result_json,error_code,created_at,updated_at FROM minecraft_client_jobs_v17;
			DROP TABLE minecraft_client_jobs_v17;
			CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate Minecraft client jobs to schema 18: %w", err)
		}
	}
	if version < 19 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS minecraft_client_jobs_claim_idx; DROP INDEX IF EXISTS minecraft_client_jobs_owner_idx;
			ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v18;
			CREATE TABLE minecraft_client_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				request_key TEXT NOT NULL,
				job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile','minecraft.client.status-session','minecraft.client.stop-session')),
				input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				lease_started_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				error_code TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				UNIQUE(owner_subject,request_key),
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
				CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				      (state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
			);
			INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at FROM minecraft_client_jobs_v18;
			DROP TABLE minecraft_client_jobs_v18;
			CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate Minecraft client jobs to schema 19: %w", err)
		}
	}
	if version < 20 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE minecraft_client_jobs ADD COLUMN progress_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(progress_json AS BLOB)) <= 512);
			ALTER TABLE minecraft_client_jobs ADD COLUMN progress_updated_at TEXT NOT NULL DEFAULT '';`); err != nil {
			return fmt.Errorf("add Minecraft client job progress: %w", err)
		}
	}
	if version < 21 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS minecraft_client_jobs_claim_idx; DROP INDEX IF EXISTS minecraft_client_jobs_owner_idx;
			ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v20;
			CREATE TABLE minecraft_client_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				request_key TEXT NOT NULL,
				job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile','minecraft.client.provision-java','minecraft.client.status-session','minecraft.client.stop-session')),
				input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				lease_started_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				error_code TEXT NOT NULL DEFAULT '',
				progress_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(progress_json AS BLOB)) <= 512),
				progress_updated_at TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				UNIQUE(owner_subject,request_key),
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
				CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				      (state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
			);
			INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,created_at,updated_at FROM minecraft_client_jobs_v20;
			DROP TABLE minecraft_client_jobs_v20;
			CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate Minecraft client jobs to schema 21: %w", err)
		}
	}
	if version < 22 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE minecraft_client_jobs ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1));`); err != nil {
			return fmt.Errorf("add Minecraft client cancellation state: %w", err)
		}
	}
	if version < 23 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS minecraft_client_jobs_claim_idx; DROP INDEX IF EXISTS minecraft_client_jobs_owner_idx;
			ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v22;
			CREATE TABLE minecraft_client_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				request_key TEXT NOT NULL,
				job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile','minecraft.client.provision-java','minecraft.client.status-session','minecraft.client.stop-session','minecraft.client.import-modrinth-pack')),
				input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				lease_started_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				error_code TEXT NOT NULL DEFAULT '',
				progress_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(progress_json AS BLOB)) <= 512),
				progress_updated_at TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
				UNIQUE(owner_subject,request_key),
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
				CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				      (state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
			);
			INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,created_at,updated_at,cancel_requested)
			SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,created_at,updated_at,cancel_requested FROM minecraft_client_jobs_v22;
			DROP TABLE minecraft_client_jobs_v22;
			CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);
			CREATE TABLE IF NOT EXISTS minecraft_pack_uploads (
				upload_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				request_key TEXT NOT NULL,
				archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64 AND archive_sha256 NOT GLOB '*[^0-9a-f]*'),
				archive_size INTEGER NOT NULL CHECK(archive_size BETWEEN 1 AND 1073741824),
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				UNIQUE(owner_subject,request_key),
				UNIQUE(upload_id,owner_subject,worker_id,archive_sha256)
			);
			CREATE INDEX IF NOT EXISTS minecraft_pack_uploads_expiry_idx ON minecraft_pack_uploads(expires_at,upload_id);
			CREATE TABLE IF NOT EXISTS minecraft_pack_reports (
				report_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				upload_id TEXT NOT NULL,
				archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64 AND archive_sha256 NOT GLOB '*[^0-9a-f]*'),
				report_sha256 TEXT NOT NULL CHECK(length(report_sha256)=64 AND report_sha256 NOT GLOB '*[^0-9a-f]*'),
				report_json TEXT NOT NULL CHECK(length(CAST(report_json AS BLOB)) BETWEEN 2 AND 16777216),
				request_key TEXT NOT NULL,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				UNIQUE(owner_subject,request_key),
				UNIQUE(report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256),
				FOREIGN KEY(upload_id,owner_subject,worker_id,archive_sha256) REFERENCES minecraft_pack_uploads(upload_id,owner_subject,worker_id,archive_sha256) ON DELETE RESTRICT
			);
			CREATE INDEX IF NOT EXISTS minecraft_pack_reports_expiry_idx ON minecraft_pack_reports(expires_at,report_id);
			CREATE TABLE IF NOT EXISTS minecraft_pack_selections (
				selection_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				upload_id TEXT NOT NULL,
				archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64 AND archive_sha256 NOT GLOB '*[^0-9a-f]*'),
				report_id TEXT NOT NULL,
				report_sha256 TEXT NOT NULL CHECK(length(report_sha256)=64 AND report_sha256 NOT GLOB '*[^0-9a-f]*'),
				selection_sha256 TEXT NOT NULL CHECK(length(selection_sha256)=64 AND selection_sha256 NOT GLOB '*[^0-9a-f]*'),
				selected_optional_paths_json TEXT NOT NULL CHECK(length(CAST(selected_optional_paths_json AS BLOB)) BETWEEN 2 AND 16777216),
				request_key TEXT NOT NULL,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				UNIQUE(owner_subject,request_key),
				UNIQUE(selection_id,owner_subject,worker_id,upload_id,archive_sha256,report_id,report_sha256,selection_sha256),
				FOREIGN KEY(upload_id,owner_subject,worker_id,archive_sha256) REFERENCES minecraft_pack_uploads(upload_id,owner_subject,worker_id,archive_sha256) ON DELETE RESTRICT,
				FOREIGN KEY(report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256)
					REFERENCES minecraft_pack_reports(report_id,owner_subject,worker_id,upload_id,archive_sha256,report_sha256) ON DELETE RESTRICT
			);
			CREATE INDEX IF NOT EXISTS minecraft_pack_selections_expiry_idx ON minecraft_pack_selections(expires_at,selection_id);
			`); err != nil {
			return fmt.Errorf("migrate durable Modrinth pack imports to schema 23: %w", err)
		}
	}
	if version < 24 {
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS catalog_install_plan_app_origins;
			ALTER TABLE catalog_install_plan_steps RENAME TO catalog_install_plan_steps_v23;
			ALTER TABLE catalog_install_app_claims RENAME TO catalog_install_app_claims_v23;
			ALTER TABLE catalog_install_plans RENAME TO catalog_install_plans_v23;
			CREATE TABLE catalog_install_plans (
				plan_id TEXT PRIMARY KEY,
				request_key TEXT NOT NULL UNIQUE,
				requested_by TEXT NOT NULL,
				source_id TEXT NOT NULL,
				index_digest TEXT NOT NULL,
				index_generation INTEGER NOT NULL CHECK (index_generation > 0),
				plan_digest TEXT NOT NULL,
				plan_json TEXT NOT NULL,
				state TEXT NOT NULL CHECK (state IN ('queued','validating','staging','starting','health-checking','succeeded','rolling-back','rolled-back','needs-reconciliation','failed','cancelled')),
				error TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			);
			CREATE TABLE catalog_install_plan_steps (
				plan_id TEXT NOT NULL REFERENCES catalog_install_plans(plan_id) ON DELETE CASCADE,
				ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
				app_id TEXT NOT NULL,
				version TEXT NOT NULL,
				package_digest TEXT NOT NULL,
				manifest_digest TEXT NOT NULL,
				manifest_json TEXT NOT NULL,
				state TEXT NOT NULL CHECK (state IN ('queued','staging','staged','starting','running','compensating','rolled-back','needs-reconciliation','failed','cancelled')),
				error TEXT NOT NULL DEFAULT '',
				PRIMARY KEY(plan_id, ordinal),
				UNIQUE(plan_id, app_id)
			);
			CREATE TABLE catalog_install_app_claims (
				app_id TEXT PRIMARY KEY,
				plan_id TEXT NOT NULL REFERENCES catalog_install_plans(plan_id) ON DELETE CASCADE,
				claimed_at TEXT NOT NULL
			);
			INSERT INTO catalog_install_plans(plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at)
				SELECT plan_id,request_key,requested_by,source_id,index_digest,index_generation,plan_digest,plan_json,state,error,created_at,updated_at FROM catalog_install_plans_v23;
			INSERT INTO catalog_install_plan_steps(plan_id,ordinal,app_id,version,package_digest,manifest_digest,manifest_json,state,error)
				SELECT plan_id,ordinal,app_id,version,package_digest,manifest_digest,manifest_json,state,error FROM catalog_install_plan_steps_v23;
			INSERT INTO catalog_install_app_claims(app_id,plan_id,claimed_at)
				SELECT app_id,plan_id,claimed_at FROM catalog_install_app_claims_v23;
			DROP TABLE catalog_install_plan_steps_v23;
			DROP TABLE catalog_install_app_claims_v23;
			DROP TABLE catalog_install_plans_v23;
			CREATE TABLE catalog_install_plan_app_origins (
				plan_id TEXT NOT NULL REFERENCES catalog_install_plans(plan_id) ON DELETE CASCADE,
				app_id TEXT NOT NULL,
				prior_state TEXT NOT NULL CHECK (prior_state IN ('','staged','installing','running','stopped','failed','removing','removed')),
				publisher TEXT NOT NULL DEFAULT '',
				source TEXT NOT NULL DEFAULT '',
				version TEXT NOT NULL DEFAULT '',
				digest TEXT NOT NULL DEFAULT '',
				manifest_json TEXT NOT NULL DEFAULT '',
				last_error TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL DEFAULT '',
				PRIMARY KEY(plan_id, app_id),
				CHECK((prior_state='' AND publisher='' AND source='' AND version='' AND digest='' AND manifest_json='' AND last_error='' AND created_at='' AND updated_at='') OR
				      (prior_state<>'' AND publisher<>'' AND source<>'' AND version<>'' AND digest<>'' AND manifest_json<>'' AND created_at<>'' AND updated_at<>''))
			);
			INSERT INTO catalog_install_plan_app_origins(plan_id,app_id,prior_state,publisher,source,version,digest,manifest_json,last_error,created_at,updated_at)
				SELECT p.plan_id,a.app_id,CASE WHEN a.state='staged' THEN '' ELSE a.state END,
					CASE WHEN a.state='staged' THEN '' ELSE a.publisher END,
					CASE WHEN a.state='staged' THEN '' ELSE a.source END,
					CASE WHEN a.state='staged' THEN '' ELSE a.version END,
					CASE WHEN a.state='staged' THEN '' ELSE a.digest END,
					CASE WHEN a.state='staged' THEN '' ELSE a.manifest_json END,
					CASE WHEN a.state='staged' THEN '' ELSE a.last_error END,
					CASE WHEN a.state='staged' THEN '' ELSE a.created_at END,
					CASE WHEN a.state='staged' THEN '' ELSE a.updated_at END
				FROM catalog_install_plans p JOIN catalog_install_plan_steps s ON s.plan_id=p.plan_id
				JOIN apps a ON a.app_id=s.app_id WHERE p.state='queued';`); err != nil {
			return fmt.Errorf("migrate catalog install plans to schema 24: %w", err)
		}
	}
	if version < 25 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS minecraft_client_jobs_claim_idx; DROP INDEX IF EXISTS minecraft_client_jobs_owner_idx;
			ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v24;
			CREATE TABLE minecraft_client_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				request_key TEXT NOT NULL,
				job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile','minecraft.client.provision-java','minecraft.client.status-session','minecraft.client.stop-session','minecraft.client.import-modrinth-pack','minecraft.client.backup-profile','minecraft.client.restore-profile')),
				input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				lease_started_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				error_code TEXT NOT NULL DEFAULT '',
				progress_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(progress_json AS BLOB)) <= 512),
				progress_updated_at TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
				UNIQUE(owner_subject,request_key),
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
				CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				      (state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
			);
			INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,created_at,updated_at,cancel_requested)
			SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,progress_json,progress_updated_at,created_at,updated_at,cancel_requested FROM minecraft_client_jobs_v24;
			DROP TABLE minecraft_client_jobs_v24;
			CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate Minecraft client job types to schema 25: %w", err)
		}
	}
	if version < 26 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS worker_jobs_claim_idx; DROP INDEX IF EXISTS worker_jobs_owner_idx;
			ALTER TABLE worker_jobs RENAME TO worker_jobs_v25;
			CREATE TABLE worker_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary')),
				input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
				CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 8192) OR
				      (state<>'succeeded' AND result_json=''))
			);
			INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at FROM worker_jobs_v25;
			DROP TABLE worker_jobs_v25;
			CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate worker job types to schema 26: %w", err)
		}
	}
	if version < 27 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS worker_jobs_claim_idx; DROP INDEX IF EXISTS worker_jobs_owner_idx;
			ALTER TABLE worker_jobs RENAME TO worker_jobs_v26;
			CREATE TABLE worker_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary','text.json-summary')),
				input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
				CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 8192) OR
				      (state<>'succeeded' AND result_json=''))
			);
			INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at FROM worker_jobs_v26;
			DROP TABLE worker_jobs_v26;
			CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate worker job types to schema 27: %w", err)
		}
	}
	if version < 28 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS worker_jobs_claim_idx; DROP INDEX IF EXISTS worker_jobs_owner_idx;
			ALTER TABLE worker_jobs RENAME TO worker_jobs_v27;
			CREATE TABLE worker_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary','text.json-summary','text.log-summary')),
				input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
				CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 8192) OR
				      (state<>'succeeded' AND result_json=''))
			);
			INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at FROM worker_jobs_v27;
			DROP TABLE worker_jobs_v27;
			CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate worker job types to schema 28: %w", err)
		}
	}
	if version < 31 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS notifications_owner_idx;
			ALTER TABLE notifications RENAME TO notifications_v30;
			CREATE TABLE notifications (
				notification_id TEXT PRIMARY KEY CHECK (length(notification_id)=32 AND notification_id NOT GLOB '*[^0-9a-f]*'),
				user_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
				event_type TEXT NOT NULL CHECK (event_type IN ('app-job-failed','worker-job-failed','minecraft-client-job-failed','minecraft-client-job-reconciliation')),
				source_id TEXT NOT NULL CHECK (length(source_id)=32 AND source_id NOT GLOB '*[^0-9a-f]*'),
				created_at TEXT NOT NULL,
				read_at TEXT NOT NULL DEFAULT '',
				UNIQUE(user_subject,event_type,source_id)
			);
			INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at,read_at)
				SELECT notification_id,user_subject,event_type,source_id,created_at,read_at FROM notifications_v30;
			DROP TABLE notifications_v30;
			CREATE INDEX notifications_owner_idx ON notifications(user_subject,created_at DESC,notification_id DESC);`); err != nil {
			return fmt.Errorf("migrate Minecraft notification event types to schema 31: %w", err)
		}
	}
	if version < 32 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS notifications_owner_idx;
			ALTER TABLE notifications RENAME TO notifications_v31;
			CREATE TABLE notifications (
				notification_id TEXT PRIMARY KEY CHECK (length(notification_id)=32 AND notification_id NOT GLOB '*[^0-9a-f]*'),
				user_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
				event_type TEXT NOT NULL CHECK (event_type IN ('app-job-failed','worker-job-failed','minecraft-client-job-failed','minecraft-client-job-reconciliation','catalog-install-plan-attention')),
				source_id TEXT NOT NULL CHECK (length(source_id)=32 AND source_id NOT GLOB '*[^0-9a-f]*'),
				created_at TEXT NOT NULL,
				read_at TEXT NOT NULL DEFAULT '',
				UNIQUE(user_subject,event_type,source_id)
			);
			INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at,read_at)
				SELECT notification_id,user_subject,event_type,source_id,created_at,read_at FROM notifications_v31;
			DROP TABLE notifications_v31;
			CREATE INDEX notifications_owner_idx ON notifications(user_subject,created_at DESC,notification_id DESC);`); err != nil {
			return fmt.Errorf("migrate catalog install notification event to schema 32: %w", err)
		}
	}
	if version < 34 {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS worker_jobs_claim_idx; DROP INDEX IF EXISTS worker_jobs_owner_idx;
			ALTER TABLE worker_jobs RENAME TO worker_jobs_v33;
			CREATE TABLE worker_jobs (
				job_id TEXT PRIMARY KEY,
				owner_subject TEXT NOT NULL REFERENCES household_users(subject),
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary','text.json-summary','text.log-summary','text.markdown-heading-summary')),
				input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
				attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
				lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				result_json TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR
				      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
				CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 8192) OR
				      (state<>'succeeded' AND result_json=''))
			);
			INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
			SELECT job_id,owner_subject,worker_id,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at FROM worker_jobs_v33;
			DROP TABLE worker_jobs_v33;
			CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,state,created_at,job_id);
			CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);`); err != nil {
			return fmt.Errorf("migrate worker job types to schema 34: %w", err)
		}
	}
	if version < 35 {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS dav_credentials (
			credential_id TEXT PRIMARY KEY CHECK(length(credential_id)=32 AND credential_id NOT GLOB '*[^0-9a-f]*'),
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES enrolled_devices(device_id) ON DELETE CASCADE,
			app_id TEXT NOT NULL CHECK(app_id='calendar'),
			secret_hash TEXT NOT NULL CHECK(length(secret_hash)=64 AND secret_hash NOT GLOB '*[^0-9a-f]*'),
			idempotency_hash TEXT NOT NULL CHECK(length(idempotency_hash)=64 AND idempotency_hash NOT GLOB '*[^0-9a-f]*'),
			request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
			created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL DEFAULT '',
			revoked_at TEXT NOT NULL DEFAULT '',
			UNIQUE(owner_subject,device_id,idempotency_hash)
		);
		CREATE INDEX IF NOT EXISTS dav_credentials_owner_created_idx ON dav_credentials(owner_subject,created_at DESC,credential_id);
		CREATE INDEX IF NOT EXISTS dav_credentials_device_created_idx ON dav_credentials(device_id,created_at DESC,credential_id);`); err != nil {
			return fmt.Errorf("create DAV credential records for schema 35: %w", err)
		}
	}
	if version < 36 {
		var hasLastUsedColumn bool
		columns, err := tx.QueryContext(ctx, `PRAGMA table_info(dav_credentials)`)
		if err != nil {
			return fmt.Errorf("inspect DAV credential columns: %w", err)
		}
		for columns.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				columns.Close()
				return fmt.Errorf("read DAV credential column: %w", err)
			}
			if name == "last_used_at" {
				hasLastUsedColumn = true
			}
		}
		if err := columns.Err(); err != nil {
			columns.Close()
			return fmt.Errorf("iterate DAV credential columns: %w", err)
		}
		columns.Close()
		if !hasLastUsedColumn {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE dav_credentials ADD COLUMN last_used_at TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("add DAV credential last-used timestamp for schema 36: %w", err)
			}
		}
	}
	if version < 37 {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS homeos_minecraft_runners (
			runner_id TEXT PRIMARY KEY,
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			public_key BLOB NOT NULL UNIQUE CHECK(length(public_key)=32),
			signing_key_id TEXT NOT NULL UNIQUE CHECK(length(signing_key_id)=64 AND signing_key_id NOT GLOB '*[^0-9a-f]*'),
			recipient_key_id TEXT NOT NULL UNIQUE CHECK(length(recipient_key_id)=32 AND recipient_key_id NOT GLOB '*[^0-9a-f]*'),
			age_recipient TEXT NOT NULL UNIQUE CHECK(length(age_recipient) BETWEEN 40 AND 128),
			age_binding_signature TEXT NOT NULL CHECK(length(age_binding_signature)=86 AND age_binding_signature NOT GLOB '*[^A-Za-z0-9_-]*'),
			state TEXT NOT NULL CHECK(state IN ('active','paused','revoked')),
			paired_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS homeos_minecraft_runners_owner_idx ON homeos_minecraft_runners(owner_subject,runner_id);
		CREATE TABLE IF NOT EXISTS minecraft_runner_pairings (
			runner_id TEXT PRIMARY KEY,
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			code_hash TEXT NOT NULL UNIQUE CHECK(length(code_hash)=64 AND code_hash NOT GLOB '*[^0-9a-f]*'),
			expires_at TEXT NOT NULL,
			consumed_at TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			challenge_id TEXT NOT NULL DEFAULT '',
			challenge_sha256 TEXT NOT NULL DEFAULT '',
			challenge_created_at INTEGER NOT NULL DEFAULT 0,
			challenge_expires_at INTEGER NOT NULL DEFAULT 0,
			challenge_signing_key_id TEXT NOT NULL DEFAULT '',
			challenge_recipient_key_id TEXT NOT NULL DEFAULT '',
			challenge_binding_signature TEXT NOT NULL DEFAULT '',
			challenge_consumed_at TEXT NOT NULL DEFAULT '',
			CHECK((challenge_id='' AND challenge_sha256='' AND challenge_created_at=0 AND challenge_expires_at=0 AND challenge_signing_key_id='' AND
			       challenge_recipient_key_id='' AND challenge_binding_signature='' AND challenge_consumed_at='') OR
			      (length(challenge_id)=32 AND challenge_id NOT GLOB '*[^0-9a-f]*' AND length(challenge_sha256)=64 AND challenge_sha256 NOT GLOB '*[^0-9a-f]*' AND
			       challenge_created_at>0 AND challenge_expires_at>challenge_created_at AND challenge_expires_at-challenge_created_at<=600 AND
			       length(challenge_signing_key_id)=64 AND challenge_signing_key_id NOT GLOB '*[^0-9a-f]*' AND
			       length(challenge_recipient_key_id)=32 AND challenge_recipient_key_id NOT GLOB '*[^0-9a-f]*' AND
			       length(challenge_binding_signature)=86 AND challenge_binding_signature NOT GLOB '*[^A-Za-z0-9_-]*')),
			CHECK((consumed_at='' AND challenge_consumed_at='') OR (consumed_at<>'' AND consumed_at=challenge_consumed_at))
		);
		CREATE INDEX IF NOT EXISTS minecraft_runner_pairings_owner_expiry_idx ON minecraft_runner_pairings(owner_subject,expires_at);
		CREATE UNIQUE INDEX IF NOT EXISTS minecraft_runner_pairings_challenge_id_idx ON minecraft_runner_pairings(challenge_id) WHERE challenge_id<>'';
		CREATE TABLE IF NOT EXISTS minecraft_runner_nonces (
			runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
			request_id TEXT NOT NULL CHECK(length(request_id)=32 AND request_id NOT GLOB '*[^0-9a-f]*'),
			expires_at TEXT NOT NULL,
			PRIMARY KEY(runner_id,request_id)
		);
		CREATE INDEX IF NOT EXISTS minecraft_runner_nonces_expiry_idx ON minecraft_runner_nonces(expires_at);`); err != nil {
			return fmt.Errorf("create Minecraft runner records for schema 37: %w", err)
		}
	}
	if version < 38 {
		var hasMinecraftOwnerIDColumn bool
		columns, err := tx.QueryContext(ctx, `PRAGMA table_info(household_users)`)
		if err != nil {
			return fmt.Errorf("inspect household user columns for schema 38: %w", err)
		}
		for columns.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				columns.Close()
				return fmt.Errorf("read household user column for schema 38: %w", err)
			}
			if name == "minecraft_owner_id" {
				hasMinecraftOwnerIDColumn = true
			}
		}
		if err := columns.Err(); err != nil {
			columns.Close()
			return fmt.Errorf("iterate household user columns for schema 38: %w", err)
		}
		if err := columns.Close(); err != nil {
			return fmt.Errorf("close household user column inspection for schema 38: %w", err)
		}
		if !hasMinecraftOwnerIDColumn {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE household_users ADD COLUMN minecraft_owner_id TEXT NOT NULL DEFAULT ''
				CHECK(minecraft_owner_id='' OR (length(minecraft_owner_id)=32 AND minecraft_owner_id NOT GLOB '*[^0-9a-f]*'))`); err != nil {
				return fmt.Errorf("add opaque Minecraft owner ID for schema 38: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS homeos_minecraft_placements (
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 3 AND 32 AND profile_id NOT GLOB '*[^a-z0-9-]*'),
			placement_json TEXT NOT NULL CHECK(length(CAST(placement_json AS BLOB)) BETWEEN 2 AND 8192),
			revision INTEGER NOT NULL CHECK(revision>0),
			epoch INTEGER NOT NULL CHECK(epoch>0),
			phase TEXT NOT NULL CHECK(phase IN ('idle','stopping-source','snapshotting','staging-target','target-staged','target-start-authorized','starting-target','stopping-target','staging-return','local-staged','local-start-authorized','starting-local','uncertain')),
			active_location TEXT NOT NULL CHECK(active_location IN ('local','remote','unknown')),
			target_id TEXT NOT NULL DEFAULT '',
			placement_job_id TEXT NOT NULL DEFAULT '',
			placement_job_kind TEXT NOT NULL DEFAULT '' CHECK(placement_job_kind IN ('','offload','return','remote-stop','remote-start')),
			updated_at TEXT NOT NULL,
			PRIMARY KEY(owner_subject,profile_id)
		);
		CREATE INDEX IF NOT EXISTS homeos_minecraft_placements_owner_updated_idx ON homeos_minecraft_placements(owner_subject,updated_at DESC,profile_id);
		CREATE TABLE IF NOT EXISTS minecraft_placement_jobs (
			job_record_id TEXT PRIMARY KEY CHECK(length(job_record_id)=32 AND job_record_id NOT GLOB '*[^0-9a-f]*'),
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES enrolled_devices(device_id),
			profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 3 AND 32 AND profile_id NOT GLOB '*[^a-z0-9-]*'),
			request_id TEXT NOT NULL,
			request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 20 AND 128),
			request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
			action TEXT NOT NULL,
			expected_revision INTEGER NOT NULL CHECK(expected_revision>=0),
			expected_epoch INTEGER NOT NULL CHECK(expected_epoch>=0),
			expected_job_id TEXT NOT NULL DEFAULT '',
			expected_job_kind TEXT NOT NULL DEFAULT '',
			workflow_id TEXT NOT NULL DEFAULT '',
			workflow_kind TEXT NOT NULL DEFAULT '' CHECK(workflow_kind IN ('','offload','return','remote-stop','remote-start')),
			placement_job_id TEXT NOT NULL DEFAULT '',
			placement_job_kind TEXT NOT NULL DEFAULT '' CHECK(placement_job_kind IN ('','offload','return','remote-stop','remote-start')),
			state TEXT NOT NULL CHECK(state IN ('active','uncertain','succeeded','aborted','reconciled')),
			prior_workload_epoch INTEGER NOT NULL CHECK(prior_workload_epoch>=0),
			workload_epoch INTEGER NOT NULL CHECK(workload_epoch>0),
			resulting_revision INTEGER NOT NULL CHECK(resulting_revision>0),
			result_placement_json TEXT NOT NULL CHECK(length(CAST(result_placement_json AS BLOB)) BETWEEN 2 AND 8192),
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(owner_subject,profile_id,request_key)
		);
		CREATE INDEX IF NOT EXISTS minecraft_placement_jobs_owner_created_idx ON minecraft_placement_jobs(owner_subject,profile_id,created_at DESC,job_record_id);
		CREATE INDEX IF NOT EXISTS minecraft_placement_jobs_workflow_idx ON minecraft_placement_jobs(owner_subject,profile_id,workflow_id,created_at DESC);
		CREATE INDEX IF NOT EXISTS minecraft_placement_jobs_owner_device_idx ON minecraft_placement_jobs(owner_subject,device_id,created_at DESC);
		CREATE UNIQUE INDEX IF NOT EXISTS household_users_minecraft_owner_id_idx ON household_users(minecraft_owner_id) WHERE minecraft_owner_id<>'';`); err != nil {
			return fmt.Errorf("create Minecraft placement and transition records for schema 38: %w", err)
		}
	}
	if version < 39 {
		columns := []struct {
			name string
			ddl  string
		}{
			{"last_heartbeat_at", `ALTER TABLE homeos_minecraft_runners ADD COLUMN last_heartbeat_at TEXT NOT NULL DEFAULT ''`},
			{"last_observed_at", `ALTER TABLE homeos_minecraft_runners ADD COLUMN last_observed_at TEXT NOT NULL DEFAULT ''`},
			{"runner_version", `ALTER TABLE homeos_minecraft_runners ADD COLUMN runner_version TEXT NOT NULL DEFAULT ''`},
			{"platform", `ALTER TABLE homeos_minecraft_runners ADD COLUMN platform TEXT NOT NULL DEFAULT '' CHECK(platform IN ('','linux-amd64','linux-arm64'))`},
			{"hearthside_version", `ALTER TABLE homeos_minecraft_runners ADD COLUMN hearthside_version TEXT NOT NULL DEFAULT ''`},
			{"capabilities_json", `ALTER TABLE homeos_minecraft_runners ADD COLUMN capabilities_json TEXT NOT NULL DEFAULT '[]' CHECK(length(CAST(capabilities_json AS BLOB))<=256)`},
			{"last_reported_profile_id", `ALTER TABLE homeos_minecraft_runners ADD COLUMN last_reported_profile_id TEXT NOT NULL DEFAULT ''`},
			{"last_reported_runtime_state", `ALTER TABLE homeos_minecraft_runners ADD COLUMN last_reported_runtime_state TEXT NOT NULL DEFAULT '' CHECK(last_reported_runtime_state IN ('','running','stopped','unknown'))`},
			{"last_reported_health_state", `ALTER TABLE homeos_minecraft_runners ADD COLUMN last_reported_health_state TEXT NOT NULL DEFAULT '' CHECK(last_reported_health_state IN ('','ready','unready','unknown'))`},
			{"last_reported_epoch", `ALTER TABLE homeos_minecraft_runners ADD COLUMN last_reported_epoch INTEGER NOT NULL DEFAULT 0 CHECK(last_reported_epoch>=0)`},
		}
		for _, column := range columns {
			exists, err := sqliteTableHasColumn(ctx, tx, "homeos_minecraft_runners", column.name)
			if err != nil {
				return fmt.Errorf("inspect Minecraft runner columns for schema 39: %w", err)
			}
			if !exists {
				if _, err := tx.ExecContext(ctx, column.ddl); err != nil {
					return fmt.Errorf("add Minecraft runner column %s for schema 39: %w", column.name, err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS minecraft_remote_jobs (
				job_id TEXT PRIMARY KEY CHECK(length(job_id)=32 AND job_id NOT GLOB '*[^0-9a-f]*'),
				owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
				runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
				profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 3 AND 32 AND profile_id NOT GLOB '*[^a-z0-9-]*'),
				device_id TEXT NOT NULL REFERENCES enrolled_devices(device_id),
				kind TEXT NOT NULL CHECK(kind IN ('status','preflight','stop','start-selected','backup-export','backup-stage','prepare','backup-import')),
				placement_revision INTEGER NOT NULL CHECK(placement_revision>=0),
				workload_epoch INTEGER NOT NULL CHECK(workload_epoch>=0),
				placement_job_id TEXT NOT NULL DEFAULT '' CHECK(placement_job_id='' OR (length(placement_job_id)=32 AND placement_job_id NOT GLOB '*[^0-9a-f]*')),
				placement_job_kind TEXT NOT NULL DEFAULT '' CHECK(placement_job_kind IN ('','offload','return','remote-stop','remote-start')),
				placement_phase TEXT NOT NULL DEFAULT '' CHECK(placement_phase IN ('','idle','stopping-source','snapshotting','staging-target','target-staged','target-start-authorized','starting-target','stopping-target','staging-return','local-staged','local-start-authorized','starting-local','uncertain')),
				backup_id TEXT NOT NULL DEFAULT '' CHECK(backup_id='' OR (length(backup_id)=32 AND backup_id NOT GLOB '*[^0-9a-f]*')),
				backup_sha256 TEXT NOT NULL DEFAULT '' CHECK(backup_sha256='' OR (length(backup_sha256)=64 AND backup_sha256 NOT GLOB '*[^0-9a-f]*')),
				backup_bytes INTEGER NOT NULL DEFAULT 0 CHECK(backup_bytes BETWEEN 0 AND 17179869184),
				permit_id TEXT NOT NULL DEFAULT '' CHECK(permit_id='' OR (length(permit_id)=32 AND permit_id NOT GLOB '*[^0-9a-f]*')),
				permit_owner_id TEXT NOT NULL DEFAULT '',
				permit_start_location TEXT NOT NULL DEFAULT '' CHECK(permit_start_location IN ('','local','remote')),
				permit_job_id TEXT NOT NULL DEFAULT '' CHECK(permit_job_id='' OR (length(permit_job_id)=32 AND permit_job_id NOT GLOB '*[^0-9a-f]*')),
				permit_epoch INTEGER NOT NULL DEFAULT 0 CHECK(permit_epoch>=0),
				permit_issued_at INTEGER NOT NULL DEFAULT 0 CHECK(permit_issued_at>=0),
				permit_expires_at INTEGER NOT NULL DEFAULT 0 CHECK(permit_expires_at>=0),
				permit_signing_key_id TEXT NOT NULL DEFAULT '' CHECK(permit_signing_key_id='' OR (length(permit_signing_key_id)=64 AND permit_signing_key_id NOT GLOB '*[^0-9a-f]*')),
				permit_signature TEXT NOT NULL DEFAULT '',
				request_id TEXT NOT NULL,
				request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 20 AND 128),
				request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
				state TEXT NOT NULL CHECK(state IN ('queued','leased','running','succeeded','failed','uncertain','cancelled')),
				phase TEXT NOT NULL CHECK(phase IN ('queued','claimed','checking','stopping','starting','exporting','staging','verifying','preparing','importing','completed','failed','uncertain','cancelled')),
				progress INTEGER NOT NULL CHECK(progress BETWEEN 0 AND 100),
				attempt_count INTEGER NOT NULL CHECK(attempt_count BETWEEN 0 AND 100),
				lease_id TEXT NOT NULL DEFAULT '' CHECK(lease_id='' OR (length(lease_id)=32 AND lease_id NOT GLOB '*[^0-9a-f]*')),
				lease_expires_at TEXT NOT NULL DEFAULT '',
				result_code TEXT NOT NULL DEFAULT '' CHECK(result_code IN ('','ok','unavailable','preflight_failed','stopped','already_stopped','start_failed','readiness_failed','backup_failed','backup_invalid','incompatible','insufficient_resources','transfer_failed','cancelled','lease_expired','uncertain')),
				result_runtime_state TEXT NOT NULL DEFAULT '' CHECK(result_runtime_state IN ('','running','stopped','unknown')),
				result_health_state TEXT NOT NULL DEFAULT '' CHECK(result_health_state IN ('','ready','unready','unknown')),
				result_backup_id TEXT NOT NULL DEFAULT '' CHECK(result_backup_id='' OR (length(result_backup_id)=32 AND result_backup_id NOT GLOB '*[^0-9a-f]*')),
				result_backup_sha256 TEXT NOT NULL DEFAULT '' CHECK(result_backup_sha256='' OR (length(result_backup_sha256)=64 AND result_backup_sha256 NOT GLOB '*[^0-9a-f]*')),
				result_backup_bytes INTEGER NOT NULL DEFAULT 0 CHECK(result_backup_bytes BETWEEN 0 AND 17179869184),
				result_epoch INTEGER NOT NULL DEFAULT 0 CHECK(result_epoch>=0),
				result_profile_id TEXT NOT NULL DEFAULT '' CHECK(result_profile_id='' OR (length(result_profile_id) BETWEEN 3 AND 32 AND result_profile_id NOT GLOB '*[^a-z0-9-]*')),
				result_observed_at TEXT NOT NULL DEFAULT '',
				result_platform TEXT NOT NULL DEFAULT '' CHECK(result_platform IN ('','linux-amd64','linux-arm64')),
				result_supported_java_major INTEGER NOT NULL DEFAULT 0 CHECK(result_supported_java_major IN (0,8,11,16,17,21,25,26)),
				result_available_memory_mib INTEGER NOT NULL DEFAULT 0 CHECK(result_available_memory_mib BETWEEN 0 AND 1048576),
				result_available_disk_bytes INTEGER NOT NULL DEFAULT 0 CHECK(result_available_disk_bytes BETWEEN 0 AND 1099511627776),
				result_hearthside_version TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				finished_at TEXT NOT NULL DEFAULT '',
				CHECK((backup_id='' AND backup_sha256='' AND backup_bytes=0) OR (backup_id<>'' AND backup_sha256<>'' AND backup_bytes>0)),
				CHECK((result_backup_id='' AND result_backup_sha256='' AND result_backup_bytes=0) OR (result_backup_id<>'' AND result_backup_sha256<>'' AND result_backup_bytes>0)),
				CHECK((permit_id='' AND permit_owner_id='' AND permit_start_location='' AND permit_job_id='' AND permit_epoch=0 AND permit_issued_at=0 AND permit_expires_at=0 AND permit_signing_key_id='' AND permit_signature='') OR
					(permit_id<>'' AND permit_owner_id<>'' AND permit_start_location<>'' AND permit_job_id<>'' AND permit_epoch>0 AND permit_issued_at>0 AND permit_expires_at>permit_issued_at AND permit_signing_key_id<>'' AND length(permit_signature)=86)),
				CHECK((state IN ('leased','running') AND lease_id<>'' AND lease_expires_at<>'') OR (state NOT IN ('leased','running') AND lease_id='' AND lease_expires_at='')),
				CHECK((state IN ('succeeded','failed','uncertain','cancelled') AND finished_at<>'') OR (state IN ('queued','leased','running') AND finished_at='')),
				CHECK((state='queued' AND phase='queued' AND progress=0) OR
					(state='leased' AND phase='claimed' AND progress=0) OR
					(state='running' AND phase IN ('checking','stopping','starting','exporting','staging','verifying','preparing','importing') AND progress<100) OR
					(state='succeeded' AND phase='completed' AND progress=100 AND result_code='ok') OR
					(state='failed' AND phase='failed' AND result_code NOT IN ('','ok','uncertain','cancelled','lease_expired')) OR
					(state='uncertain' AND phase='uncertain' AND result_code IN ('uncertain','lease_expired')) OR
					(state='cancelled' AND phase='cancelled' AND result_code='cancelled')),
				UNIQUE(owner_subject,profile_id,request_key)
			);
			CREATE INDEX IF NOT EXISTS minecraft_remote_jobs_owner_created_idx ON minecraft_remote_jobs(owner_subject,profile_id,created_at DESC,job_id);
			CREATE INDEX IF NOT EXISTS minecraft_remote_jobs_runner_queue_idx ON minecraft_remote_jobs(runner_id,state,created_at,job_id);
			CREATE UNIQUE INDEX IF NOT EXISTS minecraft_remote_jobs_active_runner_idx ON minecraft_remote_jobs(runner_id)
				WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');
				CREATE UNIQUE INDEX IF NOT EXISTS minecraft_remote_jobs_active_profile_idx ON minecraft_remote_jobs(owner_subject,profile_id)
				WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');`); err != nil {
			return fmt.Errorf("create Minecraft remote job queue for schema 39: %w", err)
		}
	}
	if version < 40 {
		hasRoutingMode, err := sqliteTableHasColumn(ctx, tx, "worker_jobs", "routing_mode")
		if err != nil {
			return fmt.Errorf("inspect worker-job routing columns for schema 40: %w", err)
		}
		if !hasRoutingMode {
			if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS worker_jobs_claim_idx;
				DROP INDEX IF EXISTS worker_jobs_owner_idx;
				DROP TABLE IF EXISTS worker_job_candidates;
				ALTER TABLE worker_jobs RENAME TO worker_jobs_v39;
				CREATE TABLE worker_jobs (
					job_id TEXT PRIMARY KEY,
					owner_subject TEXT NOT NULL REFERENCES household_users(subject),
					worker_id TEXT REFERENCES homeos_workers(worker_id),
					routing_mode TEXT NOT NULL DEFAULT 'pinned' CHECK(routing_mode IN ('pinned','pool')),
					job_type TEXT NOT NULL CHECK(job_type IN ('text.word-count','text.csv-summary','text.json-summary','text.log-summary','text.markdown-heading-summary')),
					input_text TEXT NOT NULL CHECK(length(CAST(input_text AS BLOB)) BETWEEN 0 AND 32768),
					state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','cancelled')),
					attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
					lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
					lease_expires_at TEXT NOT NULL DEFAULT '',
					result_json TEXT NOT NULL DEFAULT '',
					created_at TEXT NOT NULL,
					updated_at TEXT NOT NULL,
					CHECK((state='leased' AND worker_id IS NOT NULL AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR
					      (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
					CHECK((state='succeeded' AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 1024) OR
					      (state<>'succeeded' AND result_json='')),
					CHECK(routing_mode='pool' OR worker_id IS NOT NULL)
				);
				INSERT INTO worker_jobs(job_id,owner_subject,worker_id,routing_mode,job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at)
				SELECT job_id,owner_subject,worker_id,'pinned',job_type,input_text,state,attempt,lease_token_hash,lease_expires_at,result_json,created_at,updated_at
				FROM worker_jobs_v39;
				DROP TABLE worker_jobs_v39;`); err != nil {
				return fmt.Errorf("migrate worker jobs to capability routing for schema 40: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS worker_jobs_claim_idx;
			DROP INDEX IF EXISTS worker_jobs_owner_idx;
			CREATE INDEX worker_jobs_claim_idx ON worker_jobs(worker_id,routing_mode,state,created_at,job_id);
			CREATE INDEX worker_jobs_owner_idx ON worker_jobs(owner_subject,worker_id,created_at DESC,job_id);
			CREATE TABLE IF NOT EXISTS worker_job_candidates (
				job_id TEXT NOT NULL REFERENCES worker_jobs(job_id) ON DELETE CASCADE,
				worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
				PRIMARY KEY(job_id,worker_id)
			);
			CREATE INDEX IF NOT EXISTS worker_job_candidates_worker_idx ON worker_job_candidates(worker_id,job_id);`); err != nil {
			return fmt.Errorf("create worker-job candidate routing for schema 40: %w", err)
		}
	}
	if version < 41 {
		columns := []struct {
			name string
			ddl  string
		}{
			{"remote_stop_permit_json", `ALTER TABLE minecraft_remote_jobs ADD COLUMN remote_stop_permit_json TEXT NOT NULL DEFAULT ''
				CHECK(length(CAST(remote_stop_permit_json AS BLOB))<=2048)`},
			{"remote_stop_permit_signature", `ALTER TABLE minecraft_remote_jobs ADD COLUMN remote_stop_permit_signature TEXT NOT NULL DEFAULT ''
				CHECK((remote_stop_permit_json='' AND remote_stop_permit_signature='') OR
					(length(CAST(remote_stop_permit_json AS BLOB)) BETWEEN 2 AND 2048 AND length(remote_stop_permit_signature)=86 AND
					 remote_stop_permit_signature NOT GLOB '*[^A-Za-z0-9_-]*'))`},
		}
		for _, column := range columns {
			exists, err := sqliteTableHasColumn(ctx, tx, "minecraft_remote_jobs", column.name)
			if err != nil {
				return fmt.Errorf("inspect Minecraft remote-job permit columns for schema 41: %w", err)
			}
			if !exists {
				if _, err := tx.ExecContext(ctx, column.ddl); err != nil {
					return fmt.Errorf("add Minecraft remote-stop permit column %s for schema 41: %w", column.name, err)
				}
			}
		}
	}
	if version < 42 {
		if err := migrateMinecraftRemoteStopResultCheckV42(ctx, tx); err != nil {
			return fmt.Errorf("migrate Minecraft remote-stop result constraint for schema 42: %w", err)
		}
	}
	if version < 43 {
		if err := migrateAuditResultUnresolvedV43(ctx, tx); err != nil {
			return fmt.Errorf("migrate audit result labels for schema 43: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS minecraft_remote_reconciliation_terminals (
			job_id TEXT PRIMARY KEY REFERENCES minecraft_remote_jobs(job_id) ON DELETE CASCADE,
			result_digest TEXT NOT NULL CHECK(length(result_digest)=64 AND result_digest NOT GLOB '*[^0-9a-f]*')
		)`); err != nil {
			return fmt.Errorf("create Minecraft remote reconciliation terminal proofs for schema 43: %w", err)
		}
	}
	if version < 44 {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS minecraft_transfers (
			transfer_id TEXT PRIMARY KEY CHECK(length(transfer_id)=32 AND transfer_id NOT GLOB '*[^0-9a-f]*'),
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
			profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 3 AND 32 AND profile_id NOT GLOB '*[^a-z0-9-]*'),
			placement_job_id TEXT NOT NULL CHECK(length(placement_job_id)=32 AND placement_job_id NOT GLOB '*[^0-9a-f]*'),
			placement_job_kind TEXT NOT NULL CHECK(placement_job_kind IN ('offload','return')),
			export_job_id TEXT NOT NULL DEFAULT '' CHECK(export_job_id='' OR (length(export_job_id)=32 AND export_job_id NOT GLOB '*[^0-9a-f]*')),
			workload_epoch INTEGER NOT NULL CHECK(workload_epoch>0),
			direction TEXT NOT NULL CHECK(direction IN ('to-runner','from-runner')),
			manifest_id TEXT NOT NULL CHECK(length(manifest_id)=32 AND manifest_id NOT GLOB '*[^0-9a-f]*'),
			manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
			backup_id TEXT NOT NULL CHECK(length(backup_id)=32 AND backup_id NOT GLOB '*[^0-9a-f]*'),
			backup_sha256 TEXT NOT NULL CHECK(length(backup_sha256)=64 AND backup_sha256 NOT GLOB '*[^0-9a-f]*'),
			backup_bytes INTEGER NOT NULL CHECK(backup_bytes BETWEEN 1 AND 17179869184),
			ciphertext_sha256 TEXT NOT NULL CHECK(length(ciphertext_sha256)=64 AND ciphertext_sha256 NOT GLOB '*[^0-9a-f]*'),
			ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes BETWEEN 1 AND 17184129024),
			expected_chunk_count INTEGER NOT NULL CHECK(expected_chunk_count BETWEEN 1 AND 16389),
			received_chunk_count INTEGER NOT NULL DEFAULT 0 CHECK(received_chunk_count BETWEEN 0 AND expected_chunk_count),
			received_bytes INTEGER NOT NULL DEFAULT 0 CHECK(received_bytes BETWEEN 0 AND ciphertext_bytes),
			state TEXT NOT NULL CHECK(state IN ('active','receipts-complete','aborted')),
			request_id TEXT NOT NULL,
			request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 20 AND 128),
			request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
			abort_request_id TEXT NOT NULL DEFAULT '',
			abort_request_key TEXT NOT NULL DEFAULT '',
			abort_request_digest TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			finished_at TEXT NOT NULL DEFAULT '',
			UNIQUE(owner_subject,profile_id,request_key),
			CHECK((state='active' AND received_chunk_count<expected_chunk_count AND received_bytes<ciphertext_bytes AND finished_at='') OR
				(state='receipts-complete' AND received_chunk_count=expected_chunk_count AND received_bytes=ciphertext_bytes AND finished_at<>'') OR
				(state='aborted' AND abort_request_id<>'' AND abort_request_key<>'' AND length(abort_request_digest)=64 AND abort_request_digest NOT GLOB '*[^0-9a-f]*' AND finished_at<>'')),
			CHECK((abort_request_id='' AND abort_request_key='' AND abort_request_digest='') OR
				(abort_request_id<>'' AND length(abort_request_key) BETWEEN 20 AND 128 AND length(abort_request_digest)=64 AND abort_request_digest NOT GLOB '*[^0-9a-f]*')),
			CHECK((direction='to-runner' AND export_job_id='') OR (direction='from-runner' AND length(export_job_id)=32 AND export_job_id NOT GLOB '*[^0-9a-f]*'))
		);
		CREATE INDEX IF NOT EXISTS minecraft_transfers_owner_created_idx ON minecraft_transfers(owner_subject,profile_id,created_at DESC,transfer_id);
		CREATE TABLE IF NOT EXISTS minecraft_transfer_chunks (
			transfer_id TEXT NOT NULL REFERENCES minecraft_transfers(transfer_id) ON DELETE CASCADE,
			chunk_index INTEGER NOT NULL CHECK(chunk_index BETWEEN 0 AND 16388),
			chunk_sha256 TEXT NOT NULL CHECK(length(chunk_sha256)=64 AND chunk_sha256 NOT GLOB '*[^0-9a-f]*'),
			chunk_bytes INTEGER NOT NULL CHECK(chunk_bytes BETWEEN 1 AND 1048576),
			received_at TEXT NOT NULL,
			PRIMARY KEY(transfer_id,chunk_index)
		);
		`); err != nil {
			return fmt.Errorf("create Minecraft encrypted transfer journals for schema 44: %w", err)
		}
	}
	if version < 45 {
		if _, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS minecraft_transfers_active_workflow_idx
			ON minecraft_transfers(owner_subject,profile_id,placement_job_id) WHERE state IN ('active','receipts-complete')`); err != nil {
			return fmt.Errorf("enforce one active Minecraft transfer per workflow for schema 45: %w", err)
		}
	}
	if version < 46 {
		hasCleanupTimestamp, err := sqliteTableHasColumn(ctx, tx, "minecraft_transfers", "cleanup_completed_at")
		if err != nil {
			return fmt.Errorf("inspect Minecraft transfer cleanup completion for schema 46: %w", err)
		}
		if !hasCleanupTimestamp {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE minecraft_transfers ADD COLUMN cleanup_completed_at TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("add Minecraft transfer cleanup completion for schema 46: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS minecraft_transfer_reservations (
			transfer_id TEXT PRIMARY KEY REFERENCES minecraft_transfers(transfer_id) ON DELETE RESTRICT,
			reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 1 AND 34368258048),
			created_at TEXT NOT NULL
		)`); err != nil {
			return fmt.Errorf("create Minecraft transfer capacity reservations for schema 46: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO minecraft_transfer_reservations(transfer_id,reserved_bytes,created_at)
			SELECT transfer_id,ciphertext_bytes*2,created_at FROM minecraft_transfers`); err != nil {
			return fmt.Errorf("backfill Minecraft transfer capacity reservations for schema 46: %w", err)
		}
	}
	if version < 47 {
		if err := migrateMinecraftRemoteReturnStopResultCheckV47(ctx, tx); err != nil {
			return fmt.Errorf("migrate Minecraft return-stop result constraint for schema 47: %w", err)
		}
	}
	if version < 48 {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS minecraft_transfer_export_intents (
			transfer_id TEXT PRIMARY KEY CHECK(length(transfer_id)=32 AND transfer_id NOT GLOB '*[^0-9a-f]*'),
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			device_id TEXT NOT NULL CHECK(length(device_id) BETWEEN 1 AND 64),
			runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
			profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 3 AND 32 AND profile_id NOT GLOB '*[^a-z0-9-]*'),
			placement_job_id TEXT NOT NULL CHECK(length(placement_job_id)=32 AND placement_job_id NOT GLOB '*[^0-9a-f]*'),
			expected_revision INTEGER NOT NULL CHECK(expected_revision>0),
			workload_epoch INTEGER NOT NULL CHECK(workload_epoch>0),
			manifest_id TEXT NOT NULL UNIQUE CHECK(length(manifest_id)=32 AND manifest_id NOT GLOB '*[^0-9a-f]*'),
			manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
			manifest_json TEXT NOT NULL CHECK(length(CAST(manifest_json AS BLOB)) BETWEEN 2 AND 4096),
			manifest_signature TEXT NOT NULL CHECK(length(manifest_signature)=86 AND manifest_signature NOT GLOB '*[^A-Za-z0-9_-]*'),
			backup_id TEXT NOT NULL CHECK(length(backup_id)=32 AND backup_id NOT GLOB '*[^0-9a-f]*'),
			backup_sha256 TEXT NOT NULL CHECK(length(backup_sha256)=64 AND backup_sha256 NOT GLOB '*[^0-9a-f]*'),
			backup_bytes INTEGER NOT NULL CHECK(backup_bytes BETWEEN 1 AND 17179869184),
			hearthside_build TEXT NOT NULL CHECK(length(hearthside_build) BETWEEN 1 AND 64),
			software_family TEXT NOT NULL CHECK(length(software_family) BETWEEN 1 AND 64),
			game_version TEXT NOT NULL CHECK(length(game_version) BETWEEN 1 AND 64),
			software_version TEXT NOT NULL CHECK(length(software_version) BETWEEN 1 AND 64),
			ciphertext_sha256 TEXT NOT NULL DEFAULT '' CHECK(ciphertext_sha256='' OR (length(ciphertext_sha256)=64 AND ciphertext_sha256 NOT GLOB '*[^0-9a-f]*')),
			ciphertext_bytes INTEGER NOT NULL DEFAULT 0 CHECK(ciphertext_bytes BETWEEN 0 AND 17184129024),
			reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 0 AND 34368258048),
			request_id TEXT NOT NULL,
			request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 20 AND 128),
			request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
			state TEXT NOT NULL CHECK(state IN ('requested','ciphertext-prepared','published')),
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(owner_subject,profile_id,request_key),
			CHECK((state='requested' AND ciphertext_sha256='' AND ciphertext_bytes=0 AND reserved_bytes=34368258048) OR
				(state='ciphertext-prepared' AND length(ciphertext_sha256)=64 AND ciphertext_bytes BETWEEN 1 AND 17184129024 AND reserved_bytes=34368258048) OR
				(state='published' AND length(ciphertext_sha256)=64 AND ciphertext_bytes BETWEEN 1 AND 17184129024 AND reserved_bytes=0))
		);
		CREATE INDEX IF NOT EXISTS minecraft_transfer_export_intents_state_idx ON minecraft_transfer_export_intents(state,created_at,transfer_id);
		`); err != nil {
			return fmt.Errorf("create Minecraft transfer export intents for schema 48: %w", err)
		}
	}
	if version < 49 {
		if err := migrateMinecraftTransferDownloadedV49(ctx, tx); err != nil {
			return fmt.Errorf("migrate Minecraft transfer download completion for schema 49: %w", err)
		}
	}
	if version < 50 {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS minecraft_target_attestation_keys (
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
			public_key BLOB NOT NULL CHECK(length(public_key)=32),
			key_id TEXT NOT NULL CHECK(length(key_id)=64 AND key_id NOT GLOB '*[^0-9a-f]*'),
			fingerprint TEXT NOT NULL CHECK(length(fingerprint)=71 AND substr(fingerprint,1,7)='SHA256:' AND substr(fingerprint,8) NOT GLOB '*[^0-9a-f]*'),
			pinned_by_device TEXT NOT NULL REFERENCES enrolled_devices(device_id),
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY(owner_subject,runner_id),
			UNIQUE(owner_subject,key_id)
		);
		CREATE INDEX IF NOT EXISTS minecraft_target_attestation_keys_runner_idx ON minecraft_target_attestation_keys(runner_id);
		CREATE TABLE IF NOT EXISTS minecraft_target_attestation_key_requests (
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
			request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 20 AND 128),
			request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
			operation TEXT NOT NULL CHECK(operation IN ('pin','rotate')),
			key_id TEXT NOT NULL CHECK(length(key_id)=64 AND key_id NOT GLOB '*[^0-9a-f]*'),
			fingerprint TEXT NOT NULL CHECK(length(fingerprint)=71 AND substr(fingerprint,1,7)='SHA256:' AND substr(fingerprint,8) NOT GLOB '*[^0-9a-f]*'),
			pinned_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			created_at TEXT NOT NULL,
			PRIMARY KEY(owner_subject,runner_id,request_key)
		);`); err != nil {
			return fmt.Errorf("create Minecraft target attestation key pins for schema 50: %w", err)
		}
	}
	if version < 51 {
		exists, err := sqliteTableHasColumn(ctx, tx, "minecraft_remote_jobs", "permit_target_profile_id")
		if err != nil {
			return fmt.Errorf("inspect Minecraft remote-job target-profile permit column for schema 51: %w", err)
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE minecraft_remote_jobs ADD COLUMN permit_target_profile_id TEXT NOT NULL DEFAULT ''
				CHECK(permit_target_profile_id='' OR (length(permit_target_profile_id)=31 AND substr(permit_target_profile_id,1,7)='target-' AND substr(permit_target_profile_id,8) NOT GLOB '*[^0-9a-f]*'))`); err != nil {
				return fmt.Errorf("add Minecraft remote-job target-profile permit column for schema 51: %w", err)
			}
		}
	}
	if version < schemaVersion {
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)", schemaVersion, timestamp(time.Now())); err != nil {
			return fmt.Errorf("record schema version: %w", err)
		}
	}
	return tx.Commit()
}

func migrateMinecraftTransferDownloadedV49(ctx context.Context, tx *sql.Tx) error {
	// Preserve the child rows before rebuilding the parent table. SQLite updates
	// foreign-key targets when a parent is renamed, so the child tables must be
	// recreated against the new minecraft_transfers table.
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE minecraft_transfer_chunks_v48 AS
		SELECT transfer_id,chunk_index,chunk_sha256,chunk_bytes,received_at FROM minecraft_transfer_chunks;
		CREATE TEMP TABLE minecraft_transfer_reservations_v48 AS
		SELECT transfer_id,reserved_bytes,created_at FROM minecraft_transfer_reservations;
		DROP INDEX IF EXISTS minecraft_transfers_owner_created_idx;
		DROP INDEX IF EXISTS minecraft_transfers_active_workflow_idx;
		DROP TABLE minecraft_transfer_chunks;
		DROP TABLE minecraft_transfer_reservations;
		ALTER TABLE minecraft_transfers RENAME TO minecraft_transfers_v48;
		CREATE TABLE minecraft_transfers (
			transfer_id TEXT PRIMARY KEY CHECK(length(transfer_id)=32 AND transfer_id NOT GLOB '*[^0-9a-f]*'),
			owner_subject TEXT NOT NULL REFERENCES household_users(subject) ON DELETE CASCADE,
			runner_id TEXT NOT NULL REFERENCES homeos_minecraft_runners(runner_id) ON DELETE CASCADE,
			profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 3 AND 32 AND profile_id NOT GLOB '*[^a-z0-9-]*'),
			placement_job_id TEXT NOT NULL CHECK(length(placement_job_id)=32 AND placement_job_id NOT GLOB '*[^0-9a-f]*'),
			placement_job_kind TEXT NOT NULL CHECK(placement_job_kind IN ('offload','return')),
			export_job_id TEXT NOT NULL DEFAULT '' CHECK(export_job_id='' OR (length(export_job_id)=32 AND export_job_id NOT GLOB '*[^0-9a-f]*')),
			workload_epoch INTEGER NOT NULL CHECK(workload_epoch>0),
			direction TEXT NOT NULL CHECK(direction IN ('to-runner','from-runner')),
			manifest_id TEXT NOT NULL CHECK(length(manifest_id)=32 AND manifest_id NOT GLOB '*[^0-9a-f]*'),
			manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'),
			backup_id TEXT NOT NULL CHECK(length(backup_id)=32 AND backup_id NOT GLOB '*[^0-9a-f]*'),
			backup_sha256 TEXT NOT NULL CHECK(length(backup_sha256)=64 AND backup_sha256 NOT GLOB '*[^0-9a-f]*'),
			backup_bytes INTEGER NOT NULL CHECK(backup_bytes BETWEEN 1 AND 17179869184),
			ciphertext_sha256 TEXT NOT NULL CHECK(length(ciphertext_sha256)=64 AND ciphertext_sha256 NOT GLOB '*[^0-9a-f]*'),
			ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes BETWEEN 1 AND 17184129024),
			expected_chunk_count INTEGER NOT NULL CHECK(expected_chunk_count BETWEEN 1 AND 16389),
			received_chunk_count INTEGER NOT NULL DEFAULT 0 CHECK(received_chunk_count BETWEEN 0 AND expected_chunk_count),
			received_bytes INTEGER NOT NULL DEFAULT 0 CHECK(received_bytes BETWEEN 0 AND ciphertext_bytes),
			state TEXT NOT NULL CHECK(state IN ('active','receipts-complete','aborted','downloaded')),
			request_id TEXT NOT NULL,
			request_key TEXT NOT NULL CHECK(length(request_key) BETWEEN 20 AND 128),
			request_digest TEXT NOT NULL CHECK(length(request_digest)=64 AND request_digest NOT GLOB '*[^0-9a-f]*'),
			abort_request_id TEXT NOT NULL DEFAULT '',
			abort_request_key TEXT NOT NULL DEFAULT '',
			abort_request_digest TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			finished_at TEXT NOT NULL DEFAULT '',
			cleanup_completed_at TEXT NOT NULL DEFAULT '',
			download_request_id TEXT NOT NULL DEFAULT '',
			download_request_digest TEXT NOT NULL DEFAULT '',
			UNIQUE(owner_subject,profile_id,request_key),
			CHECK((state='active' AND received_chunk_count<expected_chunk_count AND received_bytes<ciphertext_bytes AND finished_at='' AND
				cleanup_completed_at='' AND download_request_id='' AND download_request_digest='' AND abort_request_id='' AND abort_request_key='' AND abort_request_digest='') OR
				(state='receipts-complete' AND received_chunk_count=expected_chunk_count AND received_bytes=ciphertext_bytes AND finished_at<>'' AND
				cleanup_completed_at='' AND download_request_id='' AND download_request_digest='' AND abort_request_id='' AND abort_request_key='' AND abort_request_digest='') OR
				(state='aborted' AND abort_request_id<>'' AND abort_request_key<>'' AND length(abort_request_digest)=64 AND abort_request_digest NOT GLOB '*[^0-9a-f]*' AND
				finished_at<>'' AND download_request_id='' AND download_request_digest='') OR
			(state='downloaded' AND direction='to-runner' AND received_chunk_count=0 AND received_bytes=0 AND abort_request_id='' AND abort_request_key='' AND
				abort_request_digest='' AND finished_at<>'' AND
				cleanup_completed_at<>'' AND length(download_request_id) BETWEEN 1 AND 128 AND length(download_request_digest)=64 AND
				download_request_digest NOT GLOB '*[^0-9a-f]*')),
			CHECK((abort_request_id='' AND abort_request_key='' AND abort_request_digest='') OR
				(abort_request_id<>'' AND length(abort_request_key) BETWEEN 20 AND 128 AND length(abort_request_digest)=64 AND abort_request_digest NOT GLOB '*[^0-9a-f]*')),
			CHECK((direction='to-runner' AND export_job_id='') OR (direction='from-runner' AND length(export_job_id)=32 AND export_job_id NOT GLOB '*[^0-9a-f]*'))
		);
		INSERT INTO minecraft_transfers(transfer_id,owner_subject,runner_id,profile_id,placement_job_id,placement_job_kind,export_job_id,workload_epoch,
			direction,manifest_id,manifest_sha256,backup_id,backup_sha256,backup_bytes,ciphertext_sha256,ciphertext_bytes,expected_chunk_count,
			received_chunk_count,received_bytes,state,request_id,request_key,request_digest,abort_request_id,abort_request_key,abort_request_digest,
			created_at,updated_at,finished_at,cleanup_completed_at)
			SELECT transfer_id,owner_subject,runner_id,profile_id,placement_job_id,placement_job_kind,export_job_id,workload_epoch,direction,manifest_id,
			manifest_sha256,backup_id,backup_sha256,backup_bytes,ciphertext_sha256,ciphertext_bytes,expected_chunk_count,received_chunk_count,
			received_bytes,state,request_id,request_key,request_digest,abort_request_id,abort_request_key,abort_request_digest,created_at,updated_at,
			finished_at,cleanup_completed_at FROM minecraft_transfers_v48;
		DROP TABLE minecraft_transfers_v48;
		CREATE TABLE minecraft_transfer_chunks (
			transfer_id TEXT NOT NULL REFERENCES minecraft_transfers(transfer_id) ON DELETE CASCADE,
			chunk_index INTEGER NOT NULL CHECK(chunk_index BETWEEN 0 AND 16388),
			chunk_sha256 TEXT NOT NULL CHECK(length(chunk_sha256)=64 AND chunk_sha256 NOT GLOB '*[^0-9a-f]*'),
			chunk_bytes INTEGER NOT NULL CHECK(chunk_bytes BETWEEN 1 AND 1048576),
			received_at TEXT NOT NULL,
			PRIMARY KEY(transfer_id,chunk_index)
		);
		INSERT INTO minecraft_transfer_chunks(transfer_id,chunk_index,chunk_sha256,chunk_bytes,received_at)
			SELECT transfer_id,chunk_index,chunk_sha256,chunk_bytes,received_at FROM minecraft_transfer_chunks_v48;
		DROP TABLE minecraft_transfer_chunks_v48;
		CREATE TABLE minecraft_transfer_reservations (
			transfer_id TEXT PRIMARY KEY REFERENCES minecraft_transfers(transfer_id) ON DELETE RESTRICT,
			reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 1 AND 34368258048),
			created_at TEXT NOT NULL
		);
		INSERT INTO minecraft_transfer_reservations(transfer_id,reserved_bytes,created_at)
			SELECT transfer_id,reserved_bytes,created_at FROM minecraft_transfer_reservations_v48;
		DROP TABLE minecraft_transfer_reservations_v48;
		CREATE INDEX minecraft_transfers_owner_created_idx ON minecraft_transfers(owner_subject,profile_id,created_at DESC,transfer_id);
		CREATE UNIQUE INDEX minecraft_transfers_active_workflow_idx ON minecraft_transfers(owner_subject,profile_id,placement_job_id)
			WHERE state IN ('active','receipts-complete');`); err != nil {
		return errors.New("Minecraft transfer tables could not be rebuilt for downloaded-state support")
	}
	return nil
}

func migrateAuditResultUnresolvedV43(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS audit_events_created_idx;
		CREATE TABLE audit_events_v43 (
			event_id INTEGER PRIMARY KEY AUTOINCREMENT,
			request_id TEXT NOT NULL,
			actor_subject TEXT NOT NULL,
			device_id TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			target TEXT NOT NULL,
			result TEXT NOT NULL CHECK (result IN ('success','failure','denied','unresolved')),
			created_at TEXT NOT NULL
		);
		INSERT INTO audit_events_v43(event_id,request_id,actor_subject,device_id,action,target,result,created_at)
			SELECT event_id,request_id,actor_subject,device_id,action,target,result,created_at FROM audit_events;
		DROP TABLE audit_events;
		ALTER TABLE audit_events_v43 RENAME TO audit_events;
		CREATE INDEX audit_events_created_idx ON audit_events(created_at DESC,event_id DESC);`); err != nil {
		return fmt.Errorf("rebuild audit events for fixed unresolved result: %w", err)
	}
	return nil
}

// migrateMinecraftRemoteStopResultCheckV42 rebuilds the remote-job table from
// its own schema so only the purpose-bound stop workflow may persist the
// explicit "stopped" success code. Other successful job kinds continue to
// require the generic "ok" code. Existing rows and all fixed indexes survive.
func migrateMinecraftRemoteStopResultCheckV42(ctx context.Context, tx *sql.Tx) error {
	var tableSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='minecraft_remote_jobs'`).Scan(&tableSQL); err != nil {
		return errors.New("existing Minecraft remote-job table could not be inspected")
	}
	oldSuccessCheck := `(state='succeeded' AND phase='completed' AND progress=100 AND result_code='ok')`
	newSuccessCheck := `(state='succeeded' AND phase='completed' AND progress=100 AND (result_code='ok' OR
		(result_code='stopped' AND kind='stop' AND placement_job_kind IN ('remote-stop','return') AND result_runtime_state='stopped' AND
		 result_profile_id=profile_id AND result_epoch=workload_epoch)))`
	newTableSQL := strings.Replace(tableSQL, oldSuccessCheck, newSuccessCheck, 1)
	if newTableSQL == tableSQL {
		if strings.Contains(tableSQL, "result_code='stopped' AND kind='stop' AND placement_job_kind IN ('remote-stop','return')") {
			return nil
		}
		return fmt.Errorf("Minecraft remote-job success constraint was not recognized in table schema: %s", tableSQL)
	}
	if !strings.Contains(newTableSQL, "remote_stop_permit_json") || !strings.Contains(newTableSQL, "remote_stop_permit_signature") {
		constraintStart := strings.Index(newTableSQL, "CHECK((backup_id=")
		if constraintStart < 0 {
			return errors.New("Minecraft remote-job permit columns could not be placed before table constraints")
		}
		permitColumns := `remote_stop_permit_json TEXT NOT NULL DEFAULT '' CHECK(length(CAST(remote_stop_permit_json AS BLOB))<=2048),
			remote_stop_permit_signature TEXT NOT NULL DEFAULT '' CHECK((remote_stop_permit_json='' AND remote_stop_permit_signature='') OR
				(length(CAST(remote_stop_permit_json AS BLOB)) BETWEEN 2 AND 2048 AND length(remote_stop_permit_signature)=86 AND
				 remote_stop_permit_signature NOT GLOB '*[^A-Za-z0-9_-]*')),
			`
		newTableSQL = newTableSQL[:constraintStart] + permitColumns + newTableSQL[constraintStart:]
	}
	for _, index := range []string{
		"minecraft_remote_jobs_owner_created_idx", "minecraft_remote_jobs_runner_queue_idx",
		"minecraft_remote_jobs_active_runner_idx", "minecraft_remote_jobs_active_profile_idx",
	} {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS `+index); err != nil {
			return errors.New("Minecraft remote-job index could not be removed for migration")
		}
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE minecraft_remote_jobs RENAME TO minecraft_remote_jobs_v41`); err != nil {
		return errors.New("Minecraft remote-job table could not be staged for migration")
	}
	if _, err := tx.ExecContext(ctx, newTableSQL); err != nil {
		return errors.New("Minecraft remote-job table with stop result constraint could not be created")
	}
	const remoteJobColumns = `job_id,owner_subject,runner_id,profile_id,device_id,kind,placement_revision,workload_epoch,placement_job_id,placement_job_kind,placement_phase,
		backup_id,backup_sha256,backup_bytes,permit_id,permit_owner_id,permit_start_location,permit_job_id,permit_epoch,permit_issued_at,permit_expires_at,
		permit_signing_key_id,permit_signature,request_id,request_key,request_digest,state,phase,progress,attempt_count,lease_id,lease_expires_at,
		result_code,result_runtime_state,result_health_state,result_backup_id,result_backup_sha256,result_backup_bytes,result_epoch,result_profile_id,result_observed_at,
		result_platform,result_supported_java_major,result_available_memory_mib,result_available_disk_bytes,result_hearthside_version,created_at,updated_at,finished_at,
		remote_stop_permit_json,remote_stop_permit_signature`
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_remote_jobs (`+remoteJobColumns+`) SELECT `+remoteJobColumns+` FROM minecraft_remote_jobs_v41`); err != nil {
		return errors.New("existing Minecraft remote jobs could not be copied")
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE minecraft_remote_jobs_v41`); err != nil {
		return errors.New("staged Minecraft remote-job table could not be removed")
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX minecraft_remote_jobs_owner_created_idx ON minecraft_remote_jobs(owner_subject,profile_id,created_at DESC,job_id);
		CREATE INDEX minecraft_remote_jobs_runner_queue_idx ON minecraft_remote_jobs(runner_id,state,created_at,job_id);
		CREATE UNIQUE INDEX minecraft_remote_jobs_active_runner_idx ON minecraft_remote_jobs(runner_id)
			WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');
		CREATE UNIQUE INDEX minecraft_remote_jobs_active_profile_idx ON minecraft_remote_jobs(owner_subject,profile_id)
			WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');`); err != nil {
		return errors.New("Minecraft remote-job indexes could not be restored after migration")
	}
	return nil
}

// migrateMinecraftRemoteReturnStopResultCheckV47 widens the existing
// permit-bound stop success constraint to include the distinct JobReturn
// workflow. Other job kinds still cannot persist a successful "stopped"
// result. All existing job data and indexes are copied transactionally.
func migrateMinecraftRemoteReturnStopResultCheckV47(ctx context.Context, tx *sql.Tx) error {
	var tableSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='minecraft_remote_jobs'`).Scan(&tableSQL); err != nil {
		return errors.New("existing Minecraft remote-job table could not be inspected")
	}
	oldClause := "placement_job_kind='remote-stop' AND result_runtime_state='stopped'"
	newClause := "placement_job_kind IN ('remote-stop','return') AND result_runtime_state='stopped'"
	if strings.Contains(tableSQL, newClause) {
		return nil
	}
	if strings.Count(tableSQL, oldClause) != 1 {
		return errors.New("Minecraft remote-job stopped-result constraint was not recognized")
	}
	newTableSQL := strings.Replace(tableSQL, oldClause, newClause, 1)
	for _, index := range []string{
		"minecraft_remote_jobs_owner_created_idx", "minecraft_remote_jobs_runner_queue_idx",
		"minecraft_remote_jobs_active_runner_idx", "minecraft_remote_jobs_active_profile_idx",
	} {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS `+index); err != nil {
			return errors.New("Minecraft remote-job index could not be removed for return-result migration")
		}
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE minecraft_remote_jobs RENAME TO minecraft_remote_jobs_v46`); err != nil {
		return errors.New("Minecraft remote-job table could not be staged for return-result migration")
	}
	if _, err := tx.ExecContext(ctx, newTableSQL); err != nil {
		return errors.New("Minecraft remote-job table with return-stop constraint could not be created")
	}
	const remoteJobColumns = `job_id,owner_subject,runner_id,profile_id,device_id,kind,placement_revision,workload_epoch,placement_job_id,placement_job_kind,placement_phase,
		backup_id,backup_sha256,backup_bytes,permit_id,permit_owner_id,permit_start_location,permit_job_id,permit_epoch,permit_issued_at,permit_expires_at,
		permit_signing_key_id,permit_signature,request_id,request_key,request_digest,state,phase,progress,attempt_count,lease_id,lease_expires_at,
		result_code,result_runtime_state,result_health_state,result_backup_id,result_backup_sha256,result_backup_bytes,result_epoch,result_profile_id,result_observed_at,
		result_platform,result_supported_java_major,result_available_memory_mib,result_available_disk_bytes,result_hearthside_version,created_at,updated_at,finished_at,
		remote_stop_permit_json,remote_stop_permit_signature`
	if _, err := tx.ExecContext(ctx, `INSERT INTO minecraft_remote_jobs (`+remoteJobColumns+`) SELECT `+remoteJobColumns+` FROM minecraft_remote_jobs_v46`); err != nil {
		return errors.New("existing Minecraft remote jobs could not be copied for return-result migration")
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE minecraft_remote_jobs_v46`); err != nil {
		return errors.New("staged Minecraft remote-job table could not be removed after return-result migration")
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX minecraft_remote_jobs_owner_created_idx ON minecraft_remote_jobs(owner_subject,profile_id,created_at DESC,job_id);
		CREATE INDEX minecraft_remote_jobs_runner_queue_idx ON minecraft_remote_jobs(runner_id,state,created_at,job_id);
		CREATE UNIQUE INDEX minecraft_remote_jobs_active_runner_idx ON minecraft_remote_jobs(runner_id)
			WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');
		CREATE UNIQUE INDEX minecraft_remote_jobs_active_profile_idx ON minecraft_remote_jobs(owner_subject,profile_id)
			WHERE kind NOT IN ('status','preflight') AND state IN ('queued','leased','running','uncertain');`); err != nil {
		return errors.New("Minecraft remote-job indexes could not be restored after return-result migration")
	}
	return nil
}

func sqliteTableHasColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	if table != "homeos_minecraft_runners" && table != "worker_jobs" && table != "minecraft_remote_jobs" && table != "minecraft_transfers" || column == "" {
		return false, errors.New("unsupported SQLite schema inspection target")
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return false, nil
}

func (s *Store) Install(ctx context.Context, app manifest.Manifest) (App, error) {
	return s.install(ctx, app, nil)
}

func (s *Store) InstallWithinBudget(ctx context.Context, app manifest.Manifest, budget manifest.Resources) (App, error) {
	if budget.MaxMemoryMiB < 1 || budget.MaxDiskMiB < 1 || budget.CPUCores <= 0 || math.IsInf(budget.CPUCores, 0) || math.IsNaN(budget.CPUCores) {
		return App{}, errors.New("host resource budget is invalid")
	}
	return s.install(ctx, app, &budget)
}

func (s *Store) install(ctx context.Context, app manifest.Manifest, budget *manifest.Resources) (App, error) {
	if err := app.Validate(); err != nil {
		return App{}, fmt.Errorf("invalid app manifest: %w", err)
	}
	digest, err := app.Digest()
	if err != nil {
		return App{}, err
	}
	encoded, err := json.Marshal(app)
	if err != nil {
		return App{}, fmt.Errorf("encode app manifest: %w", err)
	}
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return App{}, fmt.Errorf("begin app staging transaction: %w", err)
	}
	defer tx.Rollback()
	if err := ensureNoActiveAppUpdate(ctx, tx, app.AppID); err != nil {
		return App{}, err
	}
	if budget != nil {
		if err := checkResourceBudget(ctx, tx, app, digest, *budget); err != nil {
			return App{}, err
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO apps
		(app_id,publisher,source,version,digest,state,manifest_json,last_error,created_at,updated_at)
		VALUES(?,?,?,?,?,'staged',?,'',?,?)`,
		app.AppID, app.Publisher, app.Source, app.Version, digest, string(encoded), timestamp(now), timestamp(now))
	if err != nil {
		return App{}, fmt.Errorf("save app manifest: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return App{}, fmt.Errorf("check staged app result: %w", err)
	}
	if inserted == 0 {
		var existingDigest string
		var existingState string
		if err := tx.QueryRowContext(ctx, "SELECT digest,state FROM apps WHERE app_id=?", app.AppID).Scan(&existingDigest, &existingState); err != nil {
			return App{}, fmt.Errorf("check existing app: %w", err)
		}
		if existingState == "removed" {
			if _, err := tx.ExecContext(ctx, `UPDATE apps SET publisher=?,source=?,version=?,digest=?,state='staged',
				manifest_json=?,last_error='',updated_at=? WHERE app_id=?`,
				app.Publisher, app.Source, app.Version, digest, string(encoded), timestamp(now), app.AppID); err != nil {
				return App{}, fmt.Errorf("restage removed app: %w", err)
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
				app.AppID, "staged", "Removed app staged for installation", timestamp(now)); err != nil {
				return App{}, fmt.Errorf("record app staging event: %w", err)
			}
		} else if existingDigest != digest {
			return App{}, fmt.Errorf("app %q already exists with a different manifest; use the update operation", app.AppID)
		}
	} else if _, err := tx.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
		app.AppID, "staged", "Manifest validated and stored", timestamp(now)); err != nil {
		return App{}, fmt.Errorf("record app event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return App{}, fmt.Errorf("commit app staging transaction: %w", err)
	}
	return s.GetApp(ctx, app.AppID)
}

func checkResourceBudget(ctx context.Context, tx *sql.Tx, incoming manifest.Manifest, incomingDigest string, budget manifest.Resources) error {
	rows, err := tx.QueryContext(ctx, "SELECT app_id,manifest_json FROM apps WHERE state<>'removed'")
	if err != nil {
		return fmt.Errorf("read existing app resource reservations: %w", err)
	}
	var memoryMiB, diskMiB int64
	var cpuCores float64
	existingSameManifest := false
	for rows.Next() {
		var appID, raw string
		if err := rows.Scan(&appID, &raw); err != nil {
			rows.Close()
			return fmt.Errorf("read app resource reservation: %w", err)
		}
		stored, err := manifest.Parse([]byte(raw))
		if err != nil {
			rows.Close()
			return fmt.Errorf("stored app %q has an invalid manifest; refusing resource admission", appID)
		}
		if appID == incoming.AppID {
			storedDigest, err := stored.Digest()
			if err != nil || storedDigest != incomingDigest {
				rows.Close()
				return fmt.Errorf("app %q already exists with a different manifest; use the update operation", appID)
			}
			existingSameManifest = true
		}
		memoryMiB, err = addBoundedMiB(memoryMiB, stored.Resources.MaxMemoryMiB, budget.MaxMemoryMiB)
		if err != nil {
			rows.Close()
			return fmt.Errorf("stored app %q resource reservation exceeds host budget", appID)
		}
		diskMiB, err = addBoundedMiB(diskMiB, stored.Resources.MaxDiskMiB, budget.MaxDiskMiB)
		if err != nil {
			rows.Close()
			return fmt.Errorf("stored app %q resource reservation exceeds host budget", appID)
		}
		cpuCores += stored.Resources.CPUCores
		if math.IsInf(cpuCores, 0) || math.IsNaN(cpuCores) || cpuCores > budget.CPUCores {
			rows.Close()
			return fmt.Errorf("stored app %q CPU reservation exceeds host budget", appID)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate app resource reservations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close app resource reservations: %w", err)
	}
	if !existingSameManifest {
		memoryMiB, err = addBoundedMiB(memoryMiB, incoming.Resources.MaxMemoryMiB, budget.MaxMemoryMiB)
		if err != nil {
			return fmt.Errorf("app resource reservation exceeds host budget")
		}
		diskMiB, err = addBoundedMiB(diskMiB, incoming.Resources.MaxDiskMiB, budget.MaxDiskMiB)
		if err != nil {
			return fmt.Errorf("app resource reservation exceeds host budget")
		}
		cpuCores += incoming.Resources.CPUCores
		if math.IsInf(cpuCores, 0) || math.IsNaN(cpuCores) || cpuCores > budget.CPUCores {
			return fmt.Errorf("app resource reservation exceeds host budget")
		}
	}
	if memoryMiB > budget.MaxMemoryMiB || diskMiB > budget.MaxDiskMiB || cpuCores > budget.CPUCores {
		return fmt.Errorf("app resource reservation exceeds host budget (memory %d/%d MiB, disk %d/%d MiB, CPU %.2f/%.2f cores)",
			memoryMiB, budget.MaxMemoryMiB, diskMiB, budget.MaxDiskMiB, cpuCores, budget.CPUCores)
	}
	return nil
}

func addBoundedMiB(current, additional, limit int64) (int64, error) {
	if current < 0 || additional < 0 || limit < 0 || current > limit || additional > limit-current {
		return current, errors.New("resource reservation exceeds limit")
	}
	return current + additional, nil
}

func (s *Store) GetApp(ctx context.Context, appID string) (App, error) {
	var app App
	var manifestJSON string
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT app_id,publisher,source,version,digest,state,manifest_json,last_error,created_at,updated_at
		FROM apps WHERE app_id=?`, appID).Scan(&app.ID, &app.Publisher, &app.Source, &app.Version, &app.Digest,
		&app.State, &manifestJSON, &app.LastError, &createdAt, &updatedAt)
	if err != nil {
		return App{}, err
	}
	app.Manifest = json.RawMessage(manifestJSON)
	app.CreatedAt, err = parseTimestamp(createdAt)
	if err != nil {
		return App{}, err
	}
	app.UpdatedAt, err = parseTimestamp(updatedAt)
	if err != nil {
		return App{}, err
	}
	return app, nil
}

// SetAppSecretPresence stores only the declared logical name and presence
// metadata. Secret bytes never enter SQLite.
func (s *Store) SetAppSecretPresence(ctx context.Context, appID, name string, isSet bool) error {
	secretID := appID + ":" + name
	if isSet {
		_, err := s.db.ExecContext(ctx, `INSERT INTO secret_references(secret_id,app_id,provider,external_key,created_at,updated_at)
			VALUES(?,?,'local-file',?,?,?) ON CONFLICT(secret_id) DO UPDATE SET provider='local-file',external_key=excluded.external_key,updated_at=excluded.updated_at`,
			secretID, appID, name, timestamp(time.Now()), timestamp(time.Now()))
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM secret_references WHERE secret_id=? AND app_id=? AND provider='local-file'`, secretID, appID)
	return err
}

func (s *Store) ListAppSecretPresence(ctx context.Context, appID string, declared []string) ([]AppSecretPresence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT external_key FROM secret_references WHERE app_id=? AND provider='local-file'`, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		set[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make([]AppSecretPresence, 0, len(declared))
	for _, name := range declared {
		result = append(result, AppSecretPresence{Name: name, Set: set[name]})
	}
	return result, nil
}

func (s *Store) ListApps(ctx context.Context) ([]App, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app_id,publisher,source,version,digest,state,manifest_json,last_error,created_at,updated_at
		FROM apps ORDER BY app_id`)
	if err != nil {
		return nil, fmt.Errorf("list apps: %w", err)
	}
	defer rows.Close()
	apps := make([]App, 0)
	for rows.Next() {
		var app App
		var manifestJSON string
		var createdAt, updatedAt string
		if err := rows.Scan(&app.ID, &app.Publisher, &app.Source, &app.Version, &app.Digest, &app.State,
			&manifestJSON, &app.LastError, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("read app record: %w", err)
		}
		app.Manifest = json.RawMessage(manifestJSON)
		if app.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if app.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate app records: %w", err)
	}
	return apps, nil
}

func (s *Store) SetAppState(ctx context.Context, appID, state, message string) error {
	allowed := map[string]bool{"staged": true, "installing": true, "running": true, "stopped": true, "failed": true, "removing": true, "removed": true}
	if !allowed[state] {
		return fmt.Errorf("unsupported app state %q", state)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app state transaction: %w", err)
	}
	defer tx.Rollback()
	updatedAt := timestamp(time.Now())
	result, err := tx.ExecContext(ctx, "UPDATE apps SET state=?, last_error=?, updated_at=? WHERE app_id=?",
		state, errorForState(state, message), updatedAt, appID)
	if err != nil {
		return fmt.Errorf("update app state: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	if state == "removed" {
		if _, err := tx.ExecContext(ctx, "UPDATE dav_credentials SET revoked_at=? WHERE app_id=? AND revoked_at=''", updatedAt, appID); err != nil {
			return fmt.Errorf("revoke app credentials during removal: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
		appID, state, strings.TrimSpace(message), timestamp(time.Now())); err != nil {
		return fmt.Errorf("record app state event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit app state transaction: %w", err)
	}
	return nil
}

func (s *Store) AddEvent(ctx context.Context, appID, eventType, message string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)",
		appID, eventType, message, timestamp(time.Now()))
	if err != nil {
		return fmt.Errorf("record app event: %w", err)
	}
	return nil
}

func (s *Store) ListEventsAfter(ctx context.Context, afterID int64, limit int) ([]AppEvent, error) {
	if afterID < 0 || limit < 1 || limit > 1000 {
		return nil, errors.New("event cursor or limit is invalid")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT event_id,app_id,event_type,message,created_at
		FROM app_events WHERE event_id>? ORDER BY event_id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("list app events: %w", err)
	}
	defer rows.Close()
	events := make([]AppEvent, 0)
	for rows.Next() {
		var event AppEvent
		var createdAt string
		if err := rows.Scan(&event.ID, &event.AppID, &event.Type, &event.Message, &createdAt); err != nil {
			return nil, fmt.Errorf("read app event: %w", err)
		}
		if event.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate app events: %w", err)
	}
	return events, nil
}

func (s *Store) RecordAudit(ctx context.Context, event AuditEvent) (AuditEvent, error) {
	if strings.TrimSpace(event.RequestID) == "" || strings.TrimSpace(event.ActorSubject) == "" ||
		strings.TrimSpace(event.Action) == "" || strings.TrimSpace(event.Target) == "" {
		return AuditEvent{}, errors.New("audit request, actor, action, and target are required")
	}
	if event.Result != "success" && event.Result != "failure" && event.Result != "denied" && event.Result != "unresolved" {
		return AuditEvent{}, fmt.Errorf("unsupported audit result %q", event.Result)
	}
	event.CreatedAt = time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `INSERT INTO audit_events
		(request_id,actor_subject,device_id,action,target,result,created_at) VALUES(?,?,?,?,?,?,?)`,
		event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result, timestamp(event.CreatedAt))
	if err != nil {
		return AuditEvent{}, fmt.Errorf("append audit event: %w", err)
	}
	event.ID, err = result.LastInsertId()
	if err != nil {
		return AuditEvent{}, fmt.Errorf("read audit event ID: %w", err)
	}
	return event, nil
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("audit limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT event_id,request_id,actor_subject,device_id,action,target,result,created_at
		FROM audit_events ORDER BY event_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	events := make([]AuditEvent, 0)
	for rows.Next() {
		var event AuditEvent
		var createdAt string
		if err := rows.Scan(&event.ID, &event.RequestID, &event.ActorSubject, &event.DeviceID,
			&event.Action, &event.Target, &event.Result, &createdAt); err != nil {
			return nil, fmt.Errorf("read audit event: %w", err)
		}
		if event.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return events, nil
}

func (s *Store) PutUser(ctx context.Context, user User) error {
	if strings.TrimSpace(user.Subject) == "" || strings.TrimSpace(user.DisplayName) == "" {
		return errors.New("user subject and display name are required")
	}
	now := timestamp(time.Now())
	disabled := 0
	if user.Disabled {
		disabled = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO household_users(subject,display_name,disabled,created_at,updated_at)
		VALUES(?,?,?,?,?) ON CONFLICT(subject) DO UPDATE SET display_name=excluded.display_name,
		disabled=excluded.disabled, updated_at=excluded.updated_at`, user.Subject, user.DisplayName, disabled, now, now)
	if err != nil {
		return fmt.Errorf("save household user: %w", err)
	}
	return nil
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM household_users").Scan(&count); err != nil {
		return 0, fmt.Errorf("count household users: %w", err)
	}
	return count, nil
}

func (s *Store) RegisterBootstrapToken(ctx context.Context, tokenHash string, expiresAt time.Time) (bool, error) {
	decodedHash, decodeErr := hex.DecodeString(tokenHash)
	if decodeErr != nil || len(decodedHash) != sha256.Size || !expiresAt.After(time.Now()) {
		return false, errors.New("bootstrap token hash or expiry is invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin bootstrap token transaction: %w", err)
	}
	defer tx.Rollback()
	var users int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM household_users").Scan(&users); err != nil {
		return false, fmt.Errorf("check bootstrap state: %w", err)
	}
	if users != 0 {
		return false, nil
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, "DELETE FROM bootstrap_tokens WHERE consumed_at='' AND expires_at<=?", timestamp(now)); err != nil {
		return false, fmt.Errorf("remove expired bootstrap tokens: %w", err)
	}
	rows, err := tx.QueryContext(ctx, "SELECT token_hash FROM bootstrap_tokens WHERE consumed_at='' AND expires_at>?", timestamp(now))
	if err != nil {
		return false, fmt.Errorf("check active bootstrap token: %w", err)
	}
	activeHashes := make([]string, 0, 1)
	for rows.Next() {
		var activeHash string
		if err := rows.Scan(&activeHash); err != nil {
			rows.Close()
			return false, fmt.Errorf("read active bootstrap token: %w", err)
		}
		activeHashes = append(activeHashes, activeHash)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, fmt.Errorf("read active bootstrap tokens: %w", err)
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("close active bootstrap tokens: %w", err)
	}
	if len(activeHashes) > 1 || (len(activeHashes) == 1 && activeHashes[0] != tokenHash) {
		return false, errors.New("a different bootstrap token is already active")
	}
	if len(activeHashes) == 1 {
		if _, err := tx.ExecContext(ctx, "UPDATE bootstrap_tokens SET expires_at=? WHERE token_hash=? AND consumed_at=''", timestamp(expiresAt), tokenHash); err != nil {
			return false, fmt.Errorf("renew bootstrap token expiry: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("commit bootstrap token renewal: %w", err)
		}
		return false, nil
	}
	result, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO bootstrap_tokens(token_hash,expires_at,consumed_at) VALUES(?,?,'')",
		tokenHash, timestamp(expiresAt))
	if err != nil {
		return false, fmt.Errorf("register bootstrap token: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit bootstrap token: %w", err)
	}
	return inserted == 1, nil
}

func (s *Store) ClaimFirstOwner(ctx context.Context, tokenHash, requestID string, user User, device Device) (bool, error) {
	if tokenHash == "" || requestID == "" || user.Subject == "" || user.DisplayName == "" ||
		device.ID == "" || device.UserSubject != user.Subject || device.PublicKey == "" || device.Label == "" {
		return false, errors.New("first owner bootstrap fields are incomplete")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin first owner claim: %w", err)
	}
	defer tx.Rollback()
	var users int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM household_users").Scan(&users); err != nil {
		return false, fmt.Errorf("check owner bootstrap state: %w", err)
	}
	if users != 0 {
		return false, nil
	}
	var expiresAt, consumedAt string
	if err := tx.QueryRowContext(ctx, "SELECT expires_at,consumed_at FROM bootstrap_tokens WHERE token_hash=?", tokenHash).Scan(&expiresAt, &consumedAt); err != nil {
		return false, nil
	}
	expiry, err := parseTimestamp(expiresAt)
	if err != nil || consumedAt != "" || !expiry.After(time.Now()) {
		return false, nil
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO household_users(subject,display_name,disabled,created_at,updated_at) VALUES(?,?,0,?,?)`,
		user.Subject, user.DisplayName, timestamp(now), timestamp(now)); err != nil {
		return false, fmt.Errorf("create first HomeOS owner: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO enrolled_devices(device_id,user_subject,public_key,label,revoked_at,created_at,last_seen_at)
		VALUES(?,?,?,?,?,?,?)`, device.ID, user.Subject, device.PublicKey, device.Label, "", timestamp(now), ""); err != nil {
		return false, fmt.Errorf("enroll first owner device: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO role_grants(user_subject,device_id,app_id,role,created_at,expires_at) VALUES(?,'','','owner',?,'')`,
		user.Subject, timestamp(now)); err != nil {
		return false, fmt.Errorf("grant first owner role: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE bootstrap_tokens SET consumed_at=? WHERE token_hash=? AND consumed_at=''", timestamp(now), tokenHash); err != nil {
		return false, fmt.Errorf("consume first owner token: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,'success',?)`, requestID, user.Subject, device.ID, "bootstrap.claim", "homeos", timestamp(now)); err != nil {
		return false, fmt.Errorf("audit first owner bootstrap: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit first owner claim: %w", err)
	}
	return true, nil
}

func (s *Store) GetUser(ctx context.Context, subject string) (User, error) {
	var user User
	var disabled int
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT subject,display_name,disabled,created_at,updated_at
		FROM household_users WHERE subject=?`, subject).Scan(&user.Subject, &user.DisplayName, &disabled, &createdAt, &updatedAt)
	if err != nil {
		return User{}, err
	}
	user.Disabled = disabled != 0
	if user.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return User{}, err
	}
	if user.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) EnrollDevice(ctx context.Context, device Device) error {
	if strings.TrimSpace(device.ID) == "" || strings.TrimSpace(device.UserSubject) == "" ||
		strings.TrimSpace(device.PublicKey) == "" || strings.TrimSpace(device.Label) == "" {
		return errors.New("device ID, owner, public key, and label are required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO enrolled_devices(device_id,user_subject,public_key,label,revoked_at,created_at,last_seen_at)
		VALUES(?,?,?,?,?,?,?)`, device.ID, device.UserSubject, device.PublicKey, device.Label, "", timestamp(time.Now()), "")
	if err != nil {
		return fmt.Errorf("enroll device: %w", err)
	}
	return nil
}

func (s *Store) GetDevice(ctx context.Context, deviceID string) (Device, error) {
	var device Device
	var revokedAt, createdAt, lastSeenAt string
	err := s.db.QueryRowContext(ctx, `SELECT device_id,user_subject,public_key,label,revoked_at,created_at,last_seen_at
		FROM enrolled_devices WHERE device_id=?`, deviceID).Scan(&device.ID, &device.UserSubject, &device.PublicKey,
		&device.Label, &revokedAt, &createdAt, &lastSeenAt)
	if err != nil {
		return Device{}, err
	}
	if device.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return Device{}, err
	}
	if revokedAt != "" {
		parsed, parseErr := parseTimestamp(revokedAt)
		if parseErr != nil {
			return Device{}, parseErr
		}
		device.RevokedAt = &parsed
	}
	if lastSeenAt != "" {
		parsed, parseErr := parseTimestamp(lastSeenAt)
		if parseErr != nil {
			return Device{}, parseErr
		}
		device.LastSeenAt = &parsed
	}
	return device, nil
}

// ListOwnerDevices returns all enrolled devices for an existing owner subject.
func (s *Store) ListOwnerDevices(ctx context.Context, subject string) ([]Device, error) {
	if strings.TrimSpace(subject) == "" {
		return nil, errors.New("owner subject is required")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT d.device_id,d.user_subject,d.public_key,d.label,d.revoked_at,d.created_at,d.last_seen_at
		FROM enrolled_devices d JOIN role_grants g ON g.user_subject=d.user_subject AND g.device_id='' AND g.app_id='' AND g.role='owner' AND (g.expires_at='' OR g.expires_at>?)
		WHERE d.user_subject=? GROUP BY d.device_id ORDER BY d.device_id`, timestamp(time.Now()), subject)
	if err != nil {
		return nil, fmt.Errorf("list owner devices: %w", err)
	}
	defer rows.Close()
	devices := make([]Device, 0)
	for rows.Next() {
		var d Device
		var revokedAt, createdAt, lastSeenAt string
		if err := rows.Scan(&d.ID, &d.UserSubject, &d.PublicKey, &d.Label, &revokedAt, &createdAt, &lastSeenAt); err != nil {
			return nil, err
		}
		if d.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if revokedAt != "" {
			parsed, e := parseTimestamp(revokedAt)
			if e != nil {
				return nil, e
			}
			d.RevokedAt = &parsed
		}
		if lastSeenAt != "" {
			parsed, e := parseTimestamp(lastSeenAt)
			if e != nil {
				return nil, e
			}
			d.LastSeenAt = &parsed
		}
		devices = append(devices, d)
	}
	return devices, rows.Err()
}

// CreateOwnerRecoveryGrant stores a short-lived grant hash bound to an active owner and exact revocation set.
func (s *Store) CreateOwnerRecoveryGrant(ctx context.Context, tokenHash, subject string, revokeIDs []string, expiresAt time.Time) error {
	decoded, err := hex.DecodeString(tokenHash)
	if err != nil || len(decoded) != sha256.Size || strings.TrimSpace(subject) == "" || len(revokeIDs) == 0 || !expiresAt.After(time.Now()) {
		return errors.New("owner recovery grant fields are invalid")
	}
	seen := make(map[string]bool, len(revokeIDs))
	for _, id := range revokeIDs {
		if !validRecoveryDeviceID(id) || seen[id] {
			return errors.New("recovery revocation device IDs are invalid or duplicated")
		}
		seen[id] = true
	}
	encoded, err := json.Marshal(revokeIDs)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var disabled int
	if err := tx.QueryRowContext(ctx, `SELECT disabled FROM household_users WHERE subject=? AND EXISTS
		(SELECT 1 FROM role_grants WHERE user_subject=? AND device_id='' AND app_id='' AND role='owner' AND (expires_at='' OR expires_at>?))`, subject, subject, timestamp(time.Now())).Scan(&disabled); err != nil || disabled != 0 {
		return errors.New("recovery subject is not an active owner")
	}
	var activeGrants int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM owner_recovery_grants WHERE user_subject=? AND consumed_at='' AND expires_at>?", subject, timestamp(time.Now())).Scan(&activeGrants); err != nil {
		return err
	}
	if activeGrants != 0 {
		return errors.New("an active recovery grant already exists for this owner")
	}
	for _, id := range revokeIDs {
		var revoked string
		if err := tx.QueryRowContext(ctx, "SELECT revoked_at FROM enrolled_devices WHERE device_id=? AND user_subject=?", id, subject).Scan(&revoked); err != nil || revoked != "" {
			return fmt.Errorf("recovery device %q is missing, revoked, or belongs to another subject", id)
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM owner_recovery_grants WHERE consumed_at='' AND expires_at<=?", timestamp(time.Now())); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO owner_recovery_grants(token_hash,user_subject,revoke_device_ids,expires_at,consumed_at) VALUES(?,?,?,?, '')", tokenHash, subject, string(encoded), timestamp(expiresAt)); err != nil {
		return fmt.Errorf("save owner recovery grant: %w", err)
	}
	var requestBytes [16]byte
	if _, err := rand.Read(requestBytes[:]); err != nil {
		return fmt.Errorf("generate recovery issuance audit ID: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at) VALUES(?, 'local-root','',?,?, 'success',?)`, hex.EncodeToString(requestBytes[:]), "owner_device.recovery.issue", subject+":"+strings.Join(revokeIDs, ","), timestamp(time.Now())); err != nil {
		return fmt.Errorf("audit owner recovery grant issuance: %w", err)
	}
	return tx.Commit()
}

// RedeemOwnerRecoveryGrant atomically revokes the approved lost devices, enrolls the replacement, and consumes the grant.
func (s *Store) RedeemOwnerRecoveryGrant(ctx context.Context, tokenHash, requestID string, user User, device Device) (bool, error) {
	if tokenHash == "" || requestID == "" || user.Subject == "" || device.ID == "" || device.UserSubject != user.Subject || device.PublicKey == "" || device.Label == "" {
		return false, errors.New("owner recovery fields are incomplete")
	}
	publicKey, keyErr := base64.RawURLEncoding.DecodeString(device.PublicKey)
	if !validRecoveryDeviceID(device.ID) || keyErr != nil || len(publicKey) != 32 || len(device.Label) > 128 || strings.TrimSpace(device.Label) != device.Label {
		return false, errors.New("replacement device fields are invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var storedSubject, rawIDs, expiryText, consumed string
	if err := tx.QueryRowContext(ctx, "SELECT user_subject,revoke_device_ids,expires_at,consumed_at FROM owner_recovery_grants WHERE token_hash=?", tokenHash).Scan(&storedSubject, &rawIDs, &expiryText, &consumed); err != nil {
		return false, nil
	}
	expires, err := parseTimestamp(expiryText)
	if err != nil || !expires.After(time.Now()) || consumed != "" || storedSubject != user.Subject {
		return false, nil
	}
	var disabled int
	if err := tx.QueryRowContext(ctx, `SELECT disabled FROM household_users WHERE subject=? AND EXISTS (SELECT 1 FROM role_grants WHERE user_subject=? AND device_id='' AND app_id='' AND role='owner' AND (expires_at='' OR expires_at>?))`, user.Subject, user.Subject, timestamp(time.Now())).Scan(&disabled); err != nil || disabled != 0 {
		return false, nil
	}
	var ids []string
	if err := json.Unmarshal([]byte(rawIDs), &ids); err != nil || len(ids) == 0 {
		return false, errors.New("stored owner recovery grant is invalid")
	}
	var collision int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM enrolled_devices WHERE device_id=? OR public_key=?", device.ID, device.PublicKey).Scan(&collision); err != nil {
		return false, err
	}
	if collision != 0 {
		return false, nil
	}
	now := time.Now().UTC()
	for _, id := range ids {
		res, err := tx.ExecContext(ctx, "UPDATE enrolled_devices SET revoked_at=? WHERE device_id=? AND user_subject=? AND revoked_at=''", timestamp(now), id, user.Subject)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return false, nil
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO enrolled_devices(device_id,user_subject,public_key,label,revoked_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?, '')`, device.ID, user.Subject, device.PublicKey, device.Label, "", timestamp(now)); err != nil {
		return false, nil
	}
	res, err := tx.ExecContext(ctx, "UPDATE owner_recovery_grants SET consumed_at=? WHERE token_hash=? AND consumed_at=''", timestamp(now), tokenHash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at) VALUES(?,?,?,?,?,'success',?)`, requestID, user.Subject, device.ID, "owner_device.recovery", strings.Join(ids, ","), timestamp(now)); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) RevokeDevice(ctx context.Context, deviceID string) error {
	result, err := s.db.ExecContext(ctx, "UPDATE enrolled_devices SET revoked_at=? WHERE device_id=? AND revoked_at=''",
		timestamp(time.Now()), deviceID)
	if err != nil {
		return fmt.Errorf("revoke enrolled device: %w", err)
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

func (s *Store) AddRoleGrant(ctx context.Context, grant RoleGrant) error {
	if strings.TrimSpace(grant.UserSubject) == "" || !supportedRole(grant.Role) {
		return errors.New("role grant requires a user and a supported role")
	}
	expiresAt := ""
	if grant.ExpiresAt != nil {
		expiresAt = timestamp(*grant.ExpiresAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO role_grants
		(user_subject,device_id,app_id,role,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
		grant.UserSubject, grant.DeviceID, grant.AppID, grant.Role, timestamp(time.Now()), expiresAt)
	if err != nil {
		return fmt.Errorf("add role grant: %w", err)
	}
	return nil
}

func (s *Store) ListRoleGrants(ctx context.Context, subject string) ([]RoleGrant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT grant_id,user_subject,device_id,app_id,role,created_at,expires_at
		FROM role_grants WHERE user_subject=? ORDER BY grant_id`, subject)
	if err != nil {
		return nil, fmt.Errorf("list role grants: %w", err)
	}
	defer rows.Close()
	grants := make([]RoleGrant, 0)
	for rows.Next() {
		var grant RoleGrant
		var createdAt, expiresAt string
		if err := rows.Scan(&grant.ID, &grant.UserSubject, &grant.DeviceID, &grant.AppID, &grant.Role, &createdAt, &expiresAt); err != nil {
			return nil, fmt.Errorf("read role grant: %w", err)
		}
		if grant.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if expiresAt != "" {
			parsed, parseErr := parseTimestamp(expiresAt)
			if parseErr != nil {
				return nil, parseErr
			}
			grant.ExpiresAt = &parsed
		}
		grants = append(grants, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role grants: %w", err)
	}
	return grants, nil
}

// AcceptCatalogGeneration records monotonic catalog state. Re-importing the
// same generation and digest is idempotent; same-generation substitution and
// rollback to an older generation are rejected.
func (s *Store) AcceptCatalogGeneration(ctx context.Context, sourceID string, generation uint64, indexDigest string) error {
	if !validCatalogSourceID(sourceID) || generation == 0 || !validSHA256Digest(indexDigest) || generation > uint64(^uint64(0)>>1) {
		return errors.New("catalog source, generation, or index digest is invalid")
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO catalog_source_state(source_id,generation,index_digest,accepted_at)
		VALUES(?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET generation=excluded.generation,
		index_digest=excluded.index_digest,accepted_at=excluded.accepted_at
		WHERE excluded.generation > catalog_source_state.generation`, sourceID, generation, indexDigest, timestamp(time.Now()))
	if err != nil {
		return fmt.Errorf("accept catalog generation: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read catalog generation result: %w", err)
	}
	if updated > 0 {
		return nil
	}
	var currentGeneration uint64
	var currentDigest string
	if err := s.db.QueryRowContext(ctx, `SELECT generation,index_digest FROM catalog_source_state WHERE source_id=?`, sourceID).Scan(&currentGeneration, &currentDigest); err != nil {
		return fmt.Errorf("read accepted catalog generation: %w", err)
	}
	if generation == currentGeneration && indexDigest == currentDigest {
		return nil
	}
	if generation < currentGeneration {
		return fmt.Errorf("catalog rollback rejected: generation %d is below accepted generation %d", generation, currentGeneration)
	}
	return errors.New("catalog generation already exists with a different index digest")
}

func (s *Store) GetCatalogGeneration(ctx context.Context, sourceID string) (uint64, string, bool, error) {
	if !validCatalogSourceID(sourceID) {
		return 0, "", false, errors.New("catalog source ID is invalid")
	}
	var generation uint64
	var digest string
	if err := s.db.QueryRowContext(ctx, `SELECT generation,index_digest FROM catalog_source_state WHERE source_id=?`, sourceID).Scan(&generation, &digest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, "", false, nil
		}
		return 0, "", false, fmt.Errorf("read catalog generation: %w", err)
	}
	return generation, digest, true, nil
}

func validCatalogSourceID(value string) bool {
	if len(value) == 0 || len(value) > 63 {
		return false
	}
	first := value[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validSHA256Digest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == 32 && strings.ToLower(value) == value
}

func (s *Store) ConsumeDeviceNonce(ctx context.Context, deviceID, nonce string, expiresAt, now time.Time) (bool, error) {
	if strings.TrimSpace(deviceID) == "" || strings.TrimSpace(nonce) == "" ||
		!expiresAt.After(now) || expiresAt.After(now.Add(3*time.Minute)) {
		return false, errors.New("device proof nonce or expiry is invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin device proof nonce transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM device_proof_nonces WHERE expires_at<=?", timestamp(now)); err != nil {
		return false, fmt.Errorf("clean expired device proof nonces: %w", err)
	}
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO device_proof_nonces(nonce,device_id,expires_at) VALUES(?,?,?)`,
		nonce, deviceID, timestamp(expiresAt))
	if err != nil {
		return false, fmt.Errorf("store device proof nonce: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check device proof nonce: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit device proof nonce: %w", err)
	}
	return inserted == 1, nil
}

func supportedRole(role string) bool {
	switch role {
	case "owner", "admin", "operator", "viewer":
		return true
	default:
		return false
	}
}

func (s *Store) CreateJob(ctx context.Context, job Job) (Job, bool, error) {
	if strings.TrimSpace(job.ID) == "" || strings.TrimSpace(job.AppID) == "" ||
		strings.TrimSpace(job.RequestKey) == "" || strings.TrimSpace(job.RequestedBy) == "" {
		return Job{}, false, errors.New("job ID, app ID, request key, and requester are required")
	}
	if !supportedOperation(job.Operation) {
		return Job{}, false, fmt.Errorf("unsupported job operation %q", job.Operation)
	}
	if job.State != "queued" {
		return Job{}, false, errors.New("new job must start in queued state")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Job{}, false, fmt.Errorf("begin lifecycle job transaction: %w", err)
	}
	defer tx.Rollback()
	var planID string
	err = tx.QueryRowContext(ctx, "SELECT plan_id FROM catalog_install_app_claims WHERE app_id=?", job.AppID).Scan(&planID)
	if err == nil {
		return Job{}, false, fmt.Errorf("app %q is reserved by catalog install plan %q", job.AppID, planID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, fmt.Errorf("check app install-plan claim: %w", err)
	}
	if err := ensureNoActiveAppUpdate(ctx, tx, job.AppID); err != nil {
		return Job{}, false, err
	}
	var reconciliationJob string
	err = tx.QueryRowContext(ctx, `SELECT job_id FROM lifecycle_jobs WHERE app_id=? AND state='needs-reconciliation' LIMIT 1`, job.AppID).Scan(&reconciliationJob)
	if err == nil {
		return Job{}, false, fmt.Errorf("app %q is held by lifecycle job %q pending reconciliation", job.AppID, reconciliationJob)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, fmt.Errorf("check app lifecycle reconciliation claim: %w", err)
	}
	now := timestamp(time.Now())
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO lifecycle_jobs
		(job_id,app_id,request_key,operation,state,requested_by,error,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?, ?,?)`, job.ID, job.AppID, job.RequestKey, job.Operation,
		job.State, job.RequestedBy, job.Error, now, now)
	if err != nil {
		return Job{}, false, fmt.Errorf("create lifecycle job: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return Job{}, false, fmt.Errorf("check lifecycle job result: %w", err)
	}
	if inserted == 1 {
		if err := tx.Commit(); err != nil {
			return Job{}, false, fmt.Errorf("commit lifecycle job: %w", err)
		}
		job.CreatedAt, _ = parseTimestamp(now)
		job.UpdatedAt = job.CreatedAt
		return job, true, nil
	}
	existing, err := s.scanJob(tx.QueryRowContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at
		FROM lifecycle_jobs WHERE request_key=?`, job.RequestKey))
	if err != nil {
		return Job{}, false, err
	}
	if existing.AppID != job.AppID || existing.Operation != job.Operation || existing.RequestedBy != job.RequestedBy {
		return Job{}, false, errors.New("request key is already bound to a different job")
	}
	if err := tx.Commit(); err != nil {
		return Job{}, false, fmt.Errorf("commit idempotent lifecycle job lookup: %w", err)
	}
	return existing, false, nil
}

// AppBackup is the durable, API-visible index entry for a completed app backup.
// Backup contents remain owned by the privileged host backup manager.
type AppBackup struct {
	ID           string    `json:"backupId"`
	JobID        string    `json:"jobId"`
	AppID        string    `json:"appId"`
	AppDigest    string    `json:"appDigest"`
	SigningKeyID string    `json:"signingKeyId"`
	CreatedAt    time.Time `json:"createdAt"`
}

func validateAuditEvent(event AuditEvent) error {
	if strings.TrimSpace(event.RequestID) == "" || strings.TrimSpace(event.ActorSubject) == "" ||
		strings.TrimSpace(event.Action) == "" || strings.TrimSpace(event.Target) == "" {
		return errors.New("audit request, actor, action, and target are required")
	}
	if event.Result != "success" && event.Result != "failure" && event.Result != "denied" && event.Result != "unresolved" {
		return fmt.Errorf("unsupported audit result %q", event.Result)
	}
	return nil
}

func insertAuditTx(ctx context.Context, tx *sql.Tx, event AuditEvent) error {
	if err := validateAuditEvent(event); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at)
		VALUES(?,?,?,?,?,?,?)`, event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target,
		event.Result, timestamp(time.Now()))
	return err
}

// CreateAppBackupJob atomically creates an idempotent backup lifecycle job and
// records the accepted request audit. An idempotent replay returns the original
// job without appending a second request audit event.
func (s *Store) CreateAppBackupJob(ctx context.Context, job Job, event AuditEvent) (Job, bool, error) {
	if strings.TrimSpace(job.ID) == "" || strings.TrimSpace(job.AppID) == "" ||
		strings.TrimSpace(job.RequestKey) == "" || strings.TrimSpace(job.RequestedBy) == "" {
		return Job{}, false, errors.New("job ID, app ID, request key, and requester are required")
	}
	if len(job.ID) != 32 || strings.Trim(job.ID, "0123456789abcdef") != "" {
		return Job{}, false, errors.New("backup job ID must be 32 lowercase hexadecimal characters")
	}
	if job.Operation != "backup" || job.State != "queued" {
		return Job{}, false, errors.New("new app backup job must use backup operation and queued state")
	}
	if event.Action != "app.backup.request" || event.Target != job.AppID || event.Result != "success" || event.ActorSubject != job.RequestedBy {
		return Job{}, false, errors.New("invalid app backup request audit event")
	}
	if err := validateAuditEvent(event); err != nil {
		return Job{}, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Job{}, false, fmt.Errorf("begin app backup job transaction: %w", err)
	}
	defer tx.Rollback()
	var planID string
	err = tx.QueryRowContext(ctx, "SELECT plan_id FROM catalog_install_app_claims WHERE app_id=?", job.AppID).Scan(&planID)
	if err == nil {
		return Job{}, false, fmt.Errorf("app %q is reserved by catalog install plan %q", job.AppID, planID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, fmt.Errorf("check app install-plan claim: %w", err)
	}
	if err := ensureNoActiveAppUpdate(ctx, tx, job.AppID); err != nil {
		return Job{}, false, err
	}
	var reconciliationJob string
	err = tx.QueryRowContext(ctx, `SELECT job_id FROM lifecycle_jobs WHERE app_id=? AND state='needs-reconciliation' LIMIT 1`, job.AppID).Scan(&reconciliationJob)
	if err == nil {
		return Job{}, false, fmt.Errorf("app %q is held by lifecycle job %q pending reconciliation", job.AppID, reconciliationJob)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, fmt.Errorf("check app lifecycle reconciliation claim: %w", err)
	}
	now := timestamp(time.Now())
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO lifecycle_jobs
		(job_id,app_id,request_key,operation,state,requested_by,error,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?, ?,?)`, job.ID, job.AppID, job.RequestKey, "backup", "queued", job.RequestedBy, job.Error, now, now)
	if err != nil {
		return Job{}, false, fmt.Errorf("create app backup job: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return Job{}, false, fmt.Errorf("check app backup job result: %w", err)
	}
	if inserted == 0 {
		existing, err := s.scanJob(tx.QueryRowContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at FROM lifecycle_jobs WHERE request_key=?`, job.RequestKey))
		if err != nil {
			return Job{}, false, err
		}
		if existing.AppID != job.AppID || existing.Operation != "backup" || existing.RequestedBy != job.RequestedBy {
			return Job{}, false, errors.New("request key is already bound to a different job")
		}
		if err := tx.Commit(); err != nil {
			return Job{}, false, fmt.Errorf("commit idempotent app backup lookup: %w", err)
		}
		return existing, false, nil
	}
	if err := insertAuditTx(ctx, tx, event); err != nil {
		return Job{}, false, fmt.Errorf("audit app backup request: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Job{}, false, fmt.Errorf("commit app backup job: %w", err)
	}
	job.CreatedAt, _ = parseTimestamp(now)
	job.UpdatedAt = job.CreatedAt
	return job, true, nil
}

func validLowerHex(value string, length int) bool {
	return len(value) == length && strings.Trim(value, "0123456789abcdef") == ""
}

// CompleteAppBackupJob atomically records backup inventory, result JSON,
// successful job state, and its completion audit.
func (s *Store) CompleteAppBackupJob(ctx context.Context, jobID string, backup AppBackup, resultJSON json.RawMessage, event AuditEvent) error {
	if !validLowerHex(backup.ID, 32) || !validLowerHex(jobID, 32) || backup.JobID != jobID || strings.TrimSpace(backup.AppID) == "" ||
		!strings.HasPrefix(backup.AppDigest, "sha256:") || !validLowerHex(strings.TrimPrefix(backup.AppDigest, "sha256:"), 64) ||
		!validLowerHex(backup.SigningKeyID, 64) {
		return errors.New("app backup metadata contains an invalid ID or digest")
	}
	if len(resultJSON) < 2 || len(resultJSON) > 2048 || !json.Valid(resultJSON) {
		return errors.New("app backup result must be valid bounded JSON")
	}
	var resultFields struct {
		BackupID     string `json:"backupId"`
		SigningKeyID string `json:"signingKeyId"`
	}
	if err := json.Unmarshal(resultJSON, &resultFields); err != nil || resultFields.BackupID != backup.ID || resultFields.SigningKeyID != backup.SigningKeyID {
		return errors.New("app backup result does not match the persisted backup metadata")
	}
	if event.Action != "app.backup.create" || event.Target != backup.ID || event.Result != "success" {
		return errors.New("invalid app backup completion audit event")
	}
	if err := validateAuditEvent(event); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app backup completion: %w", err)
	}
	defer tx.Rollback()
	var appID, operation, state, appDigest string
	if err := tx.QueryRowContext(ctx, `SELECT j.app_id,j.operation,j.state,a.digest FROM lifecycle_jobs j JOIN apps a ON a.app_id=j.app_id WHERE j.job_id=?`, jobID).Scan(&appID, &operation, &state, &appDigest); err != nil {
		return fmt.Errorf("load app backup job: %w", err)
	}
	if operation != "backup" || appID != backup.AppID || appDigest != backup.AppDigest || (state != "running" && state != "needs-reconciliation") {
		return errors.New("app backup job is not executing or awaiting backup reconciliation, or metadata app does not match")
	}
	now := time.Now().UTC()
	if backup.CreatedAt.IsZero() {
		backup.CreatedAt = now
	}
	createdAt := timestamp(backup.CreatedAt)
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_backup_records(backup_id,job_id,app_id,app_digest,signing_key_id,created_at) VALUES(?,?,?,?,?,?)`,
		backup.ID, jobID, backup.AppID, backup.AppDigest, backup.SigningKeyID, createdAt); err != nil {
		return fmt.Errorf("record app backup metadata: %w", err)
	}
	updated, err := tx.ExecContext(ctx, `UPDATE lifecycle_jobs SET state='succeeded',error='',result_json=?,updated_at=? WHERE job_id=? AND operation='backup' AND state=?`,
		string(resultJSON), timestamp(now), jobID, state)
	if err != nil {
		return fmt.Errorf("complete app backup lifecycle job: %w", err)
	}
	if changed, err := updated.RowsAffected(); err != nil || changed != 1 {
		return errors.New("app backup job changed during completion")
	}
	if err := insertAuditTx(ctx, tx, event); err != nil {
		return fmt.Errorf("audit app backup completion: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit app backup completion: %w", err)
	}
	return nil
}

// ListAppBackups returns at most 100 newest backup records for one app.
func (s *Store) ListAppBackups(ctx context.Context, appID string, limit int) ([]AppBackup, error) {
	if strings.TrimSpace(appID) == "" || limit < 1 || limit > 100 {
		return nil, errors.New("app ID is required and backup limit must be between 1 and 100")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT backup_id,job_id,app_id,app_digest,signing_key_id,created_at FROM app_backup_records WHERE app_id=? ORDER BY created_at DESC,backup_id DESC LIMIT ?`, appID, limit)
	if err != nil {
		return nil, fmt.Errorf("list app backups: %w", err)
	}
	defer rows.Close()
	backups := make([]AppBackup, 0)
	for rows.Next() {
		var backup AppBackup
		var createdAt string
		if err := rows.Scan(&backup.ID, &backup.JobID, &backup.AppID, &backup.AppDigest, &backup.SigningKeyID, &createdAt); err != nil {
			return nil, fmt.Errorf("read app backup: %w", err)
		}
		if backup.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		backups = append(backups, backup)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate app backups: %w", err)
	}
	return backups, nil
}

// RequireAppBackupReconciliation records an uncertain helper outcome and moves
// an executing backup job to the durable reconciliation queue atomically.
func (s *Store) RequireAppBackupReconciliation(ctx context.Context, jobID, message string, event AuditEvent) error {
	if !validLowerHex(jobID, 32) || strings.TrimSpace(message) == "" {
		return errors.New("backup job and reconciliation message are required")
	}
	if event.Action != "app.backup.reconcile.required" || event.Target != jobID || event.Result != "failure" {
		return errors.New("invalid app backup reconciliation audit event")
	}
	if err := validateAuditEvent(event); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin app backup reconciliation: %w", err)
	}
	defer tx.Rollback()
	var operation, state string
	if err := tx.QueryRowContext(ctx, `SELECT operation,state FROM lifecycle_jobs WHERE job_id=?`, jobID).Scan(&operation, &state); err != nil {
		return fmt.Errorf("load app backup job for reconciliation: %w", err)
	}
	if operation != "backup" || (state != "preparing" && state != "running" && state != "health-checking") {
		return errors.New("app backup job is not in a reconcilable state")
	}
	updated, err := tx.ExecContext(ctx, `UPDATE lifecycle_jobs SET state='needs-reconciliation',error=?,updated_at=? WHERE job_id=? AND operation='backup' AND state=?`, strings.TrimSpace(message), timestamp(time.Now()), jobID, state)
	if err != nil {
		return fmt.Errorf("mark app backup for reconciliation: %w", err)
	}
	if changed, err := updated.RowsAffected(); err != nil || changed != 1 {
		return errors.New("app backup job changed during reconciliation")
	}
	if err := insertAuditTx(ctx, tx, event); err != nil {
		return fmt.Errorf("audit app backup reconciliation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit app backup reconciliation: %w", err)
	}
	return nil
}

// PrepareLifecycleJob snapshots the app's state at the moment execution starts
// and advances the job to preparing in the same transaction. This is necessary
// because work may wait in the durable queue while an earlier operation changes
// the app's state.
func (s *Store) PrepareLifecycleJob(ctx context.Context, jobID, appID string) (Job, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Job{}, fmt.Errorf("begin lifecycle preparation: %w", err)
	}
	defer tx.Rollback()
	var storedAppID, operation, appState string
	if err := tx.QueryRowContext(ctx, `SELECT j.app_id,j.operation,a.state FROM lifecycle_jobs j JOIN apps a ON a.app_id=j.app_id
		WHERE j.job_id=? AND j.state='validating'`, jobID).Scan(&storedAppID, &operation, &appState); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Job{}, errors.New("lifecycle job is no longer validating or its app is missing")
		}
		return Job{}, fmt.Errorf("load app state before lifecycle execution: %w", err)
	}
	if storedAppID != appID {
		return Job{}, errors.New("lifecycle job app does not match execution request")
	}
	allowedPriorStates := map[string]map[string]bool{
		"install": {"staged": true, "stopped": true},
		"start":   {"stopped": true},
		"stop":    {"running": true},
		"restart": {"running": true},
		"remove":  {"staged": true, "running": true, "stopped": true, "failed": true, "removed": true},
		"backup":  {"stopped": true},
	}
	if !allowedPriorStates[operation][appState] {
		return Job{}, fmt.Errorf("cannot execute %s while app state is %s", operation, appState)
	}
	if operation == "remove" {
		if err := validatePreservedVolumeExports(ctx, tx, appID, manifest.Manifest{AppID: appID}); err != nil {
			return Job{}, fmt.Errorf("cannot remove app: %w", err)
		}
	}
	now := timestamp(time.Now())
	if operation == "install" {
		result, err := tx.ExecContext(ctx, `UPDATE apps SET state='installing',last_error='',updated_at=? WHERE app_id=?`, now, appID)
		if err != nil {
			return Job{}, fmt.Errorf("mark app installing: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			return Job{}, errors.New("app state changed before install execution")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)`,
			appID, "installing", "Install operation started", now); err != nil {
			return Job{}, fmt.Errorf("record app installing event: %w", err)
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE lifecycle_jobs SET prior_app_state=?,state='preparing',error='',updated_at=? WHERE job_id=? AND app_id=? AND state='validating'`,
		appState, now, jobID, appID)
	if err != nil {
		return Job{}, fmt.Errorf("record lifecycle prior state: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return Job{}, errors.New("lifecycle job changed before execution preparation")
	}
	if err := tx.Commit(); err != nil {
		return Job{}, fmt.Errorf("commit lifecycle preparation: %w", err)
	}
	return s.GetJob(ctx, jobID)
}

// RequireLifecycleReconciliation atomically marks the app and job uncertain
// after a runtime operation may have partially changed Compose state.
func (s *Store) RequireLifecycleReconciliation(ctx context.Context, jobID, appID, message string) error {
	if strings.TrimSpace(jobID) == "" || strings.TrimSpace(appID) == "" || strings.TrimSpace(message) == "" {
		return errors.New("job, app, and reconciliation message are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin lifecycle failure reconciliation: %w", err)
	}
	defer tx.Rollback()
	var storedAppID, operation, actor, state string
	if err := tx.QueryRowContext(ctx, `SELECT app_id,operation,requested_by,state FROM lifecycle_jobs WHERE job_id=?`, jobID).
		Scan(&storedAppID, &operation, &actor, &state); err != nil {
		return fmt.Errorf("load failed lifecycle job: %w", err)
	}
	if storedAppID != appID || (state != "preparing" && state != "running" && state != "health-checking") {
		return errors.New("lifecycle job is not in a reconcilable runtime state")
	}
	now := timestamp(time.Now())
	result, err := tx.ExecContext(ctx, `UPDATE apps SET state='failed',last_error=?,updated_at=? WHERE app_id=?`, strings.TrimSpace(message), now, appID)
	if err != nil {
		return fmt.Errorf("mark uncertain app state: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("app state could not be held for reconciliation")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)`,
		appID, "failed", strings.TrimSpace(message), now); err != nil {
		return fmt.Errorf("record uncertain app state event: %w", err)
	}
	result, err = tx.ExecContext(ctx, `UPDATE lifecycle_jobs SET state='needs-reconciliation',error=?,updated_at=? WHERE job_id=? AND app_id=? AND state=?`,
		strings.TrimSpace(message), now, jobID, appID, state)
	if err != nil {
		return fmt.Errorf("hold lifecycle job for reconciliation: %w", err)
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("lifecycle job changed while entering reconciliation")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,action,target,result,created_at) VALUES(?,?,?,?,?,?)`,
		jobID+"-reconcile-required", actor, "app."+operation, appID, "failure", now); err != nil {
		return fmt.Errorf("audit uncertain lifecycle outcome: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit lifecycle failure reconciliation: %w", err)
	}
	return nil
}

// ListJobsNeedingReconciliation returns active operations whose runtime outcome
// must be checked by an operator after an interrupted helper call or restart.
func (s *Store) ListJobsNeedingReconciliation(ctx context.Context, limit int) ([]Job, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("reconciliation job limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at
		FROM lifecycle_jobs WHERE state='needs-reconciliation' ORDER BY updated_at,job_id LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list lifecycle jobs needing reconciliation: %w", err)
	}
	defer rows.Close()
	jobs := make([]Job, 0)
	for rows.Next() {
		var job Job
		var createdAt, updatedAt, resultJSON string
		if err := rows.Scan(&job.ID, &job.AppID, &job.RequestKey, &job.Operation, &job.State, &job.PriorAppState,
			&job.RequestedBy, &job.Error, &resultJSON, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("read lifecycle job needing reconciliation: %w", err)
		}
		job.Result = json.RawMessage(resultJSON)
		if job.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate lifecycle jobs needing reconciliation: %w", err)
	}
	return jobs, nil
}

// ConfirmLifecycleJob atomically accepts a runtime state already verified by
// the caller, updates app/job metadata, records the app event, and audits the
// operator action. It deliberately performs no runtime operation itself.
func (s *Store) ConfirmLifecycleJob(ctx context.Context, jobID, appID, appState, jobState, message string, event AuditEvent) error {
	if strings.TrimSpace(jobID) == "" || strings.TrimSpace(appID) == "" || strings.TrimSpace(event.RequestID) == "" ||
		strings.TrimSpace(event.ActorSubject) == "" || strings.TrimSpace(event.DeviceID) == "" {
		return errors.New("job, app, and audit identity fields are required")
	}
	if appState != "running" && appState != "stopped" && appState != "staged" && appState != "removed" {
		return fmt.Errorf("unsupported confirmed app state %q", appState)
	}
	if jobState != "succeeded" && jobState != "failed" {
		return fmt.Errorf("unsupported reconciled job state %q", jobState)
	}
	if event.Action != "lifecycle-job.reconcile.confirm" || event.Target != jobID || event.Result != "success" {
		return errors.New("invalid lifecycle reconciliation audit event")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin lifecycle reconciliation: %w", err)
	}
	defer tx.Rollback()
	var storedAppID, operation string
	var priorState string
	if err := tx.QueryRowContext(ctx, `SELECT app_id,operation,prior_app_state FROM lifecycle_jobs WHERE job_id=? AND state='needs-reconciliation'`, jobID).Scan(&storedAppID, &operation, &priorState); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("lifecycle job is no longer awaiting reconciliation")
		}
		return fmt.Errorf("load lifecycle job for reconciliation: %w", err)
	}
	if storedAppID != appID {
		return errors.New("lifecycle job app does not match reconciliation request")
	}
	validOutcome := false
	switch operation {
	case "install":
		validOutcome = (jobState == "succeeded" && appState == "running") ||
			(jobState == "failed" && (priorState == "staged" || priorState == "stopped") && appState == priorState)
	case "start":
		validOutcome = (jobState == "succeeded" && appState == "running") ||
			(jobState == "failed" && priorState == "stopped" && appState == "stopped")
	case "restart":
		validOutcome = jobState == "succeeded" && appState == "running"
	case "stop":
		validOutcome = (jobState == "succeeded" && appState == "stopped") ||
			(jobState == "failed" && priorState == "running" && appState == "running")
	case "remove":
		validOutcome = (jobState == "succeeded" && appState == "removed") ||
			(jobState == "failed" && (priorState == "running" || priorState == "stopped") && appState == priorState)
	}
	if !validOutcome {
		return errors.New("confirmed runtime outcome is not an allowed stable result for this lifecycle operation")
	}
	updatedAt := timestamp(time.Now())
	result, err := tx.ExecContext(ctx, `UPDATE apps SET state=?,last_error=?,updated_at=? WHERE app_id=?`, appState,
		map[string]string{"failed": message}[jobState], updatedAt, appID)
	if err != nil {
		return fmt.Errorf("update app state during reconciliation: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("app state could not be updated during reconciliation")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_events(app_id,event_type,message,created_at) VALUES(?,?,?,?)`,
		appID, appState, strings.TrimSpace(message), updatedAt); err != nil {
		return fmt.Errorf("record reconciled app state: %w", err)
	}
	jobError := ""
	if jobState == "failed" {
		jobError = strings.TrimSpace(message)
	}
	result, err = tx.ExecContext(ctx, `UPDATE lifecycle_jobs SET state=?,error=?,updated_at=? WHERE job_id=? AND app_id=? AND state='needs-reconciliation'`,
		jobState, jobError, updatedAt, jobID, appID)
	if err != nil {
		return fmt.Errorf("complete lifecycle reconciliation job: %w", err)
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("lifecycle job changed during reconciliation")
	}
	event.CreatedAt = time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(request_id,actor_subject,device_id,action,target,result,created_at) VALUES(?,?,?,?,?,?,?)`,
		event.RequestID, event.ActorSubject, event.DeviceID, event.Action, event.Target, event.Result, timestamp(event.CreatedAt)); err != nil {
		return fmt.Errorf("audit lifecycle reconciliation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit lifecycle reconciliation: %w", err)
	}
	return nil
}

func (s *Store) GetJob(ctx context.Context, jobID string) (Job, error) {
	return s.scanJob(s.db.QueryRowContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at
		FROM lifecycle_jobs WHERE job_id=?`, jobID))
}

func (s *Store) ListQueuedJobs(ctx context.Context, limit int) ([]Job, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("queued job limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at
		FROM lifecycle_jobs j WHERE j.state='queued' AND NOT EXISTS (
			SELECT 1 FROM lifecycle_jobs r WHERE r.app_id=j.app_id AND r.state IN ('validating','preparing','running','health-checking','rolling-back','needs-reconciliation')
		) ORDER BY created_at,job_id LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list queued jobs: %w", err)
	}
	defer rows.Close()
	jobs := make([]Job, 0)
	for rows.Next() {
		var job Job
		var createdAt, updatedAt, resultJSON string
		if err := rows.Scan(&job.ID, &job.AppID, &job.RequestKey, &job.Operation, &job.State, &job.PriorAppState,
			&job.RequestedBy, &job.Error, &resultJSON, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("read queued job: %w", err)
		}
		job.Result = json.RawMessage(resultJSON)
		if job.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate queued jobs: %w", err)
	}
	return jobs, nil
}

func (s *Store) ListInterruptedJobs(ctx context.Context, limit int) ([]Job, error) {
	if limit < 1 || limit > 1000 {
		return nil, errors.New("interrupted job limit must be between 1 and 1000")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at
		FROM lifecycle_jobs WHERE state NOT IN ('queued','succeeded','rolled-back','cancelled','needs-reconciliation')
		ORDER BY updated_at,job_id LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list interrupted jobs: %w", err)
	}
	defer rows.Close()
	jobs := make([]Job, 0)
	for rows.Next() {
		var job Job
		var createdAt, updatedAt, resultJSON string
		if err := rows.Scan(&job.ID, &job.AppID, &job.RequestKey, &job.Operation, &job.State, &job.PriorAppState,
			&job.RequestedBy, &job.Error, &resultJSON, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("read interrupted job: %w", err)
		}
		job.Result = json.RawMessage(resultJSON)
		if job.CreatedAt, err = parseTimestamp(createdAt); err != nil {
			return nil, err
		}
		if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate interrupted jobs: %w", err)
	}
	return jobs, nil
}

func (s *Store) getJobByRequestKey(ctx context.Context, requestKey string) (Job, error) {
	return s.scanJob(s.db.QueryRowContext(ctx, `SELECT job_id,app_id,request_key,operation,state,prior_app_state,requested_by,error,result_json,created_at,updated_at
		FROM lifecycle_jobs WHERE request_key=?`, requestKey))
}

func (s *Store) scanJob(row *sql.Row) (Job, error) {
	var job Job
	var createdAt, updatedAt, resultJSON string
	if err := row.Scan(&job.ID, &job.AppID, &job.RequestKey, &job.Operation, &job.State, &job.PriorAppState,
		&job.RequestedBy, &job.Error, &resultJSON, &createdAt, &updatedAt); err != nil {
		return Job{}, err
	}
	job.Result = json.RawMessage(resultJSON)
	var err error
	if job.CreatedAt, err = parseTimestamp(createdAt); err != nil {
		return Job{}, err
	}
	if job.UpdatedAt, err = parseTimestamp(updatedAt); err != nil {
		return Job{}, err
	}
	return job, nil
}

func (s *Store) TransitionJob(ctx context.Context, jobID, expectedState, state, message string) error {
	if !supportedJobState(expectedState) || !supportedJobState(state) {
		return errors.New("unsupported current or target job state")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin job transition: %w", err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, "UPDATE lifecycle_jobs SET state=?,error=?,updated_at=? WHERE job_id=? AND state=?",
		state, jobErrorForState(state, message), timestamp(now), jobID, expectedState)
	if err != nil {
		return fmt.Errorf("update lifecycle job: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM lifecycle_jobs WHERE job_id=?", jobID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return sql.ErrNoRows
		}
		return errors.New("job state changed concurrently; reload before retrying")
	}
	if state == "failed" {
		var ownerSubject string
		if err := tx.QueryRowContext(ctx, `SELECT requested_by FROM lifecycle_jobs WHERE job_id=?`, jobID).Scan(&ownerSubject); err != nil {
			return fmt.Errorf("load failed job owner for notification: %w", err)
		}
		if err := insertFailureNotificationTx(ctx, tx, ownerSubject, "app-job-failed", jobID, now); err != nil {
			return fmt.Errorf("record app failure notification: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit job transition: %w", err)
	}
	return nil
}

func supportedOperation(value string) bool {
	switch value {
	case "install", "start", "stop", "restart", "update", "backup", "restore", "remove":
		return true
	default:
		return false
	}
}

func supportedJobState(value string) bool {
	switch value {
	case "queued", "validating", "preparing", "running", "health-checking", "succeeded", "failed", "rolling-back", "rolled-back", "cancelled", "needs-reconciliation":
		return true
	default:
		return false
	}
}

func jobErrorForState(state, message string) string {
	if state == "failed" || state == "needs-reconciliation" {
		return strings.TrimSpace(message)
	}
	return ""
}

func errorForState(state, message string) string {
	if state == "failed" {
		return strings.TrimSpace(message)
	}
	return ""
}

func timestamp(value time.Time) string { return value.UTC().Format(time.RFC3339Nano) }

func parseTimestamp(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse stored timestamp: %w", err)
	}
	return parsed, nil
}
