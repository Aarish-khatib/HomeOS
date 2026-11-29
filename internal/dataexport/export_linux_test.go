//go:build linux

package dataexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
	"homeos/internal/atlas/gdacs"
	"homeos/internal/store"
	_ "modernc.org/sqlite"
)

type decodedExportDataset struct {
	Name    DatasetName     `json:"name"`
	Count   int             `json:"count"`
	SHA256  string          `json:"sha256"`
	Records json.RawMessage `json:"records"`
}

func TestExportEncryptsAllowlistedAppProjection(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("data export is root-only")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "homeos.db")
	databaseStore, err := store.Open(context.Background(), databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := databaseStore.Close(); err != nil {
		t.Fatal(err)
	}
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = database.Exec(`PRAGMA foreign_keys=ON;
		INSERT INTO household_users(subject,display_name,disabled,created_at,updated_at) VALUES('owner-subject','Owner',0,'2026-11-18T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO role_grants(user_subject,device_id,app_id,role,created_at) VALUES('owner-subject','','','owner','2026-11-18T00:00:00Z');
		INSERT INTO apps VALUES('sample','publisher','catalog://sample','1.2.3','sha256:abc','running','{"secret":"NEVER_EXPORT_MANIFEST"}','NEVER_EXPORT_ERROR','2026-11-18T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO app_events(app_id,event_type,message,created_at) VALUES('sample','started','NEVER_EXPORT_EVENT_MESSAGE','2026-11-19T00:00:00Z');
		INSERT INTO lifecycle_jobs(job_id,app_id,request_key,operation,state,requested_by,error,created_at,updated_at) VALUES('job-1','sample','request-key','start','succeeded','owner-subject','NEVER_EXPORT_JOB_ERROR','2026-11-19T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO app_update_transactions(update_id,app_id,old_version,old_digest,old_manifest_json,new_version,new_digest,new_manifest_json,source_id,index_generation,index_digest,package_digest,backup_path,backup_digest,phase,last_error,created_at,updated_at) VALUES('update-1','sample','1.0.0','sha256:old','NEVER_EXPORT_OLD_MANIFEST','1.2.3','sha256:new','NEVER_EXPORT_NEW_MANIFEST','catalog',1,'index-digest','package-digest','NEVER_EXPORT_UPDATE_BACKUP_PATH','backup-digest','prepared','NEVER_EXPORT_UPDATE_ERROR','2026-11-19T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO resource_samples(scope,app_id,observed_at,payload_json) VALUES('system','','2026-11-19T00:00:00Z','{"host":"NEVER_EXPORT_TELEMETRY"}');
		INSERT INTO audit_events(request_id,actor_subject,action,target,result,created_at) VALUES('NEVER_EXPORT_REQUEST_ID','owner-subject','app.start','app:sample','success','2026-11-19T00:00:00Z');
		INSERT INTO notifications(notification_id,user_subject,event_type,source_id,created_at) VALUES('0123456789abcdef0123456789abcdef','owner-subject','app-job-failed','abcdef0123456789abcdef0123456789','2026-11-19T00:00:00Z');
		INSERT INTO enrolled_devices(device_id,user_subject,public_key,label,created_at) VALUES('device-1','owner-subject','NEVER_EXPORT_DEVICE_PUBLIC_KEY','Laptop','2026-11-19T00:00:00Z');
		INSERT INTO bootstrap_tokens(token_hash,expires_at) VALUES('NEVER_EXPORT_BOOTSTRAP_TOKEN_HASH','2026-11-20T00:00:00Z');
		INSERT INTO owner_recovery_grants(token_hash,user_subject,revoke_device_ids,expires_at) VALUES('NEVER_EXPORT_RECOVERY_TOKEN_HASH','owner-subject','["device-1"]','2026-11-20T00:00:00Z');
		INSERT INTO device_proof_nonces(nonce,device_id,expires_at) VALUES('NEVER_EXPORT_DEVICE_NONCE','device-1','2026-11-20T00:00:00Z');
		INSERT INTO homeos_workers(worker_id,owner_subject,public_key,label,platform,capabilities_json,state,paired_at) VALUES('worker-1','owner-subject','NEVER_EXPORT_PUBLIC_KEY','Desktop','linux','["text.word-count"]','active','2026-11-19T00:00:00Z');
		INSERT INTO worker_pairing_codes(worker_id,owner_subject,code_hash,expires_at,created_at) VALUES('worker-1','owner-subject','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','2026-11-20T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO worker_proof_nonces(worker_id,request_id,expires_at) VALUES('worker-1','NEVER_EXPORT_WORKER_NONCE','2026-11-20T00:00:00Z');
		INSERT INTO worker_jobs(job_id,owner_subject,worker_id,job_type,input_text,state,attempt,created_at,updated_at) VALUES('worker-job-1','owner-subject','worker-1','text.word-count','NEVER_EXPORT_INPUT','queued',0,'2026-11-19T00:00:00Z','2026-11-19T00:00:00Z');
		UPDATE worker_jobs SET state='succeeded',result_json='{"result":"NEVER_EXPORT_WORKER_RESULT"}' WHERE job_id='worker-job-1';
		INSERT INTO minecraft_client_jobs(job_id,owner_subject,worker_id,request_key,job_type,input_json,state,created_at,updated_at) VALUES('minecraft-job-1','owner-subject','worker-1','request-1','minecraft.client.launch-existing','{"profilePath":"NEVER_EXPORT_PRIVATE_PATH","token":"NEVER_EXPORT_CLIENT_TOKEN"}','queued','2026-11-19T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO secret_references(secret_id,app_id,provider,external_key,created_at,updated_at) VALUES('NEVER_EXPORT_SECRET_REFERENCE','sample','vault','NEVER_EXPORT_SECRET_EXTERNAL_KEY','2026-11-19T00:00:00Z','2026-11-19T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	metadataStore, err := store.Open(context.Background(), databasePath)
	if err != nil {
		t.Fatal(err)
	}
	gdacsFeed := []byte(`<rss version="2.0" xmlns:gdacs="http://www.gdacs.org" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:georss="http://www.georss.org/georss"><channel><item><title>Test earthquake</title><description>Model-derived estimate.</description><guid isPermaLink="false">EQ1578046</guid><link>https://www.gdacs.org/report.aspx?eventid=1578046</link><dc:subject>Earthquake</dc:subject><gdacs:fromdate>Wed, 18 Nov 2026 19:14:23 GMT</gdacs:fromdate><gdacs:todate>Wed, 18 Nov 2026 20:14:23 GMT</gdacs:todate><gdacs:iscurrent>true</gdacs:iscurrent><georss:point>-57.7514 -146.746</georss:point></item></channel></rss>`)
	retrievedAt := time.Date(2026, 11, 19, 1, 2, 3, 0, time.UTC)
	observations, err := gdacs.ParseSnapshot(gdacsFeed, retrievedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := metadataStore.SaveGDACSDisasterSnapshot(context.Background(), retrievedAt, observations); err != nil {
		t.Fatal(err)
	}
	if err := metadataStore.Close(); err != nil {
		t.Fatal(err)
	}
	_, conn, tx, err := openSnapshot(context.Background(), databasePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []DatasetName{Activity, Apps, Atlas, Household, Workers} {
		if _, err := readDataset(context.Background(), tx, name, DefaultMaxRows, DefaultMaxPlaintext); err != nil {
			t.Fatalf("dataset %s fixture failed: %v", name, err)
		}
	}
	_ = tx.Rollback()
	_ = conn.Close()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	secondIdentity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPath := filepath.Join(root, "recipients.txt")
	if err := os.WriteFile(recipientPath, []byte(identity.Recipient().String()+"\n"+secondIdentity.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := hashFile(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	outputPath := filepath.Join(root, "export.json.age")
	result, err := Export(context.Background(), Options{
		DatabasePath: databasePath, RecipientFile: recipientPath, OutputPath: outputPath,
		Datasets: []DatasetName{Workers, Atlas, Apps, Household, Activity}, Now: func() time.Time { return time.Date(2026, 11, 19, 1, 2, 3, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := hashFile(databasePath)
	if err != nil || before != after {
		t.Fatalf("source database changed during export: before=%s after=%s err=%v", before, after, err)
	}
	if result.OutputName != "export.json.age" || result.EncryptedSize == 0 || len(result.Datasets) != 5 || result.Datasets[0] != (DatasetResult{Name: Activity, Count: 5}) || result.Datasets[1] != (DatasetResult{Name: Apps, Count: 1}) || result.Datasets[2] != (DatasetResult{Name: Atlas, Count: 1}) || result.Datasets[3] != (DatasetResult{Name: Household, Count: 2}) || result.Datasets[4] != (DatasetResult{Name: Workers, Count: 1}) {
		t.Fatalf("unexpected export result: %#v", result)
	}
	var decrypted []byte
	for _, readerIdentity := range []*age.X25519Identity{identity, secondIdentity} {
		file, err := os.Open(outputPath)
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := age.Decrypt(file, readerIdentity)
		if err != nil {
			file.Close()
			t.Fatal(err)
		}
		decrypted, err = io.ReadAll(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if len(decrypted) == 0 {
			t.Fatal("decrypted export is empty")
		}
	}
	if strings.Contains(string(decrypted), "NEVER_EXPORT") || strings.Contains(string(decrypted), "manifest_json") || strings.Contains(string(decrypted), "last_error") || strings.Contains(string(decrypted), "requestId") {
		t.Fatalf("excluded app data appeared in export: %s", decrypted)
	}
	var document struct {
		Format        string                 `json:"format"`
		SchemaVersion int                    `json:"schemaVersion"`
		Datasets      []decodedExportDataset `json:"datasets"`
	}
	if err := json.Unmarshal(decrypted, &document); err != nil {
		t.Fatal(err)
	}
	if document.Format != "homeos-native-export" || document.SchemaVersion != 1 || len(document.Datasets) != 5 || document.Datasets[1].Count != 1 || document.Datasets[1].Name != Apps || len(document.Datasets[1].SHA256) != 64 {
		t.Fatalf("unexpected export document: %#v", document)
	}
	for _, dataset := range document.Datasets {
		digest := sha256.Sum256(dataset.Records)
		if dataset.SHA256 != hex.EncodeToString(digest[:]) {
			t.Fatalf("dataset digest does not match records: name=%s got=%s want=%s", dataset.Name, dataset.SHA256, hex.EncodeToString(digest[:]))
		}
	}
	var records []map[string]json.RawMessage
	if err := json.Unmarshal(document.Datasets[1].Records, &records); err != nil || len(records) != 1 {
		t.Fatalf("invalid app records: %#v err=%v", records, err)
	}
	record := records[0]
	var sourceValue, appIDValue string
	if err := json.Unmarshal(record["source"], &sourceValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(record["appId"], &appIDValue); err != nil {
		t.Fatal(err)
	}
	if sourceValue != "catalog://sample" || appIDValue != "sample" {
		t.Fatalf("expected allowlisted app fields are missing: %#v", record)
	}
	assertJSONKeys(t, record, "appId", "publisher", "source", "version", "digest", "state", "createdAt", "updatedAt")
	assertDatasetFieldSets(t, document.Datasets)
	info, err := os.Stat(outputPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted export mode must be 0600; info=%v err=%v", info, err)
	}
	ciphertext, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte(`"format":"homeos-native-export"`)) {
		t.Fatal("plaintext export envelope appeared in the encrypted output")
	}
	corruptPath := filepath.Join(root, "corrupt.json.age")
	ciphertext[len(ciphertext)/2] ^= 0x20
	if err := os.WriteFile(corruptPath, ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	corruptFile, err := os.Open(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptReader, decryptErr := age.Decrypt(corruptFile, identity)
	if decryptErr == nil {
		_, decryptErr = io.ReadAll(corruptReader)
	}
	_ = corruptFile.Close()
	if decryptErr == nil {
		t.Fatal("corrupted ciphertext authenticated successfully")
	}
	truncatedPath := filepath.Join(root, "truncated.json.age")
	if err := os.WriteFile(truncatedPath, ciphertext[:len(ciphertext)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	truncatedFile, err := os.Open(truncatedPath)
	if err != nil {
		t.Fatal(err)
	}
	truncatedReader, truncateErr := age.Decrypt(truncatedFile, identity)
	if truncateErr == nil {
		_, truncateErr = io.ReadAll(truncatedReader)
	}
	_ = truncatedFile.Close()
	if truncateErr == nil {
		t.Fatal("truncated ciphertext authenticated successfully")
	}
	if _, err := Export(context.Background(), Options{
		DatabasePath: databasePath, RecipientFile: recipientPath, OutputPath: outputPath, Datasets: []DatasetName{Apps},
	}); err == nil {
		t.Fatal("expected existing output to be rejected")
	}
	tooSmallPath := filepath.Join(root, "too-small.json.age")
	if _, err := Export(context.Background(), Options{
		DatabasePath: databasePath, RecipientFile: recipientPath, OutputPath: tooSmallPath,
		Datasets: []DatasetName{Activity, Apps, Atlas, Household, Workers}, MaxBytes: 64,
	}); err == nil {
		t.Fatal("expected oversized export to be rejected")
	}
	if _, err := os.Lstat(tooSmallPath); !os.IsNotExist(err) {
		t.Fatalf("oversized export should not be published: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".homeos-data-export-") {
			t.Fatalf("failed export left a staging file: %s", entry.Name())
		}
	}
}

func hashFile(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:]), nil
}

func assertDatasetFieldSets(t *testing.T, datasets []decodedExportDataset) {
	t.Helper()
	rows := make(map[DatasetName][]map[string]json.RawMessage, len(datasets))
	for _, dataset := range datasets {
		var decoded []map[string]json.RawMessage
		if err := json.Unmarshal(dataset.Records, &decoded); err != nil {
			t.Fatalf("decode %s records: %v", dataset.Name, err)
		}
		rows[dataset.Name] = decoded
	}
	for _, row := range rows[Household] {
		var kind string
		if err := json.Unmarshal(row["kind"], &kind); err != nil {
			t.Fatal(err)
		}
		if kind == "user" {
			assertJSONKeys(t, row, "kind", "subject", "displayName", "createdAt", "updatedAt")
		} else if kind == "role-grant" {
			assertJSONKeys(t, row, "kind", "subject", "role", "createdAt")
		} else {
			t.Fatalf("unexpected household record kind %q", kind)
		}
	}
	if len(rows[Household]) != 2 {
		t.Fatalf("household record count = %d", len(rows[Household]))
	}
	for _, row := range rows[Activity] {
		var kind string
		if err := json.Unmarshal(row["kind"], &kind); err != nil {
			t.Fatal(err)
		}
		switch kind {
		case "notification":
			assertJSONKeys(t, row, "kind", "id", "subject", "eventType", "sourceId", "createdAt", "updatedAt", "readAt")
		case "app-event":
			assertJSONKeys(t, row, "kind", "id", "appId", "eventType", "createdAt", "updatedAt", "readAt")
		case "app-job":
			assertJSONKeys(t, row, "kind", "id", "appId", "subject", "operation", "state", "createdAt", "updatedAt", "readAt")
		case "audit":
			assertJSONKeys(t, row, "kind", "id", "subject", "action", "target", "result", "createdAt", "updatedAt", "readAt")
		case "worker-job":
			assertJSONKeys(t, row, "kind", "id", "subject", "workerId", "operation", "state", "createdAt", "updatedAt", "readAt")
		default:
			t.Fatalf("unexpected activity record kind %q", kind)
		}
	}
	if len(rows[Activity]) != 5 {
		t.Fatalf("activity record count = %d", len(rows[Activity]))
	}
	if len(rows[Workers]) != 1 {
		t.Fatalf("worker record count = %d", len(rows[Workers]))
	}
	assertJSONKeys(t, rows[Workers][0], "workerId", "ownerSubject", "label", "platform", "capabilities", "state", "pairedAt", "lastSeenAt")
	if len(rows[Atlas]) != 1 {
		t.Fatalf("Atlas record count = %d", len(rows[Atlas]))
	}
	assertJSONKeys(t, rows[Atlas][0], "sourceId", "observation")
	var observation map[string]json.RawMessage
	if err := json.Unmarshal(rows[Atlas][0]["observation"], &observation); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, observation, "schemaVersion", "id", "subject", "claim", "source", "observedFrom", "observedTo", "retrievedAt", "location", "confidence", "uncertainty", "status", "provenance")
	var source map[string]json.RawMessage
	if err := json.Unmarshal(observation["source"], &source); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, source, "id", "name", "url", "attributionUrl", "license", "termsUrl", "productId", "requiredCitation", "requiredDisclaimer", "disclaimerUrl")
	var subject map[string]json.RawMessage
	if err := json.Unmarshal(observation["subject"], &subject); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, subject, "kind", "id")
	var location map[string]json.RawMessage
	if err := json.Unmarshal(observation["location"], &location); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, location, "latitude", "longitude")
	var confidence map[string]json.RawMessage
	if err := json.Unmarshal(observation["confidence"], &confidence); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, confidence, "score", "basis")
	var uncertainty map[string]json.RawMessage
	if err := json.Unmarshal(observation["uncertainty"], &uncertainty); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, uncertainty, "note")
	var status map[string]json.RawMessage
	if err := json.Unmarshal(observation["status"], &status); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, status, "availability", "freshness", "checkedAt")
	var provenance map[string]json.RawMessage
	if err := json.Unmarshal(observation["provenance"], &provenance); err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, provenance, "steps")
	var steps []map[string]json.RawMessage
	if err := json.Unmarshal(provenance["steps"], &steps); err != nil || len(steps) != 1 {
		t.Fatalf("invalid provenance steps: %s err=%v", provenance["steps"], err)
	}
	assertJSONKeys(t, steps[0], "operation")
}

func assertJSONKeys(t *testing.T, object map[string]json.RawMessage, expected ...string) {
	t.Helper()
	if len(object) != len(expected) {
		t.Fatalf("JSON fields = %v, expected exactly %v", sortedMapKeys(object), expected)
	}
	for _, key := range expected {
		if _, ok := object[key]; !ok {
			t.Fatalf("JSON fields = %v, missing expected field %q", sortedMapKeys(object), key)
		}
	}
}

func sortedMapKeys(object map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func TestValidateOptionsRejectsUnknownAndDuplicateDatasets(t *testing.T) {
	base := Options{DatabasePath: "/state/homeos.db", RecipientFile: "/etc/homeos/recipients", OutputPath: "/run/export.json.age"}
	for _, test := range []struct {
		name     string
		datasets []DatasetName
	}{
		{name: "unknown", datasets: []DatasetName{"arbitrary"}},
		{name: "duplicate", datasets: []DatasetName{Apps, Apps}},
		{name: "empty", datasets: nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			base.Datasets = test.datasets
			if err := validateOptions(base); err == nil {
				t.Fatal("expected invalid selection to be rejected")
			}
		})
	}
}

func TestSelectedDatasetsShareOneSQLiteSnapshot(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "homeos.db")
	databaseStore, err := store.Open(context.Background(), databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := databaseStore.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(`PRAGMA journal_mode=WAL;
		INSERT INTO household_users(subject,display_name,disabled,created_at,updated_at) VALUES('owner','Owner',0,'2026-11-18T00:00:00Z','2026-11-19T00:00:00Z');
		INSERT INTO apps VALUES('sample','publisher','catalog://sample','1.0','sha256:abc','running','{}','','2026-11-18T00:00:00Z','2026-11-19T00:00:00Z');`); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	_, connection, snapshot, err := openSnapshot(context.Background(), databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	defer snapshot.Rollback()
	if _, err := readDataset(context.Background(), snapshot, Household, DefaultMaxRows, DefaultMaxPlaintext); err != nil {
		t.Fatal(err)
	}
	concurrentWriter, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := concurrentWriter.Exec(`UPDATE apps SET state='stopped' WHERE app_id='sample'`); err != nil {
		concurrentWriter.Close()
		t.Fatal(err)
	}
	if err := concurrentWriter.Close(); err != nil {
		t.Fatal(err)
	}
	apps, err := readDataset(context.Background(), snapshot, Apps, DefaultMaxRows, DefaultMaxPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	var records []appRecord
	if err := json.Unmarshal(apps.content, &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].State != "running" {
		t.Fatalf("snapshot mixed rows across datasets: %#v", records)
	}
}

func TestEveryDatasetReadsEmptyAndNeverQueriesUnselectedTables(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("data export is root-only")
	}
	tableGroups := map[DatasetName][]string{
		Household: {"household_users", "role_grants"},
		Apps:      {"apps"},
		Activity:  {"notifications", "app_events", "lifecycle_jobs", "audit_events", "worker_jobs"},
		Workers:   {"homeos_workers"},
		Atlas:     {"atlas_observations", "atlas_aircraft_observations", "atlas_firms_fire_observations", "atlas_gdacs_disaster_observations"},
	}
	for selected := range tableGroups {
		t.Run(string(selected), func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0o700); err != nil {
				t.Fatal(err)
			}
			databasePath := filepath.Join(root, "homeos.db")
			database, err := store.Open(context.Background(), databasePath)
			if err != nil {
				t.Fatal(err)
			}
			if err := database.Close(); err != nil {
				t.Fatal(err)
			}
			writer, err := sql.Open("sqlite", databasePath)
			if err != nil {
				t.Fatal(err)
			}
			for group, tables := range tableGroups {
				if group == selected {
					continue
				}
				for _, table := range tables {
					if _, err := writer.Exec("DROP TABLE " + table); err != nil {
						writer.Close()
						t.Fatalf("drop unselected table %s: %v", table, err)
					}
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			_, conn, tx, err := openSnapshot(context.Background(), databasePath)
			if err != nil {
				t.Fatal(err)
			}
			dataset, err := readDataset(context.Background(), tx, selected, DefaultMaxRows, DefaultMaxPlaintext)
			_ = tx.Rollback()
			_ = conn.Close()
			if err != nil {
				t.Fatalf("selected dataset queried an unselected table: %v", err)
			}
			if dataset.count != 0 || string(dataset.content) != "[]" {
				t.Fatalf("empty selected dataset = count %d, records %s", dataset.count, dataset.content)
			}
		})
	}
}

func TestOpenOutputDirectoryRejectsUnsafePaths(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("output publication requires root-owned directories")
	}
	root := t.TempDir()
	protected := filepath.Join(root, "protected")
	if err := os.Mkdir(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	fd, _, err := openOutputDirectory(filepath.Join(protected, "new.json.age"))
	if err != nil {
		t.Fatalf("expected a new file in a protected directory to pass: %v", err)
	}
	_ = unix.Close(fd)

	existing := filepath.Join(protected, "existing.json.age")
	if err := os.WriteFile(existing, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutputDirectory(existing); err == nil {
		t.Fatal("expected existing output to be rejected")
	}

	target := filepath.Join(root, "outside-marker")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkOutput := filepath.Join(protected, "linked.json.age")
	if err := os.Symlink(target, linkOutput); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutputDirectory(linkOutput); err == nil {
		t.Fatal("expected symlink output to be rejected")
	}
	if content, err := os.ReadFile(target); err != nil || string(content) != "untouched" {
		t.Fatalf("symlink target was changed: content=%q err=%v", content, err)
	}

	wrongMode := filepath.Join(root, "wrong-mode")
	if err := os.Mkdir(wrongMode, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutputDirectory(filepath.Join(wrongMode, "new.json.age")); err == nil {
		t.Fatal("expected non-0700 output directory to be rejected")
	}

	linkedDirectory := filepath.Join(root, "linked-directory")
	if err := os.Symlink(protected, linkedDirectory); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutputDirectory(filepath.Join(linkedDirectory, "new.json.age")); err == nil {
		t.Fatal("expected symlinked output directory to be rejected")
	}

	wrongOwner := filepath.Join(root, "wrong-owner")
	if err := os.Mkdir(wrongOwner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(wrongOwner, 65534, -1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutputDirectory(filepath.Join(wrongOwner, "new.json.age")); err == nil {
		t.Fatal("expected non-root-owned output directory to be rejected")
	}

	outputDirectory := filepath.Join(protected, "directory.json.age")
	if err := os.Mkdir(outputDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openOutputDirectory(outputDirectory); err == nil {
		t.Fatal("expected an output directory to be rejected as an output file")
	}
}

func TestValidateOptionsRejectsRelativePaths(t *testing.T) {
	options := Options{DatabasePath: "/state/homeos.db", RecipientFile: "/etc/homeos/recipients", OutputPath: "/run/export.json.age", Datasets: []DatasetName{Apps}}
	for _, field := range []string{"database", "recipient", "output"} {
		t.Run(field, func(t *testing.T) {
			candidate := options
			switch field {
			case "database":
				candidate.DatabasePath = "state/homeos.db"
			case "recipient":
				candidate.RecipientFile = "recipients"
			case "output":
				candidate.OutputPath = "export.json.age"
			}
			if err := validateOptions(candidate); err == nil {
				t.Fatal("expected relative path to be rejected")
			}
		})
	}
}

func TestDatabaseAndRecipientSymlinksAreRejected(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("data export is root-only")
	}
	options := newExportFailureFixture(t)
	linkedDatabase := filepath.Join(filepath.Dir(options.DatabasePath), "linked.db")
	if err := os.Symlink(options.DatabasePath, linkedDatabase); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openSnapshot(context.Background(), linkedDatabase); err == nil {
		t.Fatal("expected symlinked database to be rejected")
	}
	linkedRecipient := filepath.Join(filepath.Dir(options.RecipientFile), "linked-recipients")
	if err := os.Symlink(options.RecipientFile, linkedRecipient); err != nil {
		t.Fatal(err)
	}
	if _, err := readRecipients(linkedRecipient); err == nil {
		t.Fatal("expected symlinked recipient file to be rejected")
	}
}

type failedExportWriter struct{}

func (failedExportWriter) Write([]byte) (int, error) {
	return 0, errors.New("injected encryption write failure")
}

func TestExportFailureBoundariesNeverPublishPartialPlaintext(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("data export is root-only")
	}
	for _, test := range []struct {
		name string
		hook func(*exportHooks, string) error
	}{
		{name: "recipient read", hook: func(h *exportHooks, _ string) error {
			h.readRecipients = func(string) ([]age.Recipient, error) { return nil, errors.New("injected recipient read failure") }
			return nil
		}},
		{name: "recipient parse", hook: func(_ *exportHooks, recipientPath string) error {
			return os.WriteFile(recipientPath, []byte("not-an-age-recipient\n"), 0o600)
		}},
		{name: "encryption write", hook: func(h *exportHooks, _ string) error {
			h.wrapOutput = func(io.Writer) io.Writer { return failedExportWriter{} }
			return nil
		}},
		{name: "file sync", hook: func(h *exportHooks, _ string) error {
			h.syncFile = func(*os.File) error { return errors.New("injected file sync failure") }
			return nil
		}},
		{name: "directory sync", hook: func(h *exportHooks, _ string) error {
			h.syncDirectory = func(int) error { return errors.New("injected directory sync failure") }
			return nil
		}},
		{name: "publish collision", hook: func(h *exportHooks, outputPath string) error {
			h.beforePublish = func(_ int, name string) error {
				return os.WriteFile(filepath.Join(filepath.Dir(outputPath), name), []byte("existing owner data"), 0o600)
			}
			return nil
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := newExportFailureFixture(t)
			hooks := defaultExportHooks()
			arg := options.RecipientFile
			if test.name == "publish collision" {
				arg = options.OutputPath
			}
			if err := test.hook(&hooks, arg); err != nil {
				t.Fatal(err)
			}
			if _, err := exportWithHooks(context.Background(), options, hooks); err == nil {
				t.Fatal("expected injected failure")
			}
			if test.name == "publish collision" {
				data, err := os.ReadFile(options.OutputPath)
				if err != nil || string(data) != "existing owner data" {
					t.Fatalf("existing output changed: data=%q err=%v", data, err)
				}
			} else if _, err := os.Lstat(options.OutputPath); !os.IsNotExist(err) {
				t.Fatalf("failed export published an output: %v", err)
			}
			entries, err := os.ReadDir(filepath.Dir(options.OutputPath))
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".homeos-data-export-") {
					t.Fatalf("failed export left staging file %q", entry.Name())
				}
				if entry.Name() != filepath.Base(options.DatabasePath) && entry.Name() != filepath.Base(options.RecipientFile) && entry.Name() != filepath.Base(options.OutputPath) && entry.Name() != "" {
					data, readErr := os.ReadFile(filepath.Join(filepath.Dir(options.OutputPath), entry.Name()))
					if readErr == nil && bytes.Contains(data, []byte(`"format":"homeos-native-export"`)) {
						t.Fatalf("plaintext export envelope appeared in %q", entry.Name())
					}
				}
			}
		})
	}
}

func newExportFailureFixture(t *testing.T) Options {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "homeos.db")
	database, err := store.Open(context.Background(), databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipientPath := filepath.Join(root, "recipients.txt")
	if err := os.WriteFile(recipientPath, []byte(identity.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{DatabasePath: databasePath, RecipientFile: recipientPath, OutputPath: filepath.Join(root, "failure.json.age"), Datasets: []DatasetName{Apps}}
}
